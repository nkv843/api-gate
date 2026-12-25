use reqwest::blocking::Client;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::Method;
use serde_json::{json, Value};
use std::str::FromStr;
use std::time::Duration;
use url::Url;

use crate::config::ProviderConfig;

pub struct HttpResponse {
    pub ok: bool,
    pub status: u16,
    pub data: Value,
    pub raw_text: String,
}

/// Builds a blocking HTTPS client that NEVER auto-follows redirects so
/// credentials can never be forwarded to a different host.
pub fn build_client() -> Result<Client, String> {
    Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(120))
        .user_agent("api-gate/2.0")
        .build()
        .map_err(|err| format!("Failed to construct HTTP client: {err}"))
}

/// Builds the full list of outgoing headers (with auth header placeholder for
/// display/redaction) alongside the actual reqwest `HeaderMap` containing the token.
pub fn assemble_headers(
    provider: &ProviderConfig,
    token: &str,
    caller_headers: &[(String, String)],
    has_body: bool,
) -> Result<(HeaderMap, Vec<(String, String)>), String> {
    let mut display_headers: Vec<(String, String)> = Vec::new();
    let mut header_map = HeaderMap::new();

    let mut has_accept = false;
    let mut has_content_type = false;

    for (k, v) in &provider.extra_headers {
        let lower = k.to_ascii_lowercase();
        if lower == "accept" {
            has_accept = true;
        }
        if lower == "content-type" {
            has_content_type = true;
        }
        if lower == provider.auth_header.to_ascii_lowercase() {
            continue;
        }
        insert_header(&mut header_map, &mut display_headers, k, v)?;
    }

    for (k, v) in caller_headers {
        let lower = k.to_ascii_lowercase();
        if lower == "accept" {
            has_accept = true;
        }
        if lower == "content-type" {
            has_content_type = true;
        }
        // Never allow caller to override the managed provider auth header.
        if lower == provider.auth_header.to_ascii_lowercase() {
            continue;
        }
        insert_header(&mut header_map, &mut display_headers, k, v)?;
    }

    if !has_accept {
        insert_header(
            &mut header_map,
            &mut display_headers,
            "Accept",
            "application/json",
        )?;
    }

    if has_body && !has_content_type {
        insert_header(
            &mut header_map,
            &mut display_headers,
            "Content-Type",
            "application/json",
        )?;
    }

    let auth_name = HeaderName::from_str(&provider.auth_header).map_err(|err| {
        format!(
            "Invalid provider authHeader '{}': {err}",
            provider.auth_header
        )
    })?;
    let auth_value_str = format!("{}{}", provider.auth_prefix, token);
    let mut auth_val = HeaderValue::from_str(&auth_value_str)
        .map_err(|err| format!("Invalid token characters for HTTP header: {err}"))?;
    auth_val.set_sensitive(true);
    header_map.insert(auth_name, auth_val);
    display_headers.push((provider.auth_header.clone(), "[REDACTED]".to_string()));

    Ok((header_map, display_headers))
}

fn insert_header(
    map: &mut HeaderMap,
    display: &mut Vec<(String, String)>,
    name: &str,
    value: &str,
) -> Result<(), String> {
    let hname =
        HeaderName::from_str(name).map_err(|err| format!("Invalid header name '{name}': {err}"))?;
    let hval = HeaderValue::from_str(value)
        .map_err(|err| format!("Invalid header value for '{name}': {err}"))?;
    map.insert(hname, hval);
    display.push((name.to_string(), value.to_string()));
    Ok(())
}

pub fn send_request(
    client: &Client,
    provider: &ProviderConfig,
    method_str: &str,
    url: &Url,
    token: &str,
    caller_headers: &[(String, String)],
    body: Option<&[u8]>,
) -> Result<HttpResponse, String> {
    let method = Method::from_str(method_str)
        .map_err(|err| format!("Unsupported HTTP method '{method_str}': {err}"))?;
    let (headers, _) = assemble_headers(provider, token, caller_headers, body.is_some())?;

    let mut req = client.request(method, url.clone()).headers(headers);
    if let Some(bytes) = body {
        req = req.body(bytes.to_vec());
    }

    let resp = req
        .send()
        .map_err(|err| format!("HTTP request failed: {err}"))?;
    let status = resp.status().as_u16();
    let is_http_success = resp.status().is_success();
    let raw_text = resp
        .text()
        .map_err(|err| format!("Failed to read HTTP response body: {err}"))?;

    let data = if raw_text.is_empty() {
        Value::Null
    } else {
        match serde_json::from_str::<Value>(&raw_text) {
            Ok(parsed) => parsed,
            Err(_) => json!({ "rawText": raw_text }),
        }
    };

    let api_success_false = data
        .as_object()
        .and_then(|obj| obj.get("success"))
        .and_then(Value::as_bool)
        == Some(false);

    Ok(HttpResponse {
        ok: is_http_success && !api_success_false,
        status,
        data,
        raw_text,
    })
}

pub fn is_auth_rejection(provider: &ProviderConfig, res: &HttpResponse) -> bool {
    if res.status == 401 || res.status == 403 {
        return true;
    }

    if provider.auth_failure_codes.is_empty() {
        return false;
    }

    if let Some(errors) = res.data.get("errors").and_then(Value::as_array) {
        for err in errors {
            if let Some(code) = err.get("code").and_then(Value::as_i64) {
                if provider.auth_failure_codes.contains(&code) {
                    return true;
                }
            }
        }
    }

    false
}

pub fn summarize_rejection(res: &HttpResponse) -> String {
    let snippet = if res.raw_text.trim().is_empty() {
        "(empty response body)".to_string()
    } else {
        let trimmed = res.raw_text.trim();
        if trimmed.len() > 500 {
            let mut end = 500;
            while !trimmed.is_char_boundary(end) && end > 0 {
                end -= 1;
            }
            format!("{}...", &trimmed[..end])
        } else {
            trimmed.to_string()
        }
    };
    format!("HTTP {} — {}", res.status, snippet)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn cf_provider() -> ProviderConfig {
        ProviderConfig {
            label: "Cloudflare".to_string(),
            base_url: "https://api.cloudflare.com/client/v4".to_string(),
            env_var: "CLOUDFLARE_API_TOKEN".to_string(),
            auth_header: "Authorization".to_string(),
            auth_prefix: "Bearer ".to_string(),
            readonly_token: String::new(),
            extra_headers: BTreeMap::new(),
            auth_failure_codes: vec![10000, 9109],
            verify_path: None,
            elevate_on_empty_readonly: false,
        }
    }

    #[test]
    fn detects_http_and_cloudflare_auth_rejections() {
        let p = cf_provider();

        let r403 = HttpResponse {
            ok: false,
            status: 403,
            data: json!({}),
            raw_text: String::new(),
        };
        assert!(is_auth_rejection(&p, &r403));

        let r_cf = HttpResponse {
            ok: false,
            status: 200,
            data: json!({ "success": false, "errors": [{ "code": 10000, "message": "Authentication error" }] }),
            raw_text: String::new(),
        };
        assert!(is_auth_rejection(&p, &r_cf));

        let r404 = HttpResponse {
            ok: false,
            status: 404,
            data: json!({ "success": false, "errors": [{ "code": 7003 }] }),
            raw_text: String::new(),
        };
        assert!(!is_auth_rejection(&p, &r404));
    }

    #[test]
    fn caller_cannot_override_provider_auth_header() {
        let p = cf_provider();
        let caller = vec![
            ("Authorization".to_string(), "Bearer evil-override".to_string()),
            ("Idempotency-Key".to_string(), "key-1".to_string()),
        ];
        let (hmap, _) = assemble_headers(&p, "real-token", &caller, false).unwrap();
        assert_eq!(hmap.get("authorization").unwrap(), "Bearer real-token");
        assert_eq!(hmap.get("idempotency-key").unwrap(), "key-1");
    }
}
