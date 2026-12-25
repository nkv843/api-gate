use url::Url;

pub const MAX_BODY_BYTES: usize = 10 * 1024 * 1024;
const MAX_UI_PREVIEW_CHARS: usize = 64 * 1024;

const SENSITIVE_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "api-key",
    "x-auth-token",
    "x-access-token",
];

const SENSITIVE_QUERY_KEYS: &[&str] = &[
    "token",
    "api_key",
    "apikey",
    "access_token",
    "refresh_token",
    "key",
    "secret",
    "auth",
    "password",
    "client_secret",
    "signature",
    "sig",
];

pub fn is_sensitive_header(name: &str, provider_auth_header: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if lower == provider_auth_header.to_ascii_lowercase() {
        return true;
    }
    SENSITIVE_HEADERS.iter().any(|h| *h == lower)
}

pub fn redact_headers(
    headers: &[(String, String)],
    provider_auth_header: &str,
) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(k, v)| {
            if is_sensitive_header(k, provider_auth_header) {
                (k.clone(), "[REDACTED]".to_string())
            } else {
                (k.clone(), v.clone())
            }
        })
        .collect()
}

pub fn redact_url(url: &Url) -> String {
    if url.query().is_none() {
        return url.as_str().to_string();
    }

    let mut cloned = url.clone();
    let pairs: Vec<(String, String)> = url
        .query_pairs()
        .map(|(k, v)| {
            let lower = k.to_ascii_lowercase();
            let is_sensitive = SENSITIVE_QUERY_KEYS
                .iter()
                .any(|s| lower == *s || lower.ends_with("_token") || lower.ends_with("_secret"));
            if is_sensitive {
                (k.into_owned(), "[REDACTED]".to_string())
            } else {
                (k.into_owned(), v.into_owned())
            }
        })
        .collect();

    cloned.query_pairs_mut().clear().extend_pairs(pairs);
    cloned.to_string()
}

pub fn format_payload_preview(body: Option<&[u8]>, content_encoding: Option<&str>) -> String {
    let Some(bytes) = body else {
        return "(no request body)".to_string();
    };
    if bytes.is_empty() {
        return "(empty body — 0 bytes)".to_string();
    }

    if let Some(enc) = content_encoding {
        let lower = enc.to_ascii_lowercase();
        if lower.contains("gzip") || lower.contains("br") || lower.contains("deflate") {
            return format!("[compressed payload ({enc}) — {} bytes]", bytes.len());
        }
    }

    let formatted = match std::str::from_utf8(bytes) {
        Ok(raw_text) => {
            let text = raw_text.trim_start_matches('\u{FEFF}');
            let trimmed = text.trim();
            match serde_json::from_str::<serde_json::Value>(trimmed) {
                Ok(json) => {
                    serde_json::to_string_pretty(&json).unwrap_or_else(|_| text.to_string())
                }
                Err(_) => text.to_string(),
            }
        }
        Err(_) => {
            return format!("[binary payload — {} bytes]", bytes.len());
        }
    };

    if formatted.len() > MAX_UI_PREVIEW_CHARS {
        let mut end = MAX_UI_PREVIEW_CHARS;
        while !formatted.is_char_boundary(end) && end > 0 {
            end -= 1;
        }
        format!(
            "{}\n\n... [truncated preview — total {} bytes]",
            &formatted[..end],
            bytes.len()
        )
    } else {
        formatted
    }
}

pub fn redact_cli_args(args: &[String]) -> String {
    let mut out = Vec::with_capacity(args.len());
    let mut redact_next = false;

    for arg in args {
        if redact_next {
            out.push("[REDACTED]".to_string());
            redact_next = false;
            continue;
        }

        let lower = arg.to_ascii_lowercase();
        if let Some((flag, _val)) = arg.split_once('=') {
            let flag_lower = flag.to_ascii_lowercase();
            if flag_lower.contains("token")
                || flag_lower.contains("secret")
                || flag_lower.contains("password")
                || flag_lower.contains("api-key")
            {
                out.push(format!("{flag}=[REDACTED]"));
                continue;
            }
        }

        if lower == "--token"
            || lower == "--api-key"
            || lower == "--secret"
            || lower == "--password"
        {
            out.push(arg.clone());
            redact_next = true;
            continue;
        }

        out.push(arg.clone());
    }

    out.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_sensitive_query_params() {
        let u = Url::parse("https://api.example.com/v1/items?page=2&api_key=abc123&token=xyz").unwrap();
        let redacted = redact_url(&u);
        assert!(redacted.contains("page=2"));
        assert!(!redacted.contains("abc123"));
        assert!(!redacted.contains("xyz"));
    }

    #[test]
    fn redacts_headers_case_insensitively() {
        let headers = vec![
            ("Authorization".to_string(), "Bearer secret".to_string()),
            ("X-Custom-Auth".to_string(), "secret2".to_string()),
            ("Accept".to_string(), "application/json".to_string()),
        ];
        let out = redact_headers(&headers, "X-Custom-Auth");
        assert_eq!(out[0].1, "[REDACTED]");
        assert_eq!(out[1].1, "[REDACTED]");
        assert_eq!(out[2].1, "application/json");
    }

    #[test]
    fn formats_json_and_binary_payloads() {
        let json_out = format_payload_preview(Some(br#"{"a":1}"#), None);
        assert!(json_out.contains("\"a\": 1"));

        let mut bom_json = vec![0xEF, 0xBB, 0xBF];
        bom_json.extend_from_slice(br#"{"name":"Digital Blueprint","prices":[{"amount":1900}]}"#);
        let bom_out = format_payload_preview(Some(&bom_json), None);
        assert!(bom_out.contains("\n"));
        assert!(bom_out.contains("\"name\": \"Digital Blueprint\""));

        let bin_out = format_payload_preview(Some(&[0xff, 0x00, 0xfe]), None);
        assert!(bin_out.contains("binary payload"));

        let gz_out = format_payload_preview(Some(b"abc"), Some("gzip"));
        assert!(gz_out.contains("compressed payload"));
    }
}
