use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::Path;
use url::Url;

pub type ProvidersMap = BTreeMap<String, ProviderConfig>;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderConfig {
    pub label: String,
    pub base_url: String,
    #[serde(default)]
    pub env_var: String,
    #[serde(default = "default_auth_header")]
    pub auth_header: String,
    #[serde(default = "default_auth_prefix")]
    pub auth_prefix: String,
    #[serde(default)]
    pub readonly_token: String,
    #[serde(default)]
    pub extra_headers: BTreeMap<String, String>,
    #[serde(default)]
    pub auth_failure_codes: Vec<i64>,
    #[serde(default)]
    pub verify_path: Option<String>,
    #[serde(default)]
    pub elevate_on_empty_readonly: bool,
}

fn default_auth_header() -> String {
    "Authorization".to_string()
}

fn default_auth_prefix() -> String {
    "Bearer ".to_string()
}

pub fn load_providers(path: &Path) -> Result<ProvidersMap, String> {
    if !path.exists() {
        return Err(format!(
            "providers.json not found at {}. Copy providers.json next to api-gate.exe.",
            path.display()
        ));
    }
    let raw = fs::read_to_string(path)
        .map_err(|err| format!("Failed to read {}: {err}", path.display()))?;
    serde_json::from_str(&raw)
        .map_err(|err| format!("Failed to parse {}: {err}", path.display()))
}

pub struct ReadonlyToken {
    pub token: String,
    pub source: String,
}

pub fn get_readonly_token(provider: &ProviderConfig) -> ReadonlyToken {
    let from_json = provider.readonly_token.trim();
    if !from_json.is_empty() {
        return ReadonlyToken {
            token: from_json.to_string(),
            source: "providers.json".to_string(),
        };
    }
    if !provider.env_var.is_empty() {
        if let Ok(from_env) = env::var(&provider.env_var) {
            let trimmed = from_env.trim();
            if !trimmed.is_empty() {
                return ReadonlyToken {
                    token: trimmed.to_string(),
                    source: format!("env:{}", provider.env_var),
                };
            }
        }
    }
    ReadonlyToken {
        token: String::new(),
        source: "none".to_string(),
    }
}

/// Validates and joins `provider.base_url` with `raw_path`, enforcing strict
/// origin and `basePath` locking so credentials can never be sent elsewhere.
pub fn build_validated_url(provider: &ProviderConfig, raw_path: &str) -> Result<Url, String> {
    if !raw_path.starts_with('/') {
        return Err("Request path must start with '/'.".to_string());
    }
    if raw_path.starts_with("//") || raw_path.contains('\\') {
        return Err("Invalid request path (must not start with '//' or contain '\\').".to_string());
    }

    let trimmed_base = provider.base_url.trim_end_matches('/');
    let base_url = Url::parse(&format!("{trimmed_base}/"))
        .map_err(|err| format!("Invalid provider baseUrl '{}': {err}", provider.base_url))?;
    let full_url = Url::parse(&format!("{trimmed_base}{raw_path}"))
        .map_err(|err| format!("Invalid target URL: {err}"))?;

    if full_url.scheme() != "https" {
        return Err(format!(
            "Refusing to send credentials over non-HTTPS scheme '{}'.",
            full_url.scheme()
        ));
    }

    if full_url.origin() != base_url.origin() {
        return Err(format!(
            "Refusing to send credentials outside origin {}.",
            provider.base_url
        ));
    }

    let base_path_with_slash = base_url.path();
    let base_path_trimmed = base_path_with_slash.trim_end_matches('/');
    let full_path = full_url.path();

    let path_allowed = if base_path_trimmed.is_empty() {
        true
    } else {
        full_path == base_path_trimmed || full_path.starts_with(base_path_with_slash)
    };

    if !path_allowed {
        return Err(format!(
            "Refusing to send credentials outside basePath {}.",
            provider.base_url
        ));
    }

    Ok(full_url)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_provider(base_url: &str) -> ProviderConfig {
        ProviderConfig {
            label: "Test".to_string(),
            base_url: base_url.to_string(),
            env_var: "TEST_TOKEN".to_string(),
            auth_header: "Authorization".to_string(),
            auth_prefix: "Bearer ".to_string(),
            readonly_token: String::new(),
            extra_headers: BTreeMap::new(),
            auth_failure_codes: vec![],
            verify_path: None,
            elevate_on_empty_readonly: false,
        }
    }

    #[test]
    fn validated_url_allows_valid_subpath() {
        let p = sample_provider("https://api.cloudflare.com/client/v4");
        let u = build_validated_url(&p, "/zones?name=loopi.studio").unwrap();
        assert_eq!(
            u.as_str(),
            "https://api.cloudflare.com/client/v4/zones?name=loopi.studio"
        );
    }

    #[test]
    fn validated_url_blocks_path_traversal_and_host_escape() {
        let p = sample_provider("https://coolify.loopi.studio/api/v1");
        assert!(build_validated_url(&p, "/../../admin").is_err());
        assert!(build_validated_url(&p, "//evil.com/steal").is_err());
        assert!(build_validated_url(&p, "\\evil").is_err());
        assert!(build_validated_url(&p, "https://evil.com").is_err());
    }

    #[test]
    fn validated_url_blocks_prefix_confusion() {
        let p = sample_provider("https://coolify.loopi.studio/api/v1");
        assert!(build_validated_url(&p, "/../v10/servers").is_err());
    }
}
