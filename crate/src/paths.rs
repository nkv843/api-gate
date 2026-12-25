use std::env;
use std::path::PathBuf;

/// Resolves the single-folder runtime root for `api-gate`.
///
/// Uses `API_GATE_HOME` when explicitly set (primarily for tests); otherwise
/// uses the directory containing the running `api-gate.exe` binary.
#[derive(Debug, Clone)]
pub struct GatePaths {
    pub root: PathBuf,
    pub providers: PathBuf,
    pub vault: PathBuf,
    pub audit_log: PathBuf,
}

impl GatePaths {
    pub fn resolve() -> Result<Self, String> {
        let root = if let Ok(override_dir) = env::var("API_GATE_HOME") {
            let trimmed = override_dir.trim();
            if trimmed.is_empty() {
                Self::exe_dir()?
            } else {
                PathBuf::from(trimmed)
            }
        } else {
            Self::exe_dir()?
        };

        Ok(Self::from_root(root))
    }

    pub fn from_root(root: PathBuf) -> Self {
        let providers = root.join("providers.json");
        let vault = root.join("vault.enc");
        let audit_log = root.join("logs").join("audit.jsonl");
        Self {
            root,
            providers,
            vault,
            audit_log,
        }
    }

    fn exe_dir() -> Result<PathBuf, String> {
        let exe = env::current_exe()
            .map_err(|err| format!("Failed to locate executable path: {err}"))?;
        let dir = exe
            .parent()
            .ok_or_else(|| "Executable path has no parent directory.".to_string())?;
        Ok(dir.to_path_buf())
    }
}
