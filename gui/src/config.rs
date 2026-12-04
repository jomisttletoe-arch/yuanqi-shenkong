//! GUI settings: server, tokens, forwards, client options.
//!
//! Stored as TOML in the OS config directory
//! (`~/.config/yuanqi-shenkong/gui.toml` on Linux,
//! `%APPDATA%\yuanqi-shenkong\gui.toml` on Windows). The file holds
//! tokens, so on Unix it is written owner-only (0600, directory
//! 0700) via a temporary file plus rename; the rename also means a
//! pre-planted symlink at the target path is replaced rather than
//! followed. On Windows the file inherits the `%APPDATA%` ACLs
//! (normally user-only, not enforced here — see gui/README.md).
//!
//! A config file that fails to parse is never overwritten: it is
//! moved aside to `gui.toml.bak` (or the first free `.bak.N`) and
//! the GUI starts from defaults with a visible warning. Unknown
//! keys are preserved across saves so a newer/older GUI sharing the
//! file does not silently destroy settings it does not understand.
//! A `config.example.toml` with placeholders ships in `gui/`; never
//! commit the real file.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// GUI settings, persisted between runs.
#[derive(Clone, Serialize, Deserialize, PartialEq)]
pub struct GuiConfig {
    /// Server address, host:port.
    #[serde(default = "default_server")]
    pub server: String,
    /// Client token: this machine's credential when it runs as a
    /// tunnel client.
    #[serde(default)]
    pub token: String,
    /// Operator token: credential for operating other clients.
    /// Empty means "use the client token" (only works if the server
    /// was configured to accept that value as its operator token).
    #[serde(default)]
    pub operator_token: String,
    /// Display name this machine announces when running as a client.
    #[serde(default = "default_client_name")]
    pub client_name: String,
    /// File root for remote file access when running as a client.
    #[serde(default = "default_file_root")]
    pub file_root: String,
    /// Forward specs, `remote:local-host:local-port` (or `remote:local`).
    #[serde(default)]
    pub forwards: Vec<String>,
    /// Allow operators to run shell commands on this machine while
    /// it runs as a client. Default off.
    #[serde(default)]
    pub shell_enabled: bool,
    /// Allow operators to browse/transfer files under `file_root`
    /// while this machine runs as a client. Default off.
    #[serde(default)]
    pub files_enabled: bool,
    /// Share this machine's screen when running as a client.
    #[serde(default)]
    pub desktop_enabled: bool,
    /// Desktop capture rate (1-30 fps) when sharing / viewing.
    #[serde(default = "default_desktop_fps")]
    pub desktop_fps: u8,
    /// Desktop JPEG quality (1-100).
    #[serde(default = "default_desktop_quality")]
    pub desktop_quality: u8,
    /// Desktop frame format: "jpeg" or "png".
    #[serde(default = "default_desktop_format")]
    pub desktop_format: String,
    /// Remote shell for the shell tab: auto, sh, cmd, powershell.
    #[serde(default = "default_shell")]
    pub shell: String,
}

/// Manual Debug: tokens must never be printable (L6).
impl std::fmt::Debug for GuiConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GuiConfig")
            .field("server", &self.server)
            .field("token", &redacted(&self.token))
            .field("operator_token", &redacted(&self.operator_token))
            .field("client_name", &self.client_name)
            .field("file_root", &self.file_root)
            .field("forwards", &self.forwards)
            .field("shell_enabled", &self.shell_enabled)
            .field("files_enabled", &self.files_enabled)
            .field("desktop_enabled", &self.desktop_enabled)
            .field("desktop_fps", &self.desktop_fps)
            .field("desktop_quality", &self.desktop_quality)
            .field("desktop_format", &self.desktop_format)
            .field("shell", &self.shell)
            .finish()
    }
}

fn redacted(token: &str) -> &'static str {
    if token.is_empty() {
        "<empty>"
    } else {
        "<redacted>"
    }
}

fn default_server() -> String {
    "127.0.0.1:7000".to_string()
}
fn default_client_name() -> String {
    "gui-client".to_string()
}
fn default_file_root() -> String {
    ".".to_string()
}
fn default_desktop_fps() -> u8 {
    5
}
fn default_desktop_quality() -> u8 {
    70
}
fn default_desktop_format() -> String {
    "jpeg".to_string()
}
fn default_shell() -> String {
    "auto".to_string()
}

impl Default for GuiConfig {
    fn default() -> Self {
        GuiConfig {
            server: default_server(),
            token: String::new(),
            operator_token: String::new(),
            client_name: default_client_name(),
            file_root: default_file_root(),
            forwards: Vec::new(),
            shell_enabled: false,
            files_enabled: false,
            desktop_enabled: false,
            desktop_fps: default_desktop_fps(),
            desktop_quality: default_desktop_quality(),
            desktop_format: default_desktop_format(),
            shell: default_shell(),
        }
    }
}

/// Keys this version understands; anything else in the file is an
/// unknown key and is preserved verbatim across saves.
const KNOWN_KEYS: &[&str] = &[
    "server",
    "token",
    "operator_token",
    "client_name",
    "file_root",
    "forwards",
    "shell_enabled",
    "files_enabled",
    "desktop_enabled",
    "desktop_fps",
    "desktop_quality",
    "desktop_format",
    "shell",
];

/// Result of loading the settings file.
pub struct LoadedConfig {
    pub config: GuiConfig,
    /// User-visible warning (broken file moved aside, permissions
    /// tightened, unknown keys kept, ...), if any.
    pub warning: Option<String>,
    /// Unknown keys found in the file, merged back on every save.
    pub unknown: toml::Table,
    /// True when saving must be refused because the original file
    /// could not be preserved (unreadable, or broken and the .bak
    /// rename failed). The GUI then runs on in-memory settings only.
    pub save_blocked: bool,
}

impl LoadedConfig {
    fn defaults() -> Self {
        LoadedConfig {
            config: GuiConfig::default(),
            warning: None,
            unknown: toml::Table::new(),
            save_blocked: false,
        }
    }
}

impl GuiConfig {
    /// Path of the settings file, if the OS config dir is known.
    pub fn path() -> Option<PathBuf> {
        dirs::config_dir().map(|d| d.join("yuanqi-shenkong").join("gui.toml"))
    }

    /// Client token, trimmed (pasted tokens often carry stray
    /// whitespace; the server compares exactly).
    pub fn client_token(&self) -> &str {
        self.token.trim()
    }

    /// Effective operator credential: the operator token when set,
    /// otherwise the client token. Both trimmed.
    pub fn effective_operator_token(&self) -> &str {
        let op = self.operator_token.trim();
        if op.is_empty() {
            self.token.trim()
        } else {
            op
        }
    }

    /// Load the settings file. Missing file => defaults. Broken
    /// file => moved to `.bak`, defaults in memory, warning set;
    /// the original bytes are never silently overwritten (M15).
    pub fn load() -> LoadedConfig {
        let Some(path) = Self::path() else {
            let mut loaded = LoadedConfig::defaults();
            loaded.warning =
                Some("OS config directory unknown; settings will not be saved".to_string());
            loaded.save_blocked = true;
            return loaded;
        };
        Self::load_from(&path)
    }

    pub fn load_from(path: &Path) -> LoadedConfig {
        let mut warnings: Vec<String> = Vec::new();
        // A symlink at the config path: reading through it is the
        // user's choice, but saving replaces the link itself (the
        // atomic rename never follows it), which is worth saying.
        if let Ok(meta) = std::fs::symlink_metadata(path) {
            if meta.file_type().is_symlink() {
                warnings.push(format!(
                    "{} is a symlink; saving will replace the link with a regular file",
                    path.display()
                ));
            }
        }
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return LoadedConfig::defaults();
            }
            Err(e) => {
                // Unreadable for any other reason: keep hands off
                // the file entirely rather than clobbering it.
                let mut loaded = LoadedConfig::defaults();
                loaded.warning = Some(format!(
                    "cannot read {} ({}); using defaults and not saving",
                    path.display(),
                    e
                ));
                loaded.save_blocked = true;
                return loaded;
            }
        };
        // Tighten permissions on an existing loose file right away:
        // it may already hold a token at 0644 (M14).
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(meta) = std::fs::metadata(path) {
                let mode = meta.permissions().mode();
                if mode & 0o077 != 0
                    && std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
                        .is_ok()
                {
                    warnings.push(format!(
                        "{} was group/world-accessible; permissions tightened to 0600",
                        path.display()
                    ));
                }
            }
        }
        let table: toml::Table = match text.parse() {
            Ok(t) => t,
            Err(e) => return Self::broken(path, &e.to_string(), warnings),
        };
        let mut unknown = toml::Table::new();
        for (key, value) in &table {
            if !KNOWN_KEYS.contains(&key.as_str()) {
                unknown.insert(key.clone(), value.clone());
            }
        }
        if !unknown.is_empty() {
            let names: Vec<&str> = unknown.keys().map(|k| k.as_str()).collect();
            warnings.push(format!(
                "unknown settings keys kept as-is: {}",
                names.join(", ")
            ));
        }
        match toml::Value::Table(table).try_into::<GuiConfig>() {
            Ok(config) => LoadedConfig {
                config,
                warning: join_warnings(warnings),
                unknown,
                save_blocked: false,
            },
            Err(e) => Self::broken(path, &e.to_string(), warnings),
        }
    }

    /// A file we cannot parse: move it aside untouched and run on
    /// defaults. If even the rename fails, block saving so the
    /// broken-but-recoverable file survives the session.
    fn broken(path: &Path, error: &str, mut warnings: Vec<String>) -> LoadedConfig {
        // TOML parse errors echo the offending line, which may be
        // the token line: keep only the first line (position info).
        let error = error.lines().next().unwrap_or("parse error");
        let mut loaded = LoadedConfig::defaults();
        match move_aside(path) {
            Ok(bak) => {
                warnings.push(format!(
                    "settings file {} could not be parsed ({}); original moved to {} and defaults are in use — fix or restore it, then restart",
                    path.display(),
                    error,
                    bak.display()
                ));
            }
            Err(e) => {
                warnings.push(format!(
                    "settings file {} could not be parsed ({}) and could not be moved aside ({}); using defaults and not saving, so the file is left untouched",
                    path.display(),
                    error,
                    e
                ));
                loaded.save_blocked = true;
            }
        }
        loaded.warning = join_warnings(warnings);
        loaded
    }

    /// Save atomically: serialize (merging preserved unknown keys),
    /// write a fresh temp file in the same directory with owner-only
    /// permissions, fsync, rename over the target. Errors are
    /// returned for the status bar, never swallowed (M15).
    pub fn save(&self, unknown: &toml::Table) -> Result<(), String> {
        let Some(path) = Self::path() else {
            return Err("OS config directory unknown; cannot save settings".to_string());
        };
        self.save_to(&path, unknown)
    }

    pub fn save_to(&self, path: &Path, unknown: &toml::Table) -> Result<(), String> {
        let mut table = match toml::Value::try_from(self.clone()) {
            Ok(toml::Value::Table(t)) => t,
            Ok(_) => return Err("settings did not serialize to a table".to_string()),
            Err(e) => return Err(format!("cannot serialize settings: {}", e)),
        };
        for (key, value) in unknown {
            table.entry(key.clone()).or_insert_with(|| value.clone());
        }
        let text = toml::to_string_pretty(&toml::Value::Table(table))
            .map_err(|e| format!("cannot serialize settings: {}", e))?;

        let dir = path
            .parent()
            .ok_or_else(|| "settings path has no parent directory".to_string())?;
        create_private_dir(dir)?;
        let tmp = temp_path(dir);
        let result = write_private_file(&tmp, text.as_bytes())
            .and_then(|()| {
                std::fs::rename(&tmp, path)
                    .map_err(|e| format!("cannot replace {}: {}", path.display(), e))
            })
            .and_then(|()| sync_dir(dir));
        if result.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        result
    }
}

fn join_warnings(warnings: Vec<String>) -> Option<String> {
    if warnings.is_empty() {
        None
    } else {
        Some(warnings.join("\n"))
    }
}

/// Rename `path` to `path.bak`, or the first free `path.bak.N`.
fn move_aside(path: &Path) -> Result<PathBuf, String> {
    for n in 0..100u32 {
        let bak = if n == 0 {
            path.with_extension("toml.bak")
        } else {
            path.with_extension(format!("toml.bak.{}", n))
        };
        if !bak.exists() {
            std::fs::rename(path, &bak)
                .map_err(|e| format!("cannot rename to {}: {}", bak.display(), e))?;
            return Ok(bak);
        }
    }
    Err("too many .bak files already".to_string())
}

fn temp_path(dir: &Path) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    dir.join(format!(".gui.toml.tmp-{}-{}", std::process::id(), n))
}

/// Create the config directory (0700 on Unix) and tighten an
/// existing one we own. Only our own app directory is touched.
fn create_private_dir(dir: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| format!("cannot create {}: {}", dir.display(), e))?;
        // DirBuilder mode only applies to newly created dirs; an
        // existing loose directory gets tightened explicitly.
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("cannot create {}: {}", dir.display(), e))?;
    }
    Ok(())
}

/// Write `bytes` to a brand-new file (never following a symlink,
/// never truncating an existing file) with 0600 on Unix, fsynced
/// before returning so the rename that follows is durable.
fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        // O_NOFOLLOW: refuse a pre-planted symlink at the temp path.
        #[cfg(target_os = "linux")]
        opts.custom_flags(0o400000); // O_NOFOLLOW on Linux
        #[cfg(target_os = "macos")]
        opts.custom_flags(0x0100); // O_NOFOLLOW on macOS
    }
    let mut file = opts
        .open(path)
        .map_err(|e| format!("cannot create {}: {}", path.display(), e))?;
    // fchmod after open: the mode above is creation-only and umask
    // could only narrow it, but be explicit (M14).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("cannot set permissions on {}: {}", path.display(), e))?;
    }
    file.write_all(bytes)
        .map_err(|e| format!("cannot write {}: {}", path.display(), e))?;
    file.sync_all()
        .map_err(|e| format!("cannot sync {}: {}", path.display(), e))?;
    Ok(())
}

#[cfg(unix)]
fn sync_dir(dir: &Path) -> Result<(), String> {
    // Best effort durability for the rename; some filesystems
    // refuse directory fsync, and that must not fail the save.
    if let Ok(f) = std::fs::File::open(dir) {
        let _ = f.sync_all();
    }
    Ok(())
}

#[cfg(not(unix))]
fn sync_dir(_dir: &Path) -> Result<(), String> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "yuanqi-gui-config-test-{}-{}",
            std::process::id(),
            tag
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn debug_never_shows_tokens() {
        let mut cfg = GuiConfig::default();
        cfg.token = "super-secret-client-token-value".to_string();
        cfg.operator_token = "super-secret-operator-token-value".to_string();
        let shown = format!("{:?}", cfg);
        assert!(!shown.contains("super-secret"));
        assert!(shown.contains("<redacted>"));
    }

    #[test]
    fn broken_file_is_moved_aside_not_overwritten() {
        let dir = temp_dir("broken");
        let path = dir.join("gui.toml");
        std::fs::write(&path, "token = [unclosed\n").unwrap();
        let loaded = GuiConfig::load_from(&path);
        assert!(!loaded.save_blocked);
        assert!(loaded.warning.is_some());
        assert!(!path.exists());
        let bak = dir.join("gui.toml.bak");
        assert_eq!(
            std::fs::read_to_string(&bak).unwrap(),
            "token = [unclosed\n"
        );
        // Saving defaults now creates a fresh file; .bak untouched.
        loaded.config.save_to(&path, &loaded.unknown).unwrap();
        assert_eq!(
            std::fs::read_to_string(&bak).unwrap(),
            "token = [unclosed\n"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unknown_keys_survive_a_save() {
        let dir = temp_dir("unknown");
        let path = dir.join("gui.toml");
        std::fs::write(
            &path,
            "server = \"example.invalid:7000\"\nfuture_option = 42\n",
        )
        .unwrap();
        let loaded = GuiConfig::load_from(&path);
        assert!(loaded.unknown.contains_key("future_option"));
        let mut cfg = loaded.config;
        cfg.client_name = "renamed".to_string();
        cfg.save_to(&path, &loaded.unknown).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("future_option = 42"), "got: {}", text);
        assert!(text.contains("renamed"), "got: {}", text);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn saved_file_and_dir_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("perms").join("app");
        let path = dir.join("gui.toml");
        // Pre-existing loose file must come back 0600 after save.
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(&path, "server = \"127.0.0.1:7000\"\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        GuiConfig::default()
            .save_to(&path, &toml::Table::new())
            .unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let dmode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(dmode, 0o700);
        let _ = std::fs::remove_dir_all(dir.parent().unwrap());
    }

    #[test]
    fn effective_operator_token_trims_and_falls_back() {
        let mut cfg = GuiConfig::default();
        cfg.token = "  client-token  ".to_string();
        assert_eq!(cfg.client_token(), "client-token");
        assert_eq!(cfg.effective_operator_token(), "client-token");
        cfg.operator_token = " operator-token ".to_string();
        assert_eq!(cfg.effective_operator_token(), "operator-token");
    }
}
