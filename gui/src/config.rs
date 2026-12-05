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
//! Multiple named profiles (配置档案) live in the same file: the
//! flat top-level keys always mirror the active profile (so an
//! older GUI still reads a sensible config), `active_profile`
//! names it, and `[[profiles]]` holds every profile. A file
//! without `profiles` (the old single-config layout) migrates to
//! one profile named 默认 on load. Tokens stay in this 0600 file
//! only: never logged, never committed.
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
use yuanqi_shenkong::conncode::{CodeRole, ConnectionCode};
use yuanqi_shenkong::tls::Fingerprint;

/// GUI settings, persisted between runs.
#[derive(Clone, Serialize, Deserialize, PartialEq)]
pub struct GuiConfig {
    /// Connection code (yq1.…): the one-string setup. When set, it
    /// is the source of truth for server / fingerprint / token(s)
    /// (applied on paste and again at connect time); clear it to
    /// use the manual advanced fields instead. Contains the token:
    /// stored only in this 0600 file, never logged.
    #[serde(default)]
    pub connection_code: String,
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
    /// UDP forward specs, same syntax as `forwards`.
    #[serde(default)]
    pub udp_forwards: Vec<String>,
    /// HTTP domain specs, `domain:local-host:local-port`.
    #[serde(default)]
    pub http_domains: Vec<String>,
    /// HTTPS domain specs (SNI passthrough), same syntax.
    #[serde(default)]
    pub https_domains: Vec<String>,
    /// Self-imposed bandwidth limit, bytes/second per direction.
    /// Empty or "0" means unlimited.
    #[serde(default)]
    pub rate_limit_bps: String,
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
    /// Allow clipboard text sync with operators while this
    /// machine runs as a client. Default off; the operator must
    /// also turn it on per session.
    #[serde(default)]
    pub clipboard_enabled: bool,
    /// Opt in to P2P direct links from operators while this
    /// machine runs as a client. Default off; the operator must
    /// also opt in. Failure falls back to relay.
    #[serde(default)]
    pub p2p_client_enabled: bool,
    /// Opt in to P2P direct links to clients while operating.
    /// Default off; the client must also opt in.
    #[serde(default)]
    pub p2p_operator_enabled: bool,
    /// Desktop capture rate (1-60 fps) when sharing / viewing.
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
    /// Expected TLS server fingerprint pin, `SHA256:AA:BB:...`.
    /// Empty means no explicit pin: public-CA verification, else
    /// confirmed-first-use against the known-hosts file. Applies
    /// to both the operator and this-machine client connections.
    #[serde(default)]
    pub tls_fingerprint: String,
    /// Custom CA bundle PEM path for strict TLS verification.
    /// Empty means the built-in public root store.
    #[serde(default)]
    pub tls_ca_cert: String,
    /// Name to verify the server certificate against, when it
    /// differs from the endpoint host. Empty means derive it from
    /// the server address.
    #[serde(default)]
    pub tls_server_name: String,
    /// Known-hosts file holding confirmed server fingerprints.
    /// Empty means the core default (`known_hosts.toml` in the OS
    /// config directory).
    #[serde(default)]
    pub tls_known_hosts: String,
    /// mTLS client certificate chain PEM path. Empty means no
    /// client certificate is presented. Must be set together with
    /// `tls_client_key`. Applies to both roles.
    #[serde(default)]
    pub tls_client_cert: String,
    /// mTLS client private key PEM path. The file itself is never
    /// read by the GUI settings layer beyond existence checks;
    /// its contents never enter the settings file.
    #[serde(default)]
    pub tls_client_key: String,
}

/// Manual Debug: tokens must never be printable (L6).
impl std::fmt::Debug for GuiConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GuiConfig")
            .field("connection_code", &redacted(&self.connection_code))
            .field("server", &self.server)
            .field("token", &redacted(&self.token))
            .field("operator_token", &redacted(&self.operator_token))
            .field("client_name", &self.client_name)
            .field("file_root", &self.file_root)
            .field("forwards", &self.forwards)
            .field("udp_forwards", &self.udp_forwards)
            .field("http_domains", &self.http_domains)
            .field("https_domains", &self.https_domains)
            .field("rate_limit_bps", &self.rate_limit_bps)
            .field("shell_enabled", &self.shell_enabled)
            .field("files_enabled", &self.files_enabled)
            .field("desktop_enabled", &self.desktop_enabled)
            .field("clipboard_enabled", &self.clipboard_enabled)
            .field("p2p_client_enabled", &self.p2p_client_enabled)
            .field("p2p_operator_enabled", &self.p2p_operator_enabled)
            .field("desktop_fps", &self.desktop_fps)
            .field("desktop_quality", &self.desktop_quality)
            .field("desktop_format", &self.desktop_format)
            .field("shell", &self.shell)
            .field("tls_fingerprint", &self.tls_fingerprint)
            .field("tls_ca_cert", &self.tls_ca_cert)
            .field("tls_server_name", &self.tls_server_name)
            .field("tls_known_hosts", &self.tls_known_hosts)
            .field("tls_client_cert", &self.tls_client_cert)
            .field("tls_client_key", &self.tls_client_key)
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
    30
}
fn default_desktop_quality() -> u8 {
    70
}
fn default_desktop_format() -> String {
    "diff".to_string()
}
fn default_shell() -> String {
    "auto".to_string()
}

impl Default for GuiConfig {
    fn default() -> Self {
        GuiConfig {
            connection_code: String::new(),
            server: default_server(),
            token: String::new(),
            operator_token: String::new(),
            client_name: default_client_name(),
            file_root: default_file_root(),
            forwards: Vec::new(),
            udp_forwards: Vec::new(),
            http_domains: Vec::new(),
            https_domains: Vec::new(),
            rate_limit_bps: String::new(),
            shell_enabled: false,
            files_enabled: false,
            desktop_enabled: false,
            clipboard_enabled: false,
            p2p_client_enabled: false,
            p2p_operator_enabled: false,
            desktop_fps: default_desktop_fps(),
            desktop_quality: default_desktop_quality(),
            desktop_format: default_desktop_format(),
            shell: default_shell(),
            tls_fingerprint: String::new(),
            tls_ca_cert: String::new(),
            tls_server_name: String::new(),
            tls_known_hosts: String::new(),
            tls_client_cert: String::new(),
            tls_client_key: String::new(),
        }
    }
}

/// Keys this version understands; anything else in the file is an
/// unknown key and is preserved verbatim across saves.
const KNOWN_KEYS: &[&str] = &[
    "connection_code",
    "server",
    "token",
    "operator_token",
    "client_name",
    "file_root",
    "forwards",
    "udp_forwards",
    "http_domains",
    "https_domains",
    "rate_limit_bps",
    "shell_enabled",
    "files_enabled",
    "desktop_enabled",
    "clipboard_enabled",
    "p2p_client_enabled",
    "p2p_operator_enabled",
    "desktop_fps",
    "desktop_quality",
    "desktop_format",
    "shell",
    "tls_fingerprint",
    "tls_ca_cert",
    "tls_server_name",
    "tls_known_hosts",
    "tls_client_cert",
    "tls_client_key",
    "profiles",
    "active_profile",
];

/// Name of the profile an old single-config file migrates to.
pub const DEFAULT_PROFILE_NAME: &str = "默认";
/// Hard cap on profiles, so the file and the picker stay sane.
pub const MAX_PROFILES: usize = 32;

/// One named configuration profile: a full settings snapshot.
/// Debug is redacted through `GuiConfig`'s manual impl.
#[derive(Clone, Serialize, Deserialize, PartialEq)]
pub struct Profile {
    pub name: String,
    #[serde(flatten)]
    pub config: GuiConfig,
}

impl std::fmt::Debug for Profile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Profile")
            .field("name", &self.name)
            .field("config", &self.config)
            .finish()
    }
}

/// The profile list plus which one is active. Invariants: at
/// least one profile, names unique and valid, `active` in range.
/// Every mutator preserves them or returns an error unchanged.
#[derive(Clone, Debug, PartialEq)]
pub struct ProfileStore {
    profiles: Vec<Profile>,
    active: usize,
}

impl ProfileStore {
    /// One profile (the migration / first-run shape).
    pub fn single(name: &str, config: GuiConfig) -> ProfileStore {
        ProfileStore {
            profiles: vec![Profile {
                name: name.to_string(),
                config,
            }],
            active: 0,
        }
    }

    /// Build from a loaded list, repairing the active index and
    /// dropping duplicate/invalid names. None when nothing usable
    /// remains (caller falls back to migrating the flat config).
    pub fn from_loaded(profiles: Vec<Profile>, active_name: Option<&str>) -> Option<ProfileStore> {
        let mut kept: Vec<Profile> = Vec::new();
        for profile in profiles {
            let name = profile.name.trim().to_string();
            if validate_profile_name(&name).is_err()
                || kept.iter().any(|p: &Profile| p.name == name)
                || kept.len() >= MAX_PROFILES
            {
                continue;
            }
            kept.push(Profile { name, ..profile });
        }
        if kept.is_empty() {
            return None;
        }
        let active = active_name
            .and_then(|name| kept.iter().position(|p| p.name == name.trim()))
            .unwrap_or(0);
        Some(ProfileStore {
            profiles: kept,
            active,
        })
    }

    pub fn names(&self) -> Vec<&str> {
        self.profiles.iter().map(|p| p.name.as_str()).collect()
    }

    pub fn len(&self) -> usize {
        self.profiles.len()
    }

    pub fn active_index(&self) -> usize {
        self.active
    }

    pub fn active_name(&self) -> &str {
        &self.profiles[self.active].name
    }

    pub fn active_config(&self) -> &GuiConfig {
        &self.profiles[self.active].config
    }

    /// Fold the working copy back into the active slot.
    pub fn update_active(&mut self, config: &GuiConfig) {
        self.profiles[self.active].config = config.clone();
    }

    fn check_new_name(&self, name: &str, except: Option<usize>) -> Result<String, String> {
        let name = name.trim().to_string();
        validate_profile_name(&name)?;
        if self
            .profiles
            .iter()
            .enumerate()
            .any(|(i, p)| Some(i) != except && p.name == name)
        {
            return Err(format!(
                "档案名已存在 profile name already exists: {}",
                name
            ));
        }
        Ok(name)
    }

    /// Add a profile (not switched to); returns its index.
    pub fn add(&mut self, name: &str, config: GuiConfig) -> Result<usize, String> {
        if self.profiles.len() >= MAX_PROFILES {
            return Err(format!(
                "档案最多 {} 个 at most {} profiles",
                MAX_PROFILES, MAX_PROFILES
            ));
        }
        let name = self.check_new_name(name, None)?;
        self.profiles.push(Profile { name, config });
        Ok(self.profiles.len() - 1)
    }

    pub fn rename(&mut self, index: usize, name: &str) -> Result<(), String> {
        if index >= self.profiles.len() {
            return Err("档案不存在 profile does not exist".to_string());
        }
        let name = self.check_new_name(name, Some(index))?;
        self.profiles[index].name = name;
        Ok(())
    }

    /// Delete a profile. The last one cannot be deleted; deleting
    /// the active one activates its neighbour.
    pub fn delete(&mut self, index: usize) -> Result<(), String> {
        if index >= self.profiles.len() {
            return Err("档案不存在 profile does not exist".to_string());
        }
        if self.profiles.len() == 1 {
            return Err("至少保留一个档案 keep at least one profile".to_string());
        }
        self.profiles.remove(index);
        if self.active > index {
            self.active -= 1;
        } else if self.active == index && self.active >= self.profiles.len() {
            self.active = self.profiles.len() - 1;
        }
        Ok(())
    }

    pub fn switch(&mut self, index: usize) -> Result<(), String> {
        if index >= self.profiles.len() {
            return Err("档案不存在 profile does not exist".to_string());
        }
        self.active = index;
        Ok(())
    }

    /// Persist every profile plus the flat active mirror.
    pub fn save(&self, unknown: &toml::Table) -> Result<(), String> {
        let Some(path) = GuiConfig::path() else {
            return Err("OS config directory unknown; cannot save settings".to_string());
        };
        self.save_to(&path, unknown)
    }

    pub fn save_to(&self, path: &Path, unknown: &toml::Table) -> Result<(), String> {
        let mut table = match toml::Value::try_from(self.active_config().clone()) {
            Ok(toml::Value::Table(t)) => t,
            Ok(_) => return Err("settings did not serialize to a table".to_string()),
            Err(e) => return Err(format!("cannot serialize settings: {}", e)),
        };
        table.insert(
            "active_profile".to_string(),
            toml::Value::String(self.active_name().to_string()),
        );
        let profiles = toml::Value::try_from(&self.profiles)
            .map_err(|e| format!("cannot serialize profiles: {}", e))?;
        table.insert("profiles".to_string(), profiles);
        for (key, value) in unknown {
            table.entry(key.clone()).or_insert_with(|| value.clone());
        }
        write_settings_table(path, &table)
    }
}

/// Profile names: 1-64 chars, no control characters.
pub fn validate_profile_name(name: &str) -> Result<(), String> {
    let name = name.trim();
    if name.is_empty() {
        return Err("档案名不能为空 profile name must not be empty".to_string());
    }
    if name.chars().count() > 64 {
        return Err("档案名最长 64 字 profile name is at most 64 characters".to_string());
    }
    if name.chars().any(|c| c.is_control()) {
        return Err(
            "档案名不能含控制字符 profile name must not contain control characters".to_string(),
        );
    }
    Ok(())
}

/// Validated TLS settings snapshot handed to the backend for one
/// operator connect / client start. `None` fields mean the core
/// defaults (public roots, endpoint-derived server name, default
/// known-hosts path, no explicit pin). Contains no secrets: a
/// fingerprint is public by design.
#[derive(Clone, Debug, PartialEq)]
pub struct TlsSettings {
    pub fingerprint: Option<Fingerprint>,
    pub ca_cert: Option<PathBuf>,
    pub server_name: Option<String>,
    pub known_hosts: Option<PathBuf>,
    /// mTLS client certificate chain PEM, when configured.
    pub client_cert: Option<PathBuf>,
    /// mTLS client private key PEM, when configured.
    pub client_key: Option<PathBuf>,
}

/// Parse the expected-fingerprint field: empty means no explicit
/// pin, anything else must be a real SHA-256 fingerprint (the core
/// parser accepts an optional `SHA256:` prefix and optional
/// colons). The error says exactly what shape is expected.
pub fn parse_tls_fingerprint(text: &str) -> Result<Option<Fingerprint>, String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    trimmed.parse::<Fingerprint>().map(Some).map_err(|_| {
        "TLS 指纹格式不对：应为 SHA256:AA:BB:…（64 位十六进制，服务端启动时会打印）\
         invalid TLS fingerprint: expected SHA256:AA:BB:... (64 hex digits, \
         printed by the server at startup)"
            .to_string()
    })
}

fn non_empty_string(text: &str) -> Option<String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn non_empty_path(text: &str) -> Option<PathBuf> {
    non_empty_string(text).map(PathBuf::from)
}

/// Result of loading the settings file.
pub struct LoadedConfig {
    /// Working copy: the active profile's settings.
    pub config: GuiConfig,
    /// All profiles; `config` mirrors the active one.
    pub profiles: ProfileStore,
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
            profiles: ProfileStore::single(DEFAULT_PROFILE_NAME, GuiConfig::default()),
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

    /// Decode `connection_code` (if set) and fill server /
    /// fingerprint / token fields from it. `want_operator` checks
    /// the role hint for the connection being started (`None` =
    /// just filling fields, any role). Returns the role, or `None`
    /// when no code is set (manual advanced fields apply). An
    /// invalid code is an error, never a silent fallback to stale
    /// manual fields: clear the code to go manual.
    pub fn apply_connection_code(
        &mut self,
        want_operator: Option<bool>,
    ) -> Result<Option<CodeRole>, String> {
        let text = self.connection_code.trim().to_string();
        if text.is_empty() {
            return Ok(None);
        }
        let code = ConnectionCode::decode(&text).map_err(|e| e.to_string())?;
        if let Some(want_operator) = want_operator {
            let allowed = if want_operator {
                code.role.allows_operator()
            } else {
                code.role.allows_client()
            };
            // A mismatched code still allows a separately-set
            // manual token for that role (dual-token profile:
            // client code pasted, operator token typed by hand).
            let manual_token = if want_operator {
                self.operator_token.trim()
            } else {
                self.token.trim()
            };
            if !allowed && (manual_token.is_empty() || manual_token == code.token) {
                return Err(format!(
                    "这是{}连接码，不能{}。请向服务端要对的连接码，或清空连接码后在高级设置里手动填。\
                     This is a {} connection code and cannot be used {}.",
                    match code.role {
                        CodeRole::Client => "客户端",
                        CodeRole::Operator => "操作端",
                        CodeRole::Any => "单 token",
                    },
                    if want_operator {
                        "当操作端用"
                    } else {
                        "当客户端用"
                    },
                    code.role.as_str(),
                    if want_operator {
                        "as an operator"
                    } else {
                        "as a client"
                    }
                ));
            }
        }
        self.server = code.server.clone();
        self.tls_fingerprint = code.fingerprint.to_string();
        match code.role {
            CodeRole::Any => {
                // Single token: operator falls back to the client
                // token, so the separate field must not hold a
                // stale different value.
                self.token = code.token.clone();
                self.operator_token = String::new();
            }
            CodeRole::Client => {
                self.token = code.token.clone();
                if self.operator_token.trim() == code.token {
                    self.operator_token = String::new();
                }
            }
            CodeRole::Operator => {
                self.operator_token = code.token.clone();
                if self.token.trim() == code.token {
                    self.token = String::new();
                }
            }
        }
        Ok(Some(code.role))
    }

    /// Validate the TLS fields and snapshot them for one connect /
    /// client start. Empty (or whitespace-only) optional fields
    /// become `None` — the core defaults. A malformed fingerprint
    /// or a CA path that is not an existing file is a clear error
    /// here, before any connection is attempted, instead of a
    /// cryptic handshake failure later. The snapshot is taken at
    /// connect time, so editing the fields mid-connection only
    /// affects the next connection.
    pub fn tls_settings(&self) -> Result<TlsSettings, String> {
        let fingerprint = parse_tls_fingerprint(&self.tls_fingerprint)?;
        let ca_cert = non_empty_path(&self.tls_ca_cert);
        if let Some(path) = &ca_cert {
            if !path.is_file() {
                return Err(format!(
                    "TLS CA 证书文件不存在 CA certificate file not found: {}",
                    path.display()
                ));
            }
        }
        let client_cert = non_empty_path(&self.tls_client_cert);
        let client_key = non_empty_path(&self.tls_client_key);
        match (&client_cert, &client_key) {
            (Some(cert), Some(key)) => {
                if !cert.is_file() {
                    return Err(format!(
                        "mTLS 客户端证书文件不存在 client certificate file not found: {}",
                        cert.display()
                    ));
                }
                if !key.is_file() {
                    return Err(format!(
                        "mTLS 客户端私钥文件不存在 client key file not found: {}",
                        key.display()
                    ));
                }
            }
            (None, None) => {}
            _ => {
                return Err("mTLS 客户端证书和私钥必须一起填（或都留空）\
                     client certificate and key must be set together (or both empty)"
                    .to_string())
            }
        }
        Ok(TlsSettings {
            fingerprint,
            ca_cert,
            server_name: non_empty_string(&self.tls_server_name),
            known_hosts: non_empty_path(&self.tls_known_hosts),
            client_cert,
            client_key,
        })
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
        let active_name = table
            .get("active_profile")
            .and_then(|v| v.as_str())
            .map(|v| v.to_string());
        let loaded_profiles = table
            .get("profiles")
            .cloned()
            .and_then(|v| v.try_into::<Vec<Profile>>().ok());
        match toml::Value::Table(table).try_into::<GuiConfig>() {
            Ok(flat) => {
                // Profiles are the source of truth when present;
                // the flat keys mirror the active one for older
                // GUIs. No profiles => old single-config file,
                // migrated to one 默认 profile.
                let profiles = loaded_profiles
                    .and_then(|list| ProfileStore::from_loaded(list, active_name.as_deref()))
                    .unwrap_or_else(|| ProfileStore::single(DEFAULT_PROFILE_NAME, flat.clone()));
                let config = profiles.active_config().clone();
                LoadedConfig {
                    config,
                    profiles,
                    warning: join_warnings(warnings),
                    unknown,
                    save_blocked: false,
                }
            }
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
    #[cfg(test)]
    pub fn save_to(&self, path: &Path, unknown: &toml::Table) -> Result<(), String> {
        let mut table = match toml::Value::try_from(self.clone()) {
            Ok(toml::Value::Table(t)) => t,
            Ok(_) => return Err("settings did not serialize to a table".to_string()),
            Err(e) => return Err(format!("cannot serialize settings: {}", e)),
        };
        for (key, value) in unknown {
            table.entry(key.clone()).or_insert_with(|| value.clone());
        }
        write_settings_table(path, &table)
    }
}

/// Serialize + atomically write the settings table (0600 temp
/// file in the same directory, fsync, rename). Shared by the
/// flat save and the profile save.
fn write_settings_table(path: &Path, table: &toml::Table) -> Result<(), String> {
    let text = toml::to_string_pretty(&toml::Value::Table(table.clone()))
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
        let cfg = GuiConfig {
            token: "super-secret-client-token-value".to_string(),
            operator_token: "super-secret-operator-token-value".to_string(),
            ..Default::default()
        };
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
        let mut cfg = GuiConfig {
            token: "  client-token  ".to_string(),
            ..Default::default()
        };
        assert_eq!(cfg.client_token(), "client-token");
        assert_eq!(cfg.effective_operator_token(), "client-token");
        cfg.operator_token = " operator-token ".to_string();
        assert_eq!(cfg.effective_operator_token(), "operator-token");
    }

    #[test]
    fn connection_code_fills_fields_by_role() {
        let fp: Fingerprint = TEST_FP.parse().unwrap();
        let token = "gui-code-token-0123456789-abcdefghijklmnop";
        // Any (single-token): both roles from one code.
        let code = ConnectionCode::new("example.com:7000", fp, token, CodeRole::Any).unwrap();
        let mut cfg = GuiConfig {
            connection_code: code.encode(),
            operator_token: "stale-operator-token-0123456789-abcdef".to_string(),
            ..Default::default()
        };
        assert_eq!(
            cfg.apply_connection_code(Some(true)).unwrap(),
            Some(CodeRole::Any)
        );
        assert_eq!(cfg.server, "example.com:7000");
        assert_eq!(cfg.client_token(), token);
        assert_eq!(cfg.effective_operator_token(), token);
        assert_eq!(cfg.tls_fingerprint, TEST_FP);
        // Operator code cannot start the client, and vice versa.
        let op_code =
            ConnectionCode::new("example.com:7000", fp, token, CodeRole::Operator).unwrap();
        cfg.connection_code = op_code.encode();
        assert!(cfg.apply_connection_code(Some(false)).is_err());
        assert_eq!(
            cfg.apply_connection_code(Some(true)).unwrap(),
            Some(CodeRole::Operator)
        );
        // Invalid code errors instead of falling back; empty = manual.
        cfg.connection_code = "yq1.truncated".to_string();
        assert!(cfg.apply_connection_code(None).is_err());
        cfg.connection_code = String::new();
        assert_eq!(cfg.apply_connection_code(None).unwrap(), None);
        // Debug never prints the code (it contains the token).
        cfg.connection_code = code.encode();
        assert!(!format!("{:?}", cfg).contains(token));
    }

    #[test]
    fn generated_token_and_code_survive_save_and_reload() {
        // Save-to-profile persistence: a generated token and a
        // connection code written by one run are auto-loaded by
        // the next (active profile included).
        let dir = temp_dir("gen-save");
        let path = dir.join("gui.toml");
        let token = yuanqi_shenkong::config::generate_token().unwrap();
        assert_eq!(token.chars().count(), 32);
        let fp: Fingerprint = TEST_FP.parse().unwrap();
        let code = ConnectionCode::new("example.com:7000", fp, &token, CodeRole::Any).unwrap();
        let cfg = GuiConfig {
            connection_code: code.encode(),
            token: token.clone(),
            ..Default::default()
        };
        let store = ProfileStore::single("家里", cfg);
        store.save_to(&path, &toml::Table::new()).unwrap();
        let loaded = GuiConfig::load_from(&path);
        assert_eq!(loaded.profiles.active_name(), "家里");
        assert_eq!(loaded.config.token, token);
        assert_eq!(loaded.config.connection_code, code.encode());
        let _ = std::fs::remove_dir_all(dir.parent().unwrap());
    }

    const TEST_FP: &str = "SHA256:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:\
                           AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99";

    #[test]
    fn tls_fields_default_empty_for_old_config_files() {
        // A gui.toml written before TLS existed has none of the
        // tls_* keys; it must load with empty fields (core
        // defaults), not fail or invent a pin.
        let dir = temp_dir("tls-old");
        let path = dir.join("gui.toml");
        std::fs::write(
            &path,
            "server = \"example.invalid:7000\"\nclient_name = \"old\"\n",
        )
        .unwrap();
        let loaded = GuiConfig::load_from(&path);
        assert_eq!(loaded.config.tls_fingerprint, "");
        assert_eq!(loaded.config.tls_ca_cert, "");
        assert_eq!(loaded.config.tls_server_name, "");
        assert_eq!(loaded.config.tls_known_hosts, "");
        assert_eq!(
            loaded.config.tls_settings().unwrap(),
            TlsSettings {
                fingerprint: None,
                ca_cert: None,
                server_name: None,
                known_hosts: None,
                client_cert: None,
                client_key: None,
            }
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tls_fields_round_trip_through_save_and_load() {
        let dir = temp_dir("tls-roundtrip");
        let path = dir.join("gui.toml");
        let cfg = GuiConfig {
            tls_fingerprint: TEST_FP.to_string(),
            tls_ca_cert: "/tmp/example-ca.pem".to_string(),
            tls_server_name: "tls.example.invalid".to_string(),
            tls_known_hosts: "/tmp/example-known-hosts.toml".to_string(),
            ..Default::default()
        };
        cfg.save_to(&path, &toml::Table::new()).unwrap();
        let loaded = GuiConfig::load_from(&path);
        assert_eq!(loaded.config, cfg);
        // Known keys must not leak into the unknown-key bucket.
        assert!(loaded.unknown.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tls_settings_trim_and_map_empty_to_none() {
        let cfg = GuiConfig {
            tls_fingerprint: format!("  {}  ", TEST_FP),
            tls_server_name: "  tls.example.invalid ".to_string(),
            tls_known_hosts: "  /tmp/kh.toml ".to_string(),
            ..Default::default()
        };
        let settings = cfg.tls_settings().unwrap();
        assert_eq!(
            settings.fingerprint.map(|fp| fp.to_string()).as_deref(),
            Some(TEST_FP)
        );
        assert_eq!(settings.server_name.as_deref(), Some("tls.example.invalid"));
        assert_eq!(settings.known_hosts, Some(PathBuf::from("/tmp/kh.toml")));
        assert_eq!(settings.ca_cert, None);

        let cfg = GuiConfig {
            tls_fingerprint: "   ".to_string(),
            tls_ca_cert: " ".to_string(),
            tls_server_name: "\t".to_string(),
            tls_known_hosts: String::new(),
            ..Default::default()
        };
        let settings = cfg.tls_settings().unwrap();
        assert_eq!(settings.fingerprint, None);
        assert_eq!(settings.ca_cert, None);
        assert_eq!(settings.server_name, None);
        assert_eq!(settings.known_hosts, None);
    }

    #[test]
    fn tls_settings_reject_bad_fingerprint_and_missing_ca() {
        let mut cfg = GuiConfig::default();
        for bad in ["SHA256:AA:BB", "not-a-fingerprint", "SHA256:ZZ:ZZ"] {
            cfg.tls_fingerprint = bad.to_string();
            let err = cfg.tls_settings().unwrap_err();
            assert!(err.contains("SHA256:AA:BB"), "got: {}", err);
        }
        cfg.tls_fingerprint = String::new();
        cfg.tls_ca_cert = "/nonexistent-dir-xyz/ca.pem".to_string();
        let err = cfg.tls_settings().unwrap_err();
        assert!(err.contains("CA"), "got: {}", err);

        // An existing file passes (contents are the core's job).
        let dir = temp_dir("tls-ca");
        let ca = dir.join("ca.pem");
        std::fs::write(&ca, "placeholder\n").unwrap();
        cfg.tls_ca_cert = ca.display().to_string();
        assert_eq!(cfg.tls_settings().unwrap().ca_cert, Some(ca));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mtls_fields_default_empty_and_validate_together() {
        // Old gui.toml without the mTLS keys loads empty.
        let dir = temp_dir("mtls-old");
        let path = dir.join("gui.toml");
        std::fs::write(&path, "server = \"example.invalid:7000\"\n").unwrap();
        let loaded = GuiConfig::load_from(&path);
        assert_eq!(loaded.config.tls_client_cert, "");
        assert_eq!(loaded.config.tls_client_key, "");
        let settings = loaded.config.tls_settings().unwrap();
        assert_eq!(settings.client_cert, None);
        assert_eq!(settings.client_key, None);

        // Only one of the pair is a clear error.
        let mut cfg = GuiConfig {
            tls_client_cert: "/tmp/client-cert.pem".to_string(),
            ..Default::default()
        };
        let err = cfg.tls_settings().unwrap_err();
        assert!(err.contains("mTLS"), "got: {}", err);
        cfg.tls_client_cert = String::new();
        cfg.tls_client_key = "/tmp/client-key.pem".to_string();
        assert!(cfg.tls_settings().is_err());

        // Both set but missing on disk is a clear error naming the file.
        cfg.tls_client_cert = "/nonexistent-dir-xyz/client-cert.pem".to_string();
        cfg.tls_client_key = "/nonexistent-dir-xyz/client-key.pem".to_string();
        let err = cfg.tls_settings().unwrap_err();
        assert!(err.contains("client certificate"), "got: {}", err);

        // Both existing files pass through (contents are the core's job)
        // and round-trip through save/load as known keys.
        let cert = dir.join("client-cert.pem");
        let key = dir.join("client-key.pem");
        std::fs::write(&cert, "placeholder\n").unwrap();
        std::fs::write(&key, "placeholder\n").unwrap();
        cfg.tls_client_cert = cert.display().to_string();
        cfg.tls_client_key = key.display().to_string();
        let settings = cfg.tls_settings().unwrap();
        assert_eq!(settings.client_cert, Some(cert));
        assert_eq!(settings.client_key, Some(key));
        cfg.save_to(&path, &toml::Table::new()).unwrap();
        let loaded = GuiConfig::load_from(&path);
        assert_eq!(loaded.config, cfg);
        assert!(loaded.unknown.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn old_single_config_migrates_to_default_profile() {
        let dir = temp_dir("profile-migrate");
        let path = dir.join("gui.toml");
        std::fs::write(
            &path,
            "server = \"example.invalid:7000\"\nclient_name = \"old\"\n",
        )
        .unwrap();
        let loaded = GuiConfig::load_from(&path);
        assert_eq!(loaded.profiles.len(), 1);
        assert_eq!(loaded.profiles.active_name(), DEFAULT_PROFILE_NAME);
        assert_eq!(loaded.config.server, "example.invalid:7000");
        assert_eq!(loaded.config.client_name, "old");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn profile_add_rename_switch_delete() {
        let mut store = ProfileStore::single("默认", GuiConfig::default());
        let work = GuiConfig {
            server: "work.invalid:7000".to_string(),
            ..Default::default()
        };
        let idx = store.add("公司", work).unwrap();
        assert_eq!(idx, 1);
        // Duplicate and invalid names are refused, store unchanged.
        assert!(store.add("公司", GuiConfig::default()).is_err());
        assert!(store.add("  ", GuiConfig::default()).is_err());
        assert!(store.add("bad\nname", GuiConfig::default()).is_err());
        assert_eq!(store.len(), 2);
        store.switch(idx).unwrap();
        assert_eq!(store.active_name(), "公司");
        assert_eq!(store.active_config().server, "work.invalid:7000");
        store.rename(idx, "办公室").unwrap();
        assert_eq!(store.active_name(), "办公室");
        assert!(store.rename(idx, "默认").is_err());
        assert!(store.switch(99).is_err());
        // Deleting the active profile activates the neighbour.
        store.delete(idx).unwrap();
        assert_eq!(store.len(), 1);
        assert_eq!(store.active_name(), "默认");
        // The last profile cannot be deleted.
        assert!(store.delete(0).is_err());
        assert_eq!(store.len(), 1);
    }

    #[test]
    fn profiles_round_trip_through_file() {
        let dir = temp_dir("profile-roundtrip");
        let path = dir.join("gui.toml");
        let mut store = ProfileStore::single(
            "默认",
            GuiConfig {
                server: "home.invalid:7000".to_string(),
                ..Default::default()
            },
        );
        let idx = store
            .add(
                "公司",
                GuiConfig {
                    server: "work.invalid:7000".to_string(),
                    clipboard_enabled: true,
                    ..Default::default()
                },
            )
            .unwrap();
        store.switch(idx).unwrap();
        store.save_to(&path, &toml::Table::new()).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        // Flat keys mirror the active profile for older GUIs.
        assert!(text.contains("work.invalid:7000"), "got: {}", text);
        assert!(text.contains("active_profile"), "got: {}", text);
        let loaded = GuiConfig::load_from(&path);
        assert_eq!(loaded.profiles, store);
        assert_eq!(loaded.config.server, "work.invalid:7000");
        assert!(loaded.config.clipboard_enabled);
        assert!(loaded.unknown.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn profile_debug_never_shows_tokens() {
        let store = ProfileStore::single(
            "默认",
            GuiConfig {
                token: "super-secret-client-token".to_string(),
                operator_token: "super-secret-operator-token".to_string(),
                ..Default::default()
            },
        );
        let shown = format!("{:?}", store);
        assert!(!shown.contains("super-secret"), "got: {}", shown);
    }

    #[test]
    fn fingerprint_field_accepts_core_spellings() {
        // Bare hex and lowercase, as a user might paste them.
        let bare: String = TEST_FP
            .trim_start_matches("SHA256:")
            .chars()
            .filter(|c| *c != ':')
            .collect::<String>()
            .to_lowercase();
        let parsed = parse_tls_fingerprint(&bare).unwrap().unwrap();
        assert_eq!(parsed.to_string(), TEST_FP);
        assert_eq!(parse_tls_fingerprint("").unwrap(), None);
        assert_eq!(parse_tls_fingerprint("  ").unwrap(), None);
    }
}
