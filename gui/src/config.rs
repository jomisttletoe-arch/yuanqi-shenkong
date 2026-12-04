//! GUI settings: server, token, forwards, client options.
//!
//! Stored as TOML in the OS config directory
//! (`~/.config/yuanqi-shenkong/gui.toml` on Linux,
//! `%APPDATA%\yuanqi-shenkong\gui.toml` on Windows). The file holds
//! a token, so it is written with owner-only permissions on Unix.
//! A `config.example.toml` with placeholders ships in `gui/`; never
//! commit the real file.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// GUI settings, persisted between runs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuiConfig {
    /// Server address, host:port.
    #[serde(default = "default_server")]
    pub server: String,
    /// Shared secret token.
    #[serde(default)]
    pub token: String,
    /// Display name this machine announces when running as a client.
    #[serde(default = "default_client_name")]
    pub client_name: String,
    /// File root for remote file access when running as a client.
    #[serde(default = "default_file_root")]
    pub file_root: String,
    /// Forward specs, `remote:local-host:local-port` (or `remote:local`).
    #[serde(default)]
    pub forwards: Vec<String>,
    /// Share this machine's screen when running as a client.
    #[serde(default)]
    pub desktop_enabled: bool,
    /// Desktop capture rate (1-30 fps) when sharing.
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
            client_name: default_client_name(),
            file_root: default_file_root(),
            forwards: Vec::new(),
            desktop_enabled: false,
            desktop_fps: default_desktop_fps(),
            desktop_quality: default_desktop_quality(),
            desktop_format: default_desktop_format(),
            shell: default_shell(),
        }
    }
}

impl GuiConfig {
    /// Path of the settings file, if the OS config dir is known.
    pub fn path() -> Option<PathBuf> {
        dirs::config_dir().map(|d| d.join("yuanqi-shenkong").join("gui.toml"))
    }

    /// Load the settings file; defaults when it is missing or broken
    /// (a broken file is reported on stderr, not fatal).
    pub fn load() -> GuiConfig {
        let Some(path) = Self::path() else {
            return GuiConfig::default();
        };
        match std::fs::read_to_string(&path) {
            Ok(text) => match toml::from_str::<GuiConfig>(&text) {
                Ok(cfg) => cfg,
                Err(e) => {
                    eprintln!("gui config {} is invalid ({}); using defaults", path.display(), e);
                    GuiConfig::default()
                }
            },
            Err(_) => GuiConfig::default(),
        }
    }

    /// Save the settings file (owner-only permissions on Unix).
    pub fn save(&self) {
        let Some(path) = Self::path() else {
            return;
        };
        if let Some(dir) = path.parent() {
            if std::fs::create_dir_all(dir).is_err() {
                return;
            }
        }
        let Ok(text) = toml::to_string_pretty(self) else {
            return;
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let _ = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&path)
                .and_then(|mut f| {
                    use std::io::Write;
                    f.write_all(text.as_bytes())
                });
        }
        #[cfg(not(unix))]
        {
            let _ = std::fs::write(&path, text);
        }
    }
}
