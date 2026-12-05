//! 元启深空 (yuanqi-shenkong) — library crate.
//!
//! The binary (`src/main.rs`) is a thin CLI wrapper around these
//! modules. The desktop GUI (`gui/`) builds on the same library, so
//! the protocol is implemented exactly once: the GUI speaks the same
//! frames as the CLI operator commands, through a persistent
//! [`session::OperatorSession`].

pub mod client;
pub mod clipboard;
pub mod config;
pub mod conncode;
pub mod dashboard;
pub mod desktop;
pub mod diff;
pub mod operator;
pub mod p2p;
pub mod protocol;
pub mod ratelimit;
pub mod server;
pub mod session;
pub mod sink;
pub mod stats;
pub mod tls;
pub mod vhost;
