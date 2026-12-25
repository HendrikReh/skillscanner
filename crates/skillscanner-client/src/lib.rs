//! The engine, as seen through the socket of the background service.

mod connection;
mod service;

pub use connection::Connection;
pub use service::Service;

use std::path::{Path, PathBuf};

/// Where the service of this user listens.
pub fn socket_file(home: &Path) -> PathBuf {
    let folder = if cfg!(target_os = "macos") {
        "Library/Application Support/Skillscanner"
    } else {
        ".local/state/skillscanner"
    };
    home.join(folder).join("service.sock")
}
