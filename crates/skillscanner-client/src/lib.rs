//! The engine, as seen through the socket of the background service.

mod connection;
mod gate;
mod service;

pub use connection::Connection;
pub use gate::answer;
pub use service::Service;

use std::path::{Path, PathBuf};

/// Where the service of this user listens.
pub fn socket_file(home: &Path) -> PathBuf {
    skillscanner_api::data_folder(home).join("service.sock")
}
