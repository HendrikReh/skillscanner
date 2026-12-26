//! Run the real CLI or service with an inherited network restriction. An attempted
//! connection must be visible even when the program would handle a normal error.
use std::{path::Path, process::Command};

#[cfg(target_os = "macos")]
pub const SIGNAL: i32 = 9; // SIGKILL
#[cfg(target_os = "linux")]
pub const SIGNAL: i32 = rustix::process::Signal::SYS.as_raw();

#[cfg(target_os = "macos")]
fn restricted(program: &str, socket: Option<&Path>) -> Command {
    let mut rules = "(version 1)(allow default)(deny network* (with send-signal SIGKILL))".to_owned();
    if let Some(socket) = socket {
        rules.push_str(&format!("(allow network* (literal \"{}\"))", socket.display()));
    }
    let mut command = Command::new("/usr/bin/sandbox-exec");
    command.args(["-p", &rules, program]);
    command
}

#[cfg(target_os = "linux")]
fn restricted(program: &str, _socket: Option<&Path>) -> Command {
    let mut command = Command::new("/usr/bin/python3");
    command.args(["-I", "-c", include_str!("no_network.py"), program]);
    command
}

pub fn command(program: &str, home: &Path, socket: Option<&Path>) -> Command {
    let mut command = restricted(program, socket);
    command.env_clear().env("HOME", home).env("PATH", "/usr/bin:/bin");
    // Otherwise an AI review would stop before it needs the network.
    command.env("ANTHROPIC_API_KEY", "made-up");
    command
}
