//! Starts one virtual machine and copies bytes between it and whoever started this program.
//!
//!     skillscanner-vm KERNEL SYSTEM SECONDS
//!
//! What comes from standard input goes to the program that listens in the machine, and its answers go
//! to standard output. The start of what the machine writes to its serial port goes to standard
//! error. Nothing of it is interpreted here.
//!
//! The machine has no disk, network, shared folder, screen or sound. This program gives up its own
//! rights before it starts the machine, connects to it once, and never accepts a connection. It ends,
//! and the machine with it, when standard input closes, when the time is up, or when the machine stops.

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
mod mac;

fn main() {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    mac::run();
    #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
    {
        eprintln!("This needs a Mac with an Apple processor.");
        std::process::exit(2);
    }
}
