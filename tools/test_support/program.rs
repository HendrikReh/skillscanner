//! Prepare an executable that a test can replace or run away from its usual neighbours.

use std::{path::Path, process::Command};

pub fn copy(source: &str, destination: &Path) {
    // A concurrent fork in this test process can briefly inherit an open writer.
    // Linux then rejects exec with ETXTBSY. Let a separate process own the writer
    // and wait for it to exit before launching the copy.
    let status = Command::new("/bin/cp").arg("-f").arg(source).arg(destination).status().unwrap();
    assert!(status.success(), "copying test executable failed: {status}");
}
