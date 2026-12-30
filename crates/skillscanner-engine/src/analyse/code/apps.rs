//! Identify changes to code at installed locations. A build artifact with
//! the same name elsewhere is common in packaging scripts.

use super::{Confidence, Recorder, Severity, UNKNOWN, Value};

pub(super) fn changes_signature(args: &[Value]) -> bool {
    args.iter().any(|arg| {
        let flag = arg.text.as_str();
        matches!(flag, "--sign" | "--remove-signature")
            || flag.starts_with("--sign=")
            || flag
                .strip_prefix('-')
                .is_some_and(|short| !short.starts_with('-') && short.trim_start_matches(['f', 'v']).starts_with('s'))
    })
}

fn installed_code(path: &str) -> bool {
    if path.contains(UNKNOWN) || path.split('/').any(|part| part == "..") {
        return false;
    }
    let path = path.trim_end_matches('/');
    let mac = ["/applications/", "~/applications/", "/system/applications/"]
        .iter()
        .find_map(|prefix| path.strip_prefix(prefix));
    if let Some(bundle) = mac {
        if bundle.ends_with(".app") {
            return true;
        }
        let Some((_, inner)) = bundle.split_once(".app/contents/") else { return false };
        return matches!(inner.split('/').next(), Some("macos" | "frameworks" | "plugins" | "helpers" | "xpcservices"))
            || inner == "info.plist"
            || electron_code(inner);
    }
    ["/opt/", "/usr/lib/", "/usr/share/", "c:/program files/", "c:/program files (x86)/"]
        .iter()
        .any(|root| path.starts_with(root))
        && electron_code(path)
}

fn electron_code(path: &str) -> bool {
    let resources = path.strip_prefix("resources/").or_else(|| path.split_once("/resources/").map(|(_, rest)| rest));
    resources.is_some_and(|file| matches!(file.split('/').next(), Some("app.asar" | "app.asar.unpacked" | "app")))
}

impl Recorder<'_> {
    pub(super) fn check_installed_app(&mut self, path: &str, line: u32) {
        if installed_code(&path.to_ascii_lowercase()) {
            self.hit(
                "code.modifies-installed-app",
                Severity::Review,
                Confidence::High,
                line,
                "Changes an installed application",
                "Check the program being modified. Its code or signature may change for future launches.",
            );
        }
    }
}
