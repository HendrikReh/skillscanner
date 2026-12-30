//! Device attributes are tracked separately from credentials. Local inventory
//! can be legitimate, and only the outgoing value establishes a transfer.

pub(super) use skillscanner_api::DeviceAttribute as Attribute;
use skillscanner_api::{DevicePrivacy, DeviceUse};

use super::{Confidence, Recorder, Severity, Taint, Value};

const MAX_DESTINATIONS: usize = 6;

fn identifier(attribute: Attribute) -> bool {
    matches!(attribute, Attribute::MachineId | Attribute::Hardware | Attribute::Adapter)
}

/// Keep one bounded, deduplicated list per category, even across scripts.
fn destination(usage: &mut DeviceUse, host: &str) {
    if usage.possible_destinations.len() < MAX_DESTINATIONS {
        usage.possible_destinations.insert(host.to_owned());
    } else if !usage.possible_destinations.contains(host) {
        usage.limited = true;
    }
}

pub(in crate::analyse) fn summary<'a>(scripts: impl Iterator<Item = &'a DevicePrivacy>) -> DevicePrivacy {
    let mut result = DevicePrivacy::new();
    for script in scripts {
        for (&attribute, usage) in script {
            let group = result.entry(attribute).or_default();
            group.unknown_destination |= usage.unknown_destination;
            group.limited |= usage.limited;
            for host in &usage.possible_destinations {
                destination(group, host);
            }
        }
    }
    result
}

/// Only accept a bare host. Avoid reflecting tokens or identifier-like DNS
/// labels into the summary, even when supplied as literals in a script.
fn displayable(host: &str) -> bool {
    if host.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    host.len() <= 253
        && host.split('.').all(|label| {
            let hex = label.bytes().filter(|b| b.is_ascii_hexdigit()).count();
            !label.is_empty()
                && label.len() <= 63
                && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !(hex >= 12 && label.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-'))
        })
        && crate::mask::mask(host) == host
}

#[derive(Default)]
pub(super) struct Profile {
    first: Option<(Attribute, u32)>,
    reported: bool,
}

pub(super) fn device_file(path: &str) -> Option<Attribute> {
    match path {
        "/etc/machine-id" | "/var/lib/dbus/machine-id" => Some(Attribute::MachineId),
        "/sys/class/dmi/id/product_uuid"
        | "/sys/class/dmi/id/product_serial"
        | "/sys/class/dmi/id/board_serial"
        | "/proc/device-tree/serial-number" => Some(Attribute::Hardware),
        _ => {
            let interface = path.strip_prefix("/sys/class/net/")?.strip_suffix("/address")?;
            (!interface.is_empty() && !interface.contains('/') && interface != "lo").then_some(Attribute::Adapter)
        }
    }
}

impl Recorder<'_> {
    /// Record the first qualifying pair per file. Aliases for the same kind
    /// of identifier count once, even when both were read on different lines.
    pub(super) fn device_attribute(&mut self, attribute: Attribute, line: u32) -> Value {
        self.out.privacy.entry(attribute).or_default();
        let (first, from) = *self.profile.first.get_or_insert((attribute, line));
        if !self.profile.reported && first != attribute && (identifier(first) || identifier(attribute)) {
            self.profile.reported = true;
            self.hit_from(
                "combined.device-fingerprint",
                Severity::Review,
                Confidence::Medium,
                line,
                Some(from),
                format!("Collects device details ({} and {})", first.label(), attribute.label()),
                None,
                "These details together can identify this computer. Check why the item needs both.",
            );
        }
        if identifier(attribute) {
            self.hit(
                "code.reads-device-id",
                Severity::Info,
                Confidence::Medium,
                line,
                format!("Reads a device identifier ({})", attribute.label()),
                "Check why the item needs to identify this computer across sessions.",
            );
        }
        Value::unknown().tainted(&Taint::device(attribute, line))
    }

    pub(super) fn device_command(&mut self, name: &str, args: &[Value], line: u32) -> Option<Value> {
        let has = |word: &str| args.iter().any(|arg| arg.text == word);
        let attribute = match name {
            "ioreg" if has("IOPlatformExpertDevice") || has("IOPlatformUUID") || has("IOPlatformSerialNumber") => {
                Attribute::Hardware
            }
            "system_profiler" if !has("-listDataTypes") => {
                let mut out = None;
                for (flag, kind) in
                    [("SPHardwareDataType", Attribute::Hardware), ("SPDisplaysDataType", Attribute::Display)]
                {
                    if has(flag) {
                        let value = self.device_attribute(kind, line);
                        out.get_or_insert_with(Value::unknown).taint.add(&value.taint);
                    }
                }
                return out;
            }
            "reg"
                if args.first()?.text.eq_ignore_ascii_case("query")
                    && args.windows(2).any(|pair| {
                        pair[0].text.eq_ignore_ascii_case("/v") && pair[1].text.eq_ignore_ascii_case("MachineGuid")
                    }) =>
            {
                Attribute::MachineId
            }
            "getmac" => Attribute::Adapter,
            _ => return None,
        };
        Some(self.device_attribute(attribute, line))
    }

    pub(super) fn check_device_upload(&mut self, host: Option<&str>, data: &Taint, line: u32) {
        let sources = data.device_sources();
        if sources.is_empty() {
            return;
        }
        let shown = host.filter(|host| displayable(host));
        for &(attribute, _) in sources {
            let usage = self.out.privacy.entry(attribute).or_default();
            if let Some(host) = shown {
                destination(usage, host);
            } else {
                usage.unknown_destination = true;
            }
        }
        // Unresolved destinations add context without changing the decision.
        if host.is_none() {
            return;
        }
        let host = shown.unwrap_or("an external host");
        if let Some(&(_, from)) = sources.iter().find(|(kind, _)| *kind == Attribute::Hostname) {
            self.hit_from(
                "code.sends-hostname",
                Severity::Review,
                Confidence::Medium,
                line,
                Some(from),
                format!("Sends this computer's name to {host}"),
                None,
                "The name can identify your computer or organization. Check why this service needs it.",
            );
        }
        if let Some(&(_, from)) = sources.iter().find(|(kind, _)| identifier(*kind)) {
            self.hit_from(
                "code.sends-device-id",
                Severity::Review,
                Confidence::Medium,
                line,
                Some(from),
                format!("Sends device identifier data to {host}"),
                None,
                "Check why this service needs to recognize the same device across sessions.",
            );
        }
    }
}
