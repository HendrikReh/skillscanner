//! Device privacy evidence shared by scan clients. No observed device values
//! or request bodies are part of this summary.

use std::collections::{BTreeMap, BTreeSet};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::visible;

/// Each entry represents a local read. Absence does not establish safety.
pub type DevicePrivacy = BTreeMap<DeviceAttribute, DeviceUse>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DeviceAttribute {
    MachineId,
    Hardware,
    Adapter,
    Hostname,
    Display,
}

impl DeviceAttribute {
    pub fn label(self) -> &'static str {
        match self {
            Self::MachineId => "Machine ID",
            Self::Hardware => "Hardware identifier",
            Self::Adapter => "Network adapter address",
            Self::Hostname => "Computer name",
            Self::Display => "Display configuration",
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DeviceUse {
    /// Hostnames only. A request using this category was found in the code.
    pub possible_destinations: BTreeSet<String>,
    /// An outgoing value was traced, but the host could not be established or safely displayed.
    pub unknown_destination: bool,
    /// Additional hosts were omitted to keep reports bounded.
    pub limited: bool,
}

impl DeviceUse {
    /// Keep the interpretation of incomplete evidence identical across clients.
    pub fn description(&self) -> String {
        let mut destinations: Vec<_> = self.possible_destinations.iter().map(|host| visible(host)).collect();
        if self.limited {
            destinations.push("additional hosts".into());
        }
        if self.unknown_destination {
            destinations.push("an unknown destination".into());
        }
        if destinations.is_empty() {
            "Local read · No external transfer identified".into()
        } else {
            format!("Local read · Possible transfer to {}", destinations.join(", "))
        }
    }
}
