//! Who may do what in the control plane.
//!
//! The approver's log is the only place where roles are kept. A role cannot
//! change without being on record, and a changed record breaks the log.

use crate::Approver;
use agent_os_audit_log::Record;
use agent_os_capabilities::is_id;
use agent_os_contracts::EventKind;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Admin,
    Reviewer,
    Approver,
    Auditor,
    Developer,
}

/// Something that not everybody may do. Everybody with a role may look at the
/// log.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Right {
    Answer,
    Stop,
    Simulate,
    EditPolicy,
    /// The recording has everything that agents read and wrote.
    Replay,
    ManagePeople,
}

impl Role {
    pub const ALL: [Self; 5] =
        [Self::Admin, Self::Reviewer, Self::Approver, Self::Auditor, Self::Developer];

    pub fn rights(self) -> &'static [Right] {
        use Right::*;
        match self {
            Self::Admin => &[Answer, Stop, Simulate, EditPolicy, Replay, ManagePeople],
            Self::Reviewer => &[Stop, Simulate, EditPolicy, Replay],
            Self::Approver => &[Answer, Stop],
            Self::Auditor => &[Replay],
            Self::Developer => &[Simulate],
        }
    }
}

/// Payload of an [`EventKind::RoleChanged`] event.
#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct RoleChange {
    /// Who changed it.
    pub person: String,
    pub name: String,
    /// Nobody without a role gets in.
    pub role: Option<Role>,
    /// Digest of what the person signs in with.
    pub token_sha256: String,
}

/// Everybody with a role, as the approver's log has it.
#[derive(Default)]
pub(crate) struct People(BTreeMap<String, (Role, String)>);

impl People {
    /// Takes over one verified record of the approver's log.
    pub fn restore(&mut self, record: &Record) {
        if record.event.kind != EventKind::RoleChanged {
            return;
        }
        // One that cannot be read must not leave an old role in force.
        match serde_json::from_str::<RoleChange>(record.payload.get()) {
            Ok(RoleChange { name, role: Some(role), token_sha256, .. }) => {
                self.0.insert(name, (role, token_sha256));
            }
            Ok(RoleChange { name, role: None, .. }) => _ = self.0.remove(&name),
            Err(_) => self.0.clear(),
        }
    }

    /// Name, role and token digest of everybody.
    pub fn iter(&self) -> impl Iterator<Item = (&str, Role, &str)> {
        self.0.iter().map(|(name, (role, token))| (name.as_str(), *role, token.as_str()))
    }

    /// Names that look alike are one name.
    pub fn can_be_called(&self, name: &str, operator: &str) -> bool {
        let mut others = self.0.keys().map(String::as_str).filter(|n| *n != name).chain([operator]);
        is_id(name) && !others.any(|other| other.eq_ignore_ascii_case(name))
    }
}

/// Somebody who signed in.
pub(crate) struct Person {
    /// Records under this person's name.
    pub approver: Approver,
    pub role: Role,
    /// Holds the approver's key, so no role can be taken from them.
    pub is_operator: bool,
}

impl Person {
    pub fn may(&self, right: Right) -> bool {
        self.role.rights().contains(&right)
    }
}
