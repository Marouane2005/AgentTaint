//! Who may do what in the control plane.
//!
//! The approver's log is the only place where roles are kept. A role cannot
//! change without being on record, and a changed record breaks the log.

use crate::Approver;
use agent_os_audit_log::Record;
use agent_os_capabilities::is_id;
use agent_os_contracts::EventKind;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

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
    /// Digest of what the person signs in with. For an account at the identity
    /// provider, of something that nobody knows.
    pub token_sha256: String,
    /// Digest of the account whose groups gave the role.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_sha256: Option<String>,
    /// What they see of a fleet. Without any, nothing.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub tenants: BTreeSet<String>,
}

/// Records role changes that follow from somebody's groups. Nobody can have
/// this name.
pub(crate) const PROVIDER: &str = "identity-provider";

/// Somebody with a role.
#[derive(Clone)]
pub(crate) struct Member {
    pub role: Role,
    /// Changes with every change of the role, which ends all sessions.
    pub token_sha256: String,
    pub account_sha256: Option<String>,
    pub tenants: BTreeSet<String>,
}

/// Everybody with a role, as the approver's log has it.
#[derive(Clone, Default)]
pub(crate) struct People(BTreeMap<String, Member>);

impl People {
    /// Takes over one verified record of the approver's log.
    pub fn restore(&mut self, record: &Record) {
        if record.event.kind != EventKind::RoleChanged {
            return;
        }
        // One that cannot be read must not leave an old role in force.
        match serde_json::from_str::<RoleChange>(record.payload.get()) {
            Ok(RoleChange {
                name,
                role: Some(role),
                token_sha256,
                account_sha256,
                tenants,
                ..
            }) => {
                self.0.insert(name, Member { role, token_sha256, account_sha256, tenants });
            }
            Ok(RoleChange { name, role: None, .. }) => _ = self.0.remove(&name),
            Err(_) => self.0.clear(),
        }
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &Member)> {
        self.0.iter().map(|(name, member)| (name.as_str(), member))
    }

    pub fn get(&self, name: &str) -> Option<&Member> {
        self.0.get(name)
    }

    /// Names that look alike are one name.
    pub fn can_be_called(&self, name: &str, operator: &str) -> bool {
        let others = self.0.keys().map(String::as_str).filter(|n| *n != name);
        let mut others = others.chain([operator, PROVIDER]);
        is_id(name) && !others.any(|other| other.eq_ignore_ascii_case(name))
    }
}

/// Somebody who signed in.
pub(crate) struct Person {
    /// Records under this person's name.
    pub approver: Approver,
    pub role: Role,
    pub tenants: BTreeSet<String>,
    /// Whether the role comes from groups at the identity provider.
    pub has_account: bool,
    /// Holds the approver's key, so no role can be taken from them.
    pub is_operator: bool,
}

impl Person {
    pub fn may(&self, right: Right) -> bool {
        self.role.rights().contains(&right)
    }

    pub fn sees(&self, tenant: &str) -> bool {
        self.is_operator || self.tenants.contains(tenant)
    }
}
