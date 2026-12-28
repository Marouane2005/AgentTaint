//! How agents and the gateway reach each other: a Unix socket for requests and
//! mailboxes for messages between agents.
//!
//! Only transport. Who may send what is decided by whoever handles a request.
#![cfg(unix)]

mod mail;
mod socket;

pub use mail::{Full, Mailboxes};
pub use socket::{ask, bind, serve};
