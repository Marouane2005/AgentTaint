//! Receipts of anchors, and answers of a timestamp authority. Nobody but the
//! authority can say another time.
#![no_main]

use agent_os_audit_log::{Authority, parse_receipts};
use libfuzzer_sys::fuzz_target;
use std::sync::LazyLock;

static AUTHORITY: LazyLock<Authority> = LazyLock::new(|| {
    let root = include_bytes!("../../crates/audit-log/tests/timestamped/root.crt");
    Authority::from_pem(root).unwrap()
});
const REPLIES: [&[u8]; 2] = [
    include_bytes!("../../crates/audit-log/tests/timestamped/reply-rsa.der"),
    include_bytes!("../../crates/audit-log/tests/timestamped/reply-p384.der"),
];
/// SHA-256 of `checkpoint`, which both are for.
const DIGEST: [u8; 32] = [
    0x47, 0x32, 0x09, 0x87, 0xf9, 0xa4, 0x9d, 0x5b, 0x00, 0x11, 0x9b, 0x96, 0x0f, 0x24, 0x7a, 0x95,
    0x67, 0x73, 0xf5, 0x75, 0x43, 0x98, 0x2b, 0x8b, 0xfc, 0xb6, 0xda, 0x5b, 0xb3, 0xaf, 0xd9, 0xef,
];
const NONCE: &[u8; 8] = b"ABCDEFGH";

fuzz_target!(|data: &[u8]| {
    if let Ok((_, stamp)) = AUTHORITY.read_reply(data, &DIGEST, NONCE) {
        let real = REPLIES.map(|reply| AUTHORITY.read_reply(reply, &DIGEST, NONCE).unwrap().1);
        assert!(real.contains(&stamp), "{stamp:?}");
    }
    let _ = AUTHORITY.verify(data, &DIGEST);
    if let Ok(receipts) = std::str::from_utf8(data).map_or(Ok(Vec::new()), parse_receipts) {
        let lines = receipts.iter().map(|receipt| serde_json::to_string(receipt).unwrap() + "\n");
        assert!(data.starts_with(lines.collect::<String>().as_bytes()));
    }
});
