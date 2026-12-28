# agent-os-kernel-bus

How processes on one machine reach the gateway and each other.

- **Socket:** one JSON object per connection and one answer, over a Unix socket that only this user can open.
- **Mailboxes:** messages between agents, in order, waiting in memory until their recipient asks. A full mailbox refuses the next message instead of dropping an old one. A message is handed out once.

The bus carries what it is given. Who an agent is, whether it may send something and where the text came from are for the gateway to say, before a message gets here.

- **Contract version:** `ContractVersion::CURRENT` (`AgentMessage`)
- **Depends on:** `agent-os-contracts`
- **Test:** `cargo test -p agent-os-kernel-bus`
