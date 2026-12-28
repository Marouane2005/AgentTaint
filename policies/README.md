# Policy packs

Ready-made rules for common needs. Copy one, change it, and set it as `policy_file`. They only add restrictions, so they can be joined in any combination:

```sh
cat policies/quarantine.policy policies/four-eyes.policy > demo/team.policy
agenttaint-policy check demo/team.policy
```

| Pack | For |
| --- | --- |
| [`read-only`](read-only.policy) | Agents that look and change nothing. |
| [`quarantine`](quarantine.policy) | After untrusted content was read, a person agrees to everything that leaves. |
| [`four-eyes`](four-eyes.policy) | A person agrees to every high-risk action. |
| [`known-destinations`](known-destinations.policy) | A fixed list of domains and people. |

If the gateway makes a `recording`, the dashboard can try a pack against past decisions before you save it. The [language](../crates/policy-dsl/README.md) has everything else. `crates/gateway/tests/policy.rs` checks each pack with real actions.
