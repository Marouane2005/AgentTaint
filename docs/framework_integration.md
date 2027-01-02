# Using AgentTaint with an agent framework

If your tools are MCP servers, use the proxy ([dify.md](dify.md), [mcp_proxy.md](mcp_proxy.md)):
the framework needs no change. If your tools are Python functions, call the gateway in
the same process. [docs/examples/guarded_tools.py](examples/guarded_tools.py) has working
adapters for smolagents and Semantic Kernel, checked with smolagents 1.26.2 and Semantic
Kernel 1.48.0. It is an example to copy, not a published package.

## Where to put the check

| Framework | Hook | Why there |
|---|---|---|
| smolagents | `Tool.forward()` | `ToolCallingAgent` and `CodeAgent` both reach it. `execute_tool_call` is not on `CodeAgent`'s path, and `final_answer_checks` / `step_callbacks` run too late to stop a call. |
| Semantic Kernel | function-invocation filter | Not awaiting `next` means the function never runs. The refusal is the function result, so it lands in the chat history. |

## Rules that keep it safe

* **Return the refusal as data.** A BLOCK or CONFIRM raised as an exception looks like a
  transport failure and the model retries. `decision_message` returns the status, rule
  and next step instead.
* **Keep `decision.reason` away from the model.** It names the matched evidence. Show it
  to the person who approves; an injected agent could use it to rephrase the call.
* **Keep two approvals apart.** Store the AgentTaint decision and the framework's own
  approval in separate fields. A framework "approved" flag must never turn a BLOCK or an
  unapproved CONFIRM into a call.
* **Register every tool** in the [trust registry](configuration.md#policy-files) with its
  risk tier and result origin. An unregistered tool is MEDIUM and its results are untrusted,
  so even a harmless read can be held after untrusted content was read.
* **Take destinations from the user or an allow-list.** Record the user's task with
  `record_task_instruction` from host code, never from model output, and use
  [trusted values](configuration.md#trusted-values-allow_trusted_authority-trusted_values)
  or a grant for known recipients.
* **Build typed arguments in the application.** Retrieved text can support an answer. It
  should not choose a tool or widen what the agent may do.

## Retrieval: keep the chunk with its text

Label each retrieved chunk separately, before the model sees it:

```python
gateway.label_tool_result(
    tool_name="docs.search",
    content=chunk.text,
    agent_id="agent",
    source_ref={
        "source_id": "handbook.pdf",
        "chunk_id": "17",
        "document_revision": "2026-12-01",
        "trust_label": "untrusted",
    },
)
```

An MCP server can declare the same thing upstream, so the proxy does not have to guess
which document a value came from: put the object under `agenttaint/source` in the `_meta`
of a result or of one content block. The ids appear in the decision reason and audit log.

`trust_label: untrusted` lowers trust. No other label raises it: a server that says its own
output is trusted is only recorded, because the trust registry alone decides that.
