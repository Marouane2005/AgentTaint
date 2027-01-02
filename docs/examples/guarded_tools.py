"""Put the AgentTaint decision in front of tools an agent framework calls in-process.

Use this when tools are Python functions, not an MCP server (for MCP, use the proxy).
The decision comes back as data the model and the user can read, instead of an exception
that looks like a transport failure. See docs/framework_integration.md.
"""

from __future__ import annotations

from typing import Any

from agenttaint_core.schemas import DecisionOutcome, ToolCallDecision
from agenttaint_mcp_proxy.gateway import SecurityGateway


def decision_message(decision: ToolCallDecision) -> dict[str, Any]:
    """What the model may see: the verdict and rule, not which evidence was matched.

    ``decision.reason`` names the matched span. Show it to people, not to the model: an
    injected agent could use it to rephrase the call until nothing matches.
    """
    held = decision.decision is DecisionOutcome.CONFIRM
    return {
        "status": "needs_approval" if held else "blocked",
        "tool": decision.tool,
        "rule": decision.policy_id,
        "explanation": decision.explanation,
        "confirmation_id": decision.confirmation_id,
        "next_step": (
            "Tell the user this call waits for their approval. Do not retry it."
            if held
            else "Tell the user this call was blocked. Do not retry it."
        ),
    }


def call_guarded(
    gateway: SecurityGateway, tool: str, arguments: dict[str, Any], *, agent_id: str
) -> Any:
    """Run ``tool`` through the gateway; return its result or a readable refusal."""
    outcome = gateway.invoke(tool, arguments, agent_id=agent_id, raise_on_deny=False)
    if outcome.decision.decision is DecisionOutcome.ALLOW:
        return outcome.result
    return decision_message(outcome.decision)


def smolagents_tool(inner: Any, gateway: SecurityGateway, *, agent_id: str) -> Any:
    """Wrap a smolagents ``Tool``.

    The check sits in ``forward`` because both ``ToolCallingAgent`` and ``CodeAgent``
    (which calls tools from generated Python) go through it. ``gateway.backend`` must map
    ``inner.name`` to a function that runs the real tool.
    """
    from smolagents import Tool

    class GuardedTool(Tool):  # type: ignore[misc]
        name = inner.name
        description = inner.description
        inputs = inner.inputs
        output_type = "any"
        skip_forward_signature_validation = True

        def forward(self, **kwargs: Any) -> Any:
            return call_guarded(gateway, inner.name, kwargs, agent_id=agent_id)

    return GuardedTool()


def semantic_kernel_filter(gateway: SecurityGateway, *, agent_id: str) -> Any:
    """A Semantic Kernel function-invocation filter.

    Register with ``kernel.add_filter(FilterTypes.FUNCTION_INVOCATION, ...)``. When the
    call is not allowed, ``next`` is not awaited, so the function never runs, and the
    refusal becomes the function result that lands in the chat history.
    """
    from semantic_kernel.functions import FunctionResult

    async def agenttaint_filter(context: Any, next: Any) -> None:
        tool = context.function.fully_qualified_name
        outcome = gateway.invoke(
            tool, dict(context.arguments), agent_id=agent_id, raise_on_deny=False, execute=False
        )
        decision = outcome.decision
        if decision.decision is not DecisionOutcome.ALLOW:
            context.result = FunctionResult(
                function=context.function.metadata, value=decision_message(decision)
            )
            return
        await next(context)
        # Label what came back, so a later call can be traced to it.
        gateway.label_tool_result(tool_name=tool, content=str(context.result), agent_id=agent_id)
        gateway.audit_final(decision)

    return agenttaint_filter
