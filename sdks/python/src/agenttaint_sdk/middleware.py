"""Routes MCP tool calls through the gateway, on the client's or the server's side."""

from __future__ import annotations

import asyncio
import functools
import inspect
import json
from collections.abc import Callable
from typing import Any, TypeVar

from .gateway import Gateway, Permitted

F = TypeVar("F", bound=Callable[..., Any])


def _as_json(result: Any) -> dict[str, Any]:
    """An MCP result as plain JSON. Accepts dicts and pydantic models."""
    dump = getattr(result, "model_dump", None)
    plain = dump(mode="json", by_alias=True, exclude_none=True) if dump else result
    if not isinstance(plain, dict):
        raise TypeError(f"an MCP result is an object, not {type(result).__name__}")
    return plain


class GuardedSession:
    """An MCP client session whose requests go through a gateway.

    Wraps the ``ClientSession`` of the ``mcp`` package, or any object with the
    same coroutines. Only the methods here are offered: others would reach the
    server without a decision.
    """

    def __init__(self, session: Any, gateway: Gateway) -> None:
        self._session = session
        self._gateway = gateway

    async def call_tool(self, name: str, arguments: dict[str, Any] | None = None) -> Any:
        permitted = await asyncio.to_thread(self._gateway.call_tool, name, arguments)
        call = self._session.call_tool(permitted.params["name"], permitted.params["arguments"])
        return await self._register(permitted, call)

    async def read_resource(self, uri: Any) -> Any:
        permitted = await asyncio.to_thread(
            self._gateway.request, "resources/read", {"uri": str(uri)}
        )
        # The same text the gateway checked, in the type the session expects.
        checked = permitted.params["uri"]
        argument = uri if str(uri) == checked else checked
        return await self._register(permitted, self._session.read_resource(argument))

    async def list_tools(self) -> Any:
        """Descriptions are written by the server and count as untrusted."""
        permitted = await asyncio.to_thread(self._gateway.request, "tools/list")
        return await self._register(permitted, self._session.list_tools())

    async def _register(self, permitted: Permitted, call: Any) -> Any:
        try:
            result = await call
        except Exception as error:
            await asyncio.to_thread(self._gateway.failure, permitted, str(error))
            raise
        shown = await asyncio.to_thread(self._gateway.result, permitted, _as_json(result))
        validate = getattr(type(result), "model_validate", None)
        return validate(shown) if validate else shown


def guard_tool(gateway: Gateway, name: str | None = None) -> Callable[[F], F]:
    """Decorator for a function that implements a tool.

    The function runs only if the gateway allows the call, with the arguments
    the gateway checked. What it returns must be JSON; the caller gets it once
    the gateway has recorded it.
    """

    def decorate(function: F) -> F:
        tool = name or function.__name__
        signature = inspect.signature(function)
        for parameter in signature.parameters.values():
            if parameter.kind is not inspect.Parameter.VAR_KEYWORD and (
                parameter.kind is not inspect.Parameter.KEYWORD_ONLY
                and parameter.kind is not inspect.Parameter.POSITIONAL_OR_KEYWORD
            ):
                raise TypeError(f"tool arguments need names, unlike {parameter}")

        def ask(*args: Any, **kwargs: Any) -> Permitted:
            bound = signature.bind(*args, **kwargs)
            # Defaults are part of what will happen, so they are checked too.
            bound.apply_defaults()
            arguments = {}
            for key, value in bound.arguments.items():
                if signature.parameters[key].kind is inspect.Parameter.VAR_KEYWORD:
                    arguments.update(value)
                else:
                    arguments[key] = value
            return gateway.call_tool(tool, arguments)

        def register(permitted: Permitted, value: Any) -> Any:
            text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
            gateway.result(permitted, {"content": [{"type": "text", "text": text}]})
            return value

        if inspect.iscoroutinefunction(function):

            @functools.wraps(function)
            async def guarded_async(*args: Any, **kwargs: Any) -> Any:
                permitted = await asyncio.to_thread(ask, *args, **kwargs)
                try:
                    value = await function(**permitted.params["arguments"])
                except Exception as error:
                    await asyncio.to_thread(gateway.failure, permitted, str(error))
                    raise
                return await asyncio.to_thread(register, permitted, value)

            return guarded_async  # type: ignore[return-value]

        @functools.wraps(function)
        def guarded(*args: Any, **kwargs: Any) -> Any:
            permitted = ask(*args, **kwargs)
            try:
                value = function(**permitted.params["arguments"])
            except Exception as error:
                gateway.failure(permitted, str(error))
                raise
            return register(permitted, value)

        return guarded  # type: ignore[return-value]

    return decorate
