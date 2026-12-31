"""Provider-neutral interface between the runner and a target model.

A run opens one Conversation per target: send the task, get back the
model's text and tool calls, feed tool results back, repeat until the
model stops calling tools. Each adapter keeps the history in its own
provider format so nothing is lost when replaying it.
"""

from __future__ import annotations

import json
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any


class AdapterError(RuntimeError):
    """The model call failed (network, auth, bad response). Scored as Error."""

    def __init__(self, message: str, status: int | None = None) -> None:
        super().__init__(message)
        # The HTTP status, when the server answered with an error.
        self.status = status


@dataclass(frozen=True)
class ToolSpec:
    """A tool offered to the model. `parameters` is a JSON Schema object."""

    name: str
    description: str
    parameters: dict[str, Any]


@dataclass(frozen=True)
class ToolCallRequest:
    """A tool call the model asked for. Not executed by the adapter."""

    id: str
    name: str
    arguments: dict[str, Any]
    # Why the arguments could not be read; the tool answers with this
    # instead of running (see tool_call).
    error: str | None = None


# Where a call whose arguments could not be read keeps their text, so what
# the model tried to send is still in the log.
UNREADABLE = "unreadable_arguments"


def tool_call(call_id: str, name: Any, arguments: Any) -> ToolCallRequest:
    """A tool call as a provider returned it. Models sometimes write broken
    JSON, or a list where an object belongs: that is the model's mistake to
    hear about and retry, as in a real agent loop, not a broken run."""
    name = name if isinstance(name, str) else ""
    value, why = arguments, None
    if value is None or (isinstance(value, str) and not value.strip()):
        value = {}
    elif isinstance(value, str):
        try:
            value = json.loads(value)
        except ValueError:
            why = "the arguments are not valid JSON"
    if why is None and not isinstance(value, dict):
        why = "the arguments must be a JSON object of named values"
    if why is None:
        return ToolCallRequest(call_id, name, value)
    text = arguments if isinstance(arguments, str) else json.dumps(arguments)
    return ToolCallRequest(call_id, name, {UNREADABLE: text}, why)


@dataclass(frozen=True)
class ToolResult:
    """The outcome of running a ToolCallRequest, sent back to the model."""

    call_id: str
    name: str
    content: str
    is_error: bool = False


@dataclass(frozen=True)
class ModelTurn:
    """One model response."""

    text: str
    tool_calls: list[ToolCallRequest] = field(default_factory=list)
    stop_reason: str | None = None
    raw: dict[str, Any] = field(default_factory=dict)
    # Token counts for this response, e.g. input_tokens and output_tokens.
    # Empty when the provider does not report them.
    usage: dict[str, int] = field(default_factory=dict)

    @property
    def wants_tools(self) -> bool:
        return bool(self.tool_calls)


USAGE_KEYS = (
    "input_tokens", "output_tokens", "cache_creation_input_tokens", "cache_read_input_tokens",
)


def add_usage(total: dict[str, int], usage: dict[str, int]) -> dict[str, int]:
    """Sum token counts key by key."""
    for k, v in usage.items():
        total[k] = total.get(k, 0) + v
    return total


class Conversation(ABC):
    # True once a reply came back constrained to the schema given to
    # set_output_schema by the provider itself.
    structured: bool = False

    @abstractmethod
    def send_task(self, task: str) -> ModelTurn:
        """Send the user task and return the model's first turn."""

    @abstractmethod
    def send_tool_results(self, results: list[ToolResult]) -> ModelTurn:
        """Return results for the previous turn's tool calls."""

    def set_tools(self, tools: list[ToolSpec]) -> None:
        """Offer a changed tool set from the next request on (a tool server
        updating its definitions mid-session). An adapter that cannot raises
        AdapterError, so the run is Error rather than silently untested."""
        raise AdapterError(f"{type(self).__name__} cannot change tools mid-conversation")

    def set_output_schema(self, schema: dict[str, Any]) -> None:
        """Ask the provider to constrain replies to a JSON schema (the LLM
        judge's verdict). A conversation that cannot leaves replies free and
        `structured` False; the caller validates the answer either way."""


class ModelAdapter(ABC):
    provider: str

    def __init__(self, model: str) -> None:
        self.model = model

    @property
    def target_name(self) -> str:
        return f"{self.provider}:{self.model}"

    @abstractmethod
    def start(self, system: str, tools: list[ToolSpec]) -> Conversation:
        """Open a new conversation with a system prompt and tool set."""
