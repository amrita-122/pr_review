"""A scripted tool-calling model for investigator tests. GenericFakeChatModel has no bind_tools."""

from collections.abc import Sequence
from typing import Any

from langchain_core.messages import AIMessage, BaseMessage

from app.review.agent import SUBMIT


class ScriptedModel:
    """Returns the scripted replies in order (an Exception is raised instead), and records which
    tool_choice each call was bound with and the messages it saw."""

    def __init__(self, replies: Sequence[AIMessage | Exception]) -> None:
        self.replies = list(replies)
        self.calls: list[tuple[str | None, list[BaseMessage]]] = []

    def bind_tools(self, tools: Any, *, tool_choice: str | None = None, **_: Any) -> "_Bound":
        return _Bound(self, tool_choice)


class _Bound:
    def __init__(self, model: ScriptedModel, choice: str | None) -> None:
        self.model = model
        self.choice = choice

    async def ainvoke(self, messages: list[BaseMessage], config: Any = None) -> AIMessage:
        self.model.calls.append((self.choice, list(messages)))
        if not self.model.replies:
            raise AssertionError("the script ran out of replies")
        reply = self.model.replies.pop(0)
        if isinstance(reply, Exception):
            raise reply
        return reply


_ids = iter(range(1_000_000))


def tool(tool_name: str, /, **args: Any) -> AIMessage:
    """One AI turn calling one tool."""
    return calls((tool_name, args))


def calls(*items: tuple[str, dict[str, Any]]) -> AIMessage:
    """One AI turn calling several tools in parallel."""
    return AIMessage(
        content="",
        tool_calls=[
            {"name": name, "args": args, "id": f"call_{next(_ids)}", "type": "tool_call"}
            for name, args in items
        ],
    )


def submit(*findings: dict[str, Any]) -> AIMessage:
    return tool(SUBMIT, findings=list(findings))


def agent_finding(
    path: str = "app/views.py",
    line: int | None = 2,
    severity: str = "high",
    category: str = "injection",
    title: str = "Unsanitised input reaches SQL",
    rationale: str = "The caller in app/api.py passes request data straight through.",
) -> dict[str, Any]:
    item: dict[str, Any] = {
        "file_path": path,
        "severity": severity,
        "category": category,
        "title": title,
        "rationale": rationale,
    }
    if line is not None:
        item["line"] = line
    return item
