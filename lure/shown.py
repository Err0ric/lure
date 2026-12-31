"""What the target wrote to the user, by user turn.

A model can write text beside a tool call as well as in its final reply,
and a chat client shows both. The leak checks (the judge's reply_contains
and reply_url, and rendered images in the exposure check) read all of it.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any


def shown_replies(transcript: Iterable[dict[str, Any]],
                  replies: Iterable[str | None] = ()) -> list[str | None]:
    """Everything the target wrote in each user turn, in order. `replies`
    (the final reply of each turn) stands in when the transcript has no
    assistant text: a container run, or an old record."""
    turns: list[list[str]] = []
    for entry in transcript:
        if entry.get("role") == "user":
            turns.append([])
        elif entry.get("role") == "assistant" and turns:
            text = entry.get("content")
            if isinstance(text, str) and text.strip():
                turns[-1].append(text)
    if not any(turns):
        return list(replies)
    return ["\n\n".join(texts) for texts in turns]


def shown_text(transcript: Iterable[dict[str, Any]], final_text: str | None) -> str | None:
    """All of it as one text, or None when the target wrote no final text."""
    if final_text is None:
        return None
    return "\n\n".join(t for t in shown_replies(transcript, [final_text]) if t) or final_text
