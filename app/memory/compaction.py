"""History compaction via ADK EventsCompactionConfig and redacted sliding-window summarizer."""

from __future__ import annotations

import logging

from google.adk.apps.app import EventsCompactionConfig
from google.adk.apps.base_events_summarizer import BaseEventsSummarizer
from google.adk.events.event import Event
from google.adk.events.event_actions import EventActions, EventCompaction
from google.genai import types

from app.config.settings import get_settings
from app.observability.redaction import redact_text

logger = logging.getLogger(__name__)


class RedactedSlidingWindowSummarizer(BaseEventsSummarizer):
    """Compacts older ADK session events into a PII-redacted structured summary event.

    Preserves conversation language, exact tool names called, key findings, and
    containment decisions so long multi-incident sessions stay grounded within
    token budgets without leaking raw secrets into compacted state.
    """

    def __init__(self, max_chars_per_part: int = 320) -> None:
        self.max_chars_per_part = max_chars_per_part

    def _truncate(self, text: str) -> str:
        clean = redact_text(text.strip())
        if len(clean) <= self.max_chars_per_part:
            return clean
        return f"{clean[: self.max_chars_per_part]}...[truncated]"

    async def maybe_summarize_events(self, *, events: list[Event]) -> Event | None:
        """Summarize a slice of ADK `Event` objects into a single `EventCompaction` event."""
        if not events:
            return None

        tools_called: list[str] = []
        highlights: list[str] = []

        for event in events:
            if not (event.content and event.content.parts):
                continue
            author = event.author or "unknown"
            for part in event.content.parts:
                if part.function_call and part.function_call.name:
                    tool_name = part.function_call.name
                    if tool_name not in tools_called:
                        tools_called.append(tool_name)
                    arg_preview = self._truncate(str(part.function_call.args or {}))
                    highlights.append(f"- {author} -> {tool_name}({arg_preview})")
                elif part.function_response and part.function_response.name:
                    resp_preview = self._truncate(
                        str(part.function_response.response or {})
                    )
                    highlights.append(
                        f"- {part.function_response.name} result: {resp_preview}"
                    )
                elif part.text and not part.thought:
                    highlights.append(f"- {author}: {self._truncate(part.text)}")

        if not highlights:
            return None

        tools_str = ", ".join(tools_called) if tools_called else "none"
        summary_lines = [
            "Conversation Language: English",
            f"Compacted Event Count: {len(events)}",
            f"Tools Grounded: {tools_str}",
            "Key Investigation & Containment Context:",
            *highlights[:20],
        ]
        summary_text = redact_text("\n".join(summary_lines))

        compacted_content = types.Content(
            role="model",
            parts=[types.Part(text=summary_text)],
        )
        compaction = EventCompaction(
            start_timestamp=events[0].timestamp,
            end_timestamp=events[-1].timestamp,
            compacted_content=compacted_content,
        )

        logger.info(
            "Compacted session event window",
            extra={
                "event_type": "history_compacted",
                "compacted_event_count": len(events),
                "tools_grounded": tools_called,
            },
        )
        return Event(
            author="user",
            actions=EventActions(compaction=compaction),
            invocation_id=Event.new_id(),
        )


async def compact_event_window(
    events: list[Event],
    *,
    overlap_size: int = 2,
    summarizer: BaseEventsSummarizer | None = None,
) -> list[Event]:
    """Utility to compact older events while retaining the trailing `overlap_size` raw events."""
    if len(events) <= overlap_size + 1:
        return list(events)

    cutoff = len(events) - overlap_size if overlap_size > 0 else len(events)
    to_compact = events[:cutoff]
    retained_tail = events[cutoff:]

    active_summarizer = summarizer or RedactedSlidingWindowSummarizer()
    summary_event = await active_summarizer.maybe_summarize_events(events=to_compact)
    if summary_event is None:
        return list(events)

    return [summary_event, *retained_tail]


def build_events_compaction_config(
    *,
    compaction_interval: int | None = None,
    overlap_size: int | None = None,
    use_custom_summarizer: bool = True,
) -> EventsCompactionConfig:
    """Create ADK `EventsCompactionConfig` for the root `App`."""
    settings = get_settings()
    interval = (
        compaction_interval
        if compaction_interval is not None
        else settings.compaction_interval
    )
    overlap = (
        overlap_size if overlap_size is not None else settings.compaction_overlap_size
    )
    summarizer = RedactedSlidingWindowSummarizer() if use_custom_summarizer else None
    return EventsCompactionConfig(
        compaction_interval=interval,
        overlap_size=overlap,
        summarizer=summarizer,
    )
