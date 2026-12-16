"""timeline engine for vanthex"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta
from typing import Iterable

from .schema import EventType, ForensicEvent


SEVERITY_HIGH = {
    EventType.AUTH_FAILURE,
    EventType.PRIVILEGE_CHANGE,
    EventType.FILE_MODIFY,
}
SEVERITY_MEDIUM = {
    EventType.AUTH_LOGIN,
    EventType.PROCESS_START,
    EventType.NETWORK_CONNECT,
}


def severity_of(ev: ForensicEvent) -> str:
    if ev.event_type in SEVERITY_HIGH:
        return "high"
    if ev.event_type in SEVERITY_MEDIUM:
        return "medium"
    return "low"


@dataclass
class TimelineEntry:
    event: ForensicEvent
    severity: str
    gap_seconds: float


@dataclass
class Timeline:
    entries: list[TimelineEntry]
    total: int
    gaps: list[TimelineEntry]

    def to_dict(self) -> dict:
        return {
            "total": self.total,
            "entries": [
                {
                    **e.event.to_dict(),
                    "severity": e.severity,
                    "gap_seconds": e.gap_seconds,
                }
                for e in self.entries
            ],
            "gaps": [
                {
                    "event_id": e.event.event_id,
                    "timestamp": e.event.timestamp.isoformat(),
                    "gap_seconds": e.gap_seconds,
                }
                for e in self.gaps
            ],
        }


def build_timeline(
    events: Iterable[ForensicEvent],
    gap_threshold_seconds: float = 3600.0,
) -> Timeline:
    """sort events chronologically and flag suspicious gaps."""
    ordered = sorted(events, key=lambda e: e.timestamp)
    entries: list[TimelineEntry] = []
    gaps: list[TimelineEntry] = []

    prev = None
    for ev in ordered:
        gap = 0.0
        if prev is not None:
            gap = (ev.timestamp - prev.timestamp).total_seconds()
        entry = TimelineEntry(
            event=ev,
            severity=severity_of(ev),
            gap_seconds=gap,
        )
        entries.append(entry)
        if gap >= gap_threshold_seconds:
            gaps.append(entry)
        prev = ev

    return Timeline(entries=entries, total=len(entries), gaps=gaps)
