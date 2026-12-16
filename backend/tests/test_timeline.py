"""tests for the timeline engine"""
from datetime import datetime, timedelta, timezone

from vanthex.schema import EventType, ForensicEvent, hash_evidence
from vanthex.timeline import build_timeline, severity_of


def make_event(timestamp, event_type, **kw):
    raw = f"raw-{timestamp.isoformat()}-{event_type.value}"
    return ForensicEvent(
        event_id="x" + str(hash(raw))[:8],
        timestamp=timestamp,
        event_type=event_type,
        host="web01",
        raw_source=raw,
        source_hash=hash_evidence(raw),
        **kw,
    )


def test_timeline_sorts_events():
    t0 = datetime(2026, 1, 15, 3, 0, 0, tzinfo=timezone.utc)
    events = [
        make_event(t0 + timedelta(minutes=5), EventType.AUTH_LOGIN),
        make_event(t0, EventType.AUTH_FAILURE),
        make_event(t0 + timedelta(minutes=2), EventType.PRIVILEGE_CHANGE),
    ]
    tl = build_timeline(events)
    assert tl.total == 3
    assert [e.event.event_type for e in tl.entries] == [
        EventType.AUTH_FAILURE,
        EventType.PRIVILEGE_CHANGE,
        EventType.AUTH_LOGIN,
    ]


def test_timeline_flags_gaps():
    t0 = datetime(2026, 1, 15, 3, 0, 0, tzinfo=timezone.utc)
    events = [
        make_event(t0, EventType.AUTH_LOGIN),
        make_event(t0 + timedelta(hours=3), EventType.FILE_MODIFY),
    ]
    tl = build_timeline(events, gap_threshold_seconds=3600)
    assert len(tl.gaps) == 1
    assert tl.gaps[0].gap_seconds == 10800


def test_timeline_no_gaps_for_close_events():
    t0 = datetime(2026, 1, 15, 3, 0, 0, tzinfo=timezone.utc)
    events = [
        make_event(t0, EventType.AUTH_LOGIN),
        make_event(t0 + timedelta(seconds=30), EventType.AUTH_LOGIN),
    ]
    tl = build_timeline(events, gap_threshold_seconds=3600)
    assert tl.gaps == []


def test_severity_mapping():
    t0 = datetime(2026, 1, 15, 3, 0, 0, tzinfo=timezone.utc)
    assert severity_of(make_event(t0, EventType.AUTH_FAILURE)) == "high"
    assert severity_of(make_event(t0, EventType.AUTH_LOGIN)) == "medium"
    assert severity_of(make_event(t0, EventType.PROCESS_EXIT)) == "low"
