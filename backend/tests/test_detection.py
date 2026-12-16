"""tests for the explainable detection engine"""
from datetime import datetime, timezone

from vanthex.detection import run_detection
from vanthex.schema import EventType, ForensicEvent, hash_evidence


def make_event(**kw):
    raw = f"raw-{kw.get('event_id', 'x')}"
    defaults = dict(
        event_id="e1",
        timestamp=datetime(2026, 1, 15, 3, 0, 0, tzinfo=timezone.utc),
        event_type=EventType.AUTH_LOGIN,
        host="web01",
        raw_source=raw,
        source_hash=hash_evidence(raw),
    )
    defaults.update(kw)
    return ForensicEvent(**defaults)


def test_brute_force_rule():
    events = [
        make_event(event_id="e1", event_type=EventType.AUTH_FAILURE,
                   user="root", remote_ip="203.0.113.45"),
        make_event(event_id="e2", event_type=EventType.AUTH_FAILURE,
                   user="root", remote_ip="203.0.113.45"),
    ]
    results = run_detection(events)
    ids = [d.rule_id for d in results]
    assert "VX-001" in ids
    vx001 = next(d for d in results if d.rule_id == "VX-001")
    assert vx001.mitre == "T1110"
    assert vx001.confidence == 0.75
    assert len(vx001.matched_events) == 2


def test_sudo_rule():
    events = [
        make_event(event_id="e1", event_type=EventType.PRIVILEGE_CHANGE,
                   user="admin"),
    ]
    results = run_detection(events)
    assert any(d.rule_id == "VX-002" for d in results)


def test_shell_rule():
    events = [
        make_event(event_id="e1", event_type=EventType.PROCESS_START,
                   process_name="C:/Windows/System32/cmd.exe"),
    ]
    results = run_detection(events)
    assert any(d.rule_id == "VX-003" for d in results)


def test_sensitive_file_rule():
    events = [
        make_event(event_id="e1", event_type=EventType.FILE_MODIFY,
                   file_path="C:/Users/Public/exfil.zip"),
    ]
    results = run_detection(events)
    vx004 = next(d for d in results if d.rule_id == "VX-004")
    assert vx004.mitre == "T1005"


def test_external_connection_rule():
    events = [
        make_event(event_id="e1", event_type=EventType.NETWORK_CONNECT,
                   remote_ip="198.51.100.7"),
    ]
    results = run_detection(events)
    assert any(d.rule_id == "VX-005" for d in results)


def test_private_ip_is_not_external():
    events = [
        make_event(event_id="e1", event_type=EventType.NETWORK_CONNECT,
                   remote_ip="10.0.1.55"),
    ]
    results = run_detection(events)
    assert not any(d.rule_id == "VX-005" for d in results)


def test_detections_sorted_by_confidence():
    events = [
        make_event(event_id="e1", event_type=EventType.AUTH_FAILURE),
        make_event(event_id="e2", event_type=EventType.AUTH_FAILURE),
        make_event(event_id="e3", event_type=EventType.PROCESS_START,
                   process_name="cmd.exe"),
    ]
    results = run_detection(events)
    confidences = [d.confidence for d in results]
    assert confidences == sorted(confidences, reverse=True)
