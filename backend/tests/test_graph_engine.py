"""tests for the relationship graph engine"""
from datetime import datetime, timezone

from vanthex.graph_engine import build_graph, summarize_graph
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


def test_build_graph_creates_nodes():
    events = [
        make_event(event_id="e1", user="admin", remote_ip="10.0.1.55"),
        make_event(event_id="e2", event_type=EventType.PROCESS_START,
                   process_name="cmd.exe", process_id=4400,
                   parent_process_id=1234, user="deploy"),
        make_event(event_id="e3", event_type=EventType.FILE_MODIFY,
                   process_name="cmd.exe", file_path="C:/Users/Public/exfil.zip"),
        make_event(event_id="e4", event_type=EventType.NETWORK_CONNECT,
                   process_name="cmd.exe", remote_ip="198.51.100.7"),
    ]
    g = build_graph(events)
    assert g.number_of_nodes() > 0
    assert "host:web01" in g.nodes
    assert "user:admin" in g.nodes
    assert "ip:10.0.1.55" in g.nodes
    assert "process:cmd.exe" in g.nodes
    assert "file:C:/Users/Public/exfil.zip" in g.nodes
    assert "ip:198.51.100.7" in g.nodes


def test_summarize_finds_attack_path():
    events = [
        make_event(event_id="e1", event_type=EventType.NETWORK_CONNECT,
                   process_name="cmd.exe", remote_ip="198.51.100.7"),
        make_event(event_id="e2", event_type=EventType.FILE_MODIFY,
                   process_name="cmd.exe", file_path="C:/secret.zip"),
    ]
    g = build_graph(events)
    summary = summarize_graph(g)
    assert summary.node_count > 0
    assert summary.edge_count > 0
    assert len(summary.attack_path) >= 2


def test_summarize_handles_empty_graph():
    g = build_graph([])
    summary = summarize_graph(g)
    assert summary.node_count == 0
    assert summary.hubs == []
    assert summary.attack_path == []


def test_hubs_include_most_connected_node():
    events = [
        make_event(event_id="e1", user="admin", remote_ip="10.0.1.55"),
        make_event(event_id="e2", event_type=EventType.PROCESS_START,
                   process_name="cmd.exe", user="admin"),
        make_event(event_id="e3", event_type=EventType.FILE_MODIFY,
                   process_name="cmd.exe", file_path="C:/secret.zip"),
    ]
    g = build_graph(events)
    summary = summarize_graph(g)
    assert len(summary.hubs) >= 1
    assert summary.hubs[0][1] > 0
