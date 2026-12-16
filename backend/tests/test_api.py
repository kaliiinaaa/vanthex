"""tests for the fastapi backend"""
from fastapi.testclient import TestClient

from vanthex.api import app

client = TestClient(app)


def test_health():
    r = client.get("/health")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok"
    assert body["service"] == "vanthex"


def test_case_sample_returns_full_report():
    r = client.get("/case/sample")
    assert r.status_code == 200
    body = r.json()
    assert body["event_count"] > 0
    assert "timeline" in body
    assert "graph" in body
    assert "detections" in body
    assert body["graph_summary"]["node_count"] > 0


def test_analyze_rejects_empty_upload():
    r = client.post("/analyze")
    assert r.status_code == 400
    assert "error" in r.json()


def test_analyze_with_auth_log():
    auth_log = (
        "Jan 15 03:12:45 web01 sshd[1001]: Failed password for invalid user "
        "root from 203.0.113.45 port 40001 ssh2\n"
        "Jan 15 03:12:47 web01 sshd[1002]: Failed password for invalid user "
        "root from 203.0.113.45 port 40002 ssh2\n"
    )
    r = client.post(
        "/analyze",
        files={"auth_log": ("auth.log", auth_log, "text/plain")},
    )
    assert r.status_code == 200
    body = r.json()
    assert body["event_count"] == 2
    assert any(d["rule_id"] == "VX-001" for d in body["detections"])
