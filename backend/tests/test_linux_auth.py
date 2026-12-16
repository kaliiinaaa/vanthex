"""tests for the auth.log parser"""
from datetime import datetime, timezone

from vanthex.parsers.linux_auth import parse_file, parse_line
from vanthex.schema import EventType


def test_parse_accepted_login():
    line = (
        "Jan 15 03:13:01 web01 sshd[1003]: Accepted publickey for admin "
        "from 10.0.1.55 port 51234 ssh2"
    )
    ev = parse_line(line, host="web01")
    assert ev is not None
    assert ev.event_type == EventType.AUTH_LOGIN
    assert ev.user == "admin"
    assert ev.remote_ip == "10.0.1.55"
    assert ev.remote_port == 51234
    assert ev.process_id == 1003
    assert ev.timestamp == datetime(
        2026, 1, 15, 3, 13, 1, tzinfo=timezone.utc
    )
    assert len(ev.source_hash) == 64


def test_parse_failed_login():
    line = (
        "Jan 15 03:12:45 web01 sshd[1001]: Failed password for invalid user "
        "root from 203.0.113.45 port 40001 ssh2"
    )
    ev = parse_line(line, host="web01")
    assert ev is not None
    assert ev.event_type == EventType.AUTH_FAILURE
    assert ev.user == "root"
    assert ev.remote_ip == "203.0.113.45"
    assert "brute_force_candidate" in ev.tags


def test_parse_sudo_privilege_change():
    line = (
        "Jan 15 03:13:02 web01 sudo: admin : TTY=pts/0 ; PWD=/home/admin ; "
        "USER=root ; COMMAND=/usr/bin/cat /etc/shadow"
    )
    ev = parse_line(line, host="web01")
    assert ev is not None
    assert ev.event_type == EventType.PRIVILEGE_CHANGE
    assert ev.user == "admin"


def test_parse_file_returns_five_events():
    events = parse_file("../datasets/sample_logs/auth.log", host="web01")
    assert len(events) == 5
    types = [e.event_type for e in events]
    assert types.count(EventType.AUTH_FAILURE) == 2
    assert types.count(EventType.AUTH_LOGIN) == 2
    assert types.count(EventType.PRIVILEGE_CHANGE) == 1


def test_event_id_is_deterministic():
    line = (
        "Jan 15 03:13:01 web01 sshd[1003]: Accepted publickey for admin "
        "from 10.0.1.55 port 51234 ssh2"
    )
    a = parse_line(line, host="web01")
    b = parse_line(line, host="web01")
    assert a.event_id == b.event_id

