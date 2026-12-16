"""parses linux auth.log lines into ForensicEvent objects"""
from __future__ import annotations

import re
from datetime import datetime, timezone

from ..schema import EventType, ForensicEvent, hash_evidence, make_event_id

SOURCE = "linux.auth.log"

_SSHD_ACCEPTED = re.compile(
    r"sshd\[(?P<pid>\d+)\]: Accepted (?P<method>\w+) for (?P<user>\S+) "
    r"from (?P<ip>\d+\.\d+\.\d+\.\d+) port (?P<port>\d+)"
)
_SSHD_FAILED = re.compile(
    r"sshd\[(?P<pid>\d+)\]: Failed (?P<method>\w+) for (?:invalid user )?"
    r"(?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+) port (?P<port>\d+)"
)
_SUDO = re.compile(r"sudo: (?P<user>\S+) : .*COMMAND=(?P<cmd>.+)")
_SYSLOG_TS = re.compile(
    r"^(?P<mon>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})"
)


def _parse_syslog_timestamp(line: str, year: int = 2026) -> datetime | None:
    m = _SYSLOG_TS.match(line)
    if not m:
        return None
    dt = datetime.strptime(
        f"{year} {m['mon']} {m['day']} {m['time']}", "%Y %b %d %H:%M:%S"
    )
    return dt.replace(tzinfo=timezone.utc)


def _make_event(*, line, timestamp, event_type, host,
                user=None, process_name=None, process_id=None,
                remote_ip=None, remote_port=None, tags=None) -> ForensicEvent:
    return ForensicEvent(
        event_id=make_event_id(SOURCE, line),
        timestamp=timestamp,
        event_type=event_type,
        host=host,
        user=user,
        process_name=process_name,
        process_id=process_id,
        remote_ip=remote_ip,
        remote_port=remote_port,
        raw_source=line,
        source_hash=hash_evidence(line),
        confidence=1.0,
        tags=tags or [],
    )


def parse_line(line: str, host: str = "unknown") -> ForensicEvent | None:
    line = line.strip()
    if not line:
        return None

    ts = _parse_syslog_timestamp(line)
    if ts is None:
        return None

    m = _SSHD_ACCEPTED.search(line)
    if m:
        return _make_event(
            line=line, timestamp=ts, event_type=EventType.AUTH_LOGIN,
            host=host, user=m["user"], process_name="sshd",
            process_id=int(m["pid"]), remote_ip=m["ip"],
            remote_port=int(m["port"]),
            tags=[f"auth_method:{m['method']}"],
        )

    m = _SSHD_FAILED.search(line)
    if m:
        return _make_event(
            line=line, timestamp=ts, event_type=EventType.AUTH_FAILURE,
            host=host, user=m["user"], process_name="sshd",
            process_id=int(m["pid"]), remote_ip=m["ip"],
            remote_port=int(m["port"]),
            tags=["brute_force_candidate"],
        )

    m = _SUDO.search(line)
    if m:
        return _make_event(
            line=line, timestamp=ts, event_type=EventType.PRIVILEGE_CHANGE,
            host=host, user=m["user"], process_name="sudo",
            tags=[f"command:{m['cmd'].strip()}"],
        )

    return None


def parse_file(path: str, host: str = "unknown") -> list[ForensicEvent]:
    events = []
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            ev = parse_line(line, host=host)
            if ev is not None:
                events.append(ev)
    return events
