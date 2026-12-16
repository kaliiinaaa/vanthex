"""explainable detection rules + mitre att&ck mapping"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Iterable

from .schema import EventType, ForensicEvent


@dataclass
class Rule:
    id: str
    name: str
    mitre: str
    confidence: float
    explanation: str
    match: Callable[[list[ForensicEvent]], list[ForensicEvent]]


@dataclass
class Detection:
    rule_id: str
    name: str
    mitre: str
    confidence: float
    explanation: str
    matched_events: list[ForensicEvent] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "name": self.name,
            "mitre": self.mitre,
            "confidence": self.confidence,
            "explanation": self.explanation,
            "matched_event_ids": [e.event_id for e in self.matched_events],
        }


def _auth_failures(events):
    return [e for e in events if e.event_type == EventType.AUTH_FAILURE]


def _privilege_changes(events):
    return [e for e in events if e.event_type == EventType.PRIVILEGE_CHANGE]


def _file_modifies(events):
    return [e for e in events if e.event_type == EventType.FILE_MODIFY]


def _network_connects(events):
    return [e for e in events if e.event_type == EventType.NETWORK_CONNECT]


def _shell_processes(events):
    shells = {"powershell.exe", "cmd.exe", "bash", "sh", "wscript.exe"}
    return [
        e for e in events
        if e.event_type == EventType.PROCESS_START
        and e.process_name
        and e.process_name.split("\\")[-1].split("/")[-1].lower() in shells
    ]


def _rule_brute_force(events):
    failures = _auth_failures(events)
    if len(failures) >= 2:
        return failures
    return []


def _rule_sudo_privilege(events):
    return _privilege_changes(events)


def _rule_shell_spawn(events):
    return _shell_processes(events)


def _rule_sensitive_file_modify(events):
    sensitive = ("/etc/shadow", "exfil", ".zip", ".7z", ".rar")
    out = []
    for e in _file_modifies(events):
        path = (e.file_path or "").lower()
        if any(s in path for s in sensitive):
            out.append(e)
    return out


def _rule_external_connection(events):
    # external = not private ipv4 ranges
    private_prefixes = ("10.", "192.168.", "127.", "172.16.", "172.17.",
                        "172.18.", "172.19.", "172.2", "172.30.", "172.31.")
    out = []
    for e in _network_connects(events):
        ip = e.remote_ip or ""
        if ip and not ip.startswith(private_prefixes):
            out.append(e)
    return out


RULES: list[Rule] = [
    Rule(
        id="VX-001",
        name="repeated authentication failures",
        mitre="T1110",
        confidence=0.75,
        explanation=(
            "multiple failed authentication attempts observed. "
            "may indicate brute force or credential guessing."
        ),
        match=_rule_brute_force,
    ),
    Rule(
        id="VX-002",
        name="privilege change via sudo",
        mitre="T1548.003",
        confidence=0.7,
        explanation=(
            "a user elevated privileges using sudo. verify whether the "
            "command was expected for this account."
        ),
        match=_rule_sudo_privilege,
    ),
    Rule(
        id="VX-003",
        name="shell process execution",
        mitre="T1059.001",
        confidence=0.6,
        explanation=(
            "a shell or script interpreter was started. shells are commonly "
            "used for post-exploitation activity."
        ),
        match=_rule_shell_spawn,
    ),
    Rule(
        id="VX-004",
        name="sensitive file modification",
        mitre="T1005",
        confidence=0.8,
        explanation=(
            "a file matching sensitive patterns (shadow, archive, exfil) was "
            "modified. check whether this was authorized."
        ),
        match=_rule_sensitive_file_modify,
    ),
    Rule(
        id="VX-005",
        name="external network connection",
        mitre="T1041",
        confidence=0.65,
        explanation=(
            "a process connected to a non-private IP address. verify whether "
            "this is expected egress traffic."
        ),
        match=_rule_external_connection,
    ),
]


def run_detection(events: Iterable[ForensicEvent]) -> list[Detection]:
    events = list(events)
    results: list[Detection] = []
    for rule in RULES:
        matched = rule.match(events)
        if matched:
            results.append(Detection(
                rule_id=rule.id,
                name=rule.name,
                mitre=rule.mitre,
                confidence=rule.confidence,
                explanation=rule.explanation,
                matched_events=matched,
            ))
    results.sort(key=lambda d: d.confidence, reverse=True)
    return results
