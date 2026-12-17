"""event schema for vanthex"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Optional


class EventType(str, Enum):
    AUTH_LOGIN = "auth.login"
    AUTH_FAILURE = "auth.failure"
    PROCESS_START = "process.start"
    PROCESS_EXIT = "process.exit"
    FILE_MODIFY = "file.modify"
    FILE_ACCESS = "file.access"
    NETWORK_CONNECT = "network.connect"
    NETWORK_FAILURE = "network.failure"
    PRIVILEGE_CHANGE = "privilege.change"


def hash_evidence(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def make_event_id(source: str, raw_line: str) -> str:
    digest = hashlib.sha256(f"{source}:{raw_line}".encode("utf-8")).hexdigest()
    return digest[:16]


@dataclass
class ForensicEvent:
    event_id: str
    timestamp: datetime
    event_type: EventType
    host: str
    raw_source: str
    source_hash: str
    confidence: float = 1.0
    user: Optional[str] = None
    process_name: Optional[str] = None
    process_id: Optional[int] = None
    parent_process_id: Optional[int] = None
    file_path: Optional[str] = None
    remote_ip: Optional[str] = None
    remote_port: Optional[int] = None
    mitre_technique: Optional[str] = None
    tags: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "event_id": self.event_id,
            "timestamp": self.timestamp.isoformat(),
            "event_type": self.event_type.value,
            "host": self.host,
            "user": self.user,
            "process_name": self.process_name,
            "process_id": self.process_id,
            "parent_process_id": self.parent_process_id,
            "file_path": self.file_path,
            "remote_ip": self.remote_ip,
            "remote_port": self.remote_port,
            "raw_source": self.raw_source,
            "source_hash": self.source_hash,
            "confidence": self.confidence,
            "mitre_technique": self.mitre_technique,
            "tags": self.tags,
        }
# trigger rescan
