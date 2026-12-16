![vanthex demo](van.gif)
![vanthex dashboard](docs/screenshot.png)
# VANTHEX

### Digital Forensics and Cyber Incident Reconstruction

**Follow the evidence. Reconstruct the incident.**

VANTHEX is a Python-based digital forensics project designed to help investigate cyber incidents by analyzing and correlating security events from Linux and Windows systems.

During an incident, important evidence is usually scattered across different logs and systems. A failed login, a privilege change, a process execution, and an unusual network connection may be separate records, but together they can reveal a larger sequence of activity.

VANTHEX brings these records into a common event structure and organizes them into a chronological timeline. This makes it easier to examine suspicious activity, follow events across systems, and understand how individual records may be connected.

## Core Capabilities

**Cross-Platform Log Analysis**

- Parse Linux authentication logs.
- Parse Windows Sysmon XML events.
- Convert different log formats into a common forensic event structure.

**Evidence Integrity**

- Generate SHA-256 hashes for original log records.
- Retain raw log information alongside parsed events.
- Verify records against their stored integrity information.

**Event Identification**

- Generate deterministic event identifiers using source information and raw log content.
- Identify repeated records during analysis.

**Timeline Reconstruction**

- Combine events from different sources into chronological order.
- Display timestamps, event types, severity, users, and related addresses.
- Identify suspicious time gaps between recorded events.

**Investigation Foundation**

- Structure events for further correlation and investigation.
- Preserve the evidence behind each parsed event.
- Provide a foundation for relationship analysis and explainable incident detection.

## Example Investigation

The following illustrates how events from different systems can be examined together.

```text
$ vanthex timeline \
    --auth ../datasets/sample_logs/auth.log \
    --sysmon ../datasets/sample_logs/sysmon.xml \
    --host mixed

timeline: 9 events, 0 gaps

2026-01-15 03:12:45  high    auth.failure       root         203.0.113.45
2026-01-15 03:12:47  high    auth.failure       root         203.0.113.45
2026-01-15 03:13:01  medium  auth.login         admin        10.0.1.55
2026-01-15 03:13:02  high    privilege.change   admin        -
2026-01-15 03:14:15  medium  auth.login         deploy       10.0.1.55
2026-01-15 03:15:00  medium  process.start      CORP\deploy  -
2026-01-15 03:15:10  medium  process.start      CORP\deploy  -
2026-01-15 03:15:30  high    file.modify        CORP\deploy  -
2026-01-15 03:16:00  medium  network.connect    CORP\deploy  198.51.100.7
```

The timeline provides an ordered view of activity from both operating systems. An investigator can use the sequence to examine repeated authentication failures, account activity, process execution, file changes, and network connections.

A timeline does not automatically prove that an attack occurred. Each finding must be evaluated against its underlying evidence and context.

## Technical Design

VANTHEX uses a structured event model so that records from different operating systems can be processed consistently.

Each forensic event retains information such as:

- Event identifier
- Source system and log type
- Timestamp
- Event category
- Severity
- User or account
- Source address, where available
- Original raw log record
- SHA-256 integrity hash

Event identifiers are generated using:

```python
event_id = sha256(source + raw_line)[:16]
```

The integrity hash is calculated from the original record. If the record changes, its calculated hash changes as well.

Linux authentication logs do not always contain a year in their timestamps. The current parser uses an assumed year when reconstructing these timestamps, so this limitation must be considered during investigations.

## Technology Stack

| Technology | Purpose |
|---|---|
| Python | Core implementation |
| hashlib | SHA-256 evidence hashing |
| XML parsing | Windows Sysmon log processing |
| Pandas | Structured event processing |
| Pytest | Automated testing |

## Project Structure

```text
vanthex/
├── backend/
│   ├── vanthex/
│   │   ├── schema.py
│   │   ├── evidence.py
│   │   ├── timeline.py
│   │   ├── cli.py
│   │   └── parsers/
│   │       ├── linux_auth.py
│   │       └── sysmon.py
│   ├── tests/
│   └── pyproject.toml
├── datasets/
│   └── sample_logs/
│       ├── auth.log
│       └── sysmon.xml
├── docs/
│   └── event-schema.md
└── README.md
```

## Installation

Clone the repository:

```bash
git clone https://github.com/kaliiinaaa/vanthex.git
cd vanthex/backend
```

Create and activate a virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Install the project:

```bash
python -m pip install -e .
```

Run the tests:

```bash
python -m pytest -v
```

## Usage

Parse Linux authentication logs:

```bash
vanthex parse \
    --source auth \
    --input ../datasets/sample_logs/auth.log \
    --host web01
```

Parse Windows Sysmon logs:

```bash
vanthex parse \
    --source sysmon \
    --input ../datasets/sample_logs/sysmon.xml \
    --host win01
```

Build a combined timeline:

```bash
vanthex timeline \
    --auth ../datasets/sample_logs/auth.log \
    --sysmon ../datasets/sample_logs/sysmon.xml \
    --host mixed
```

## Testing and Data

VANTHEX uses sample log files and controlled security scenarios for development and testing.

The test suite checks event parsing, event structure, evidence hashing, and timeline functionality.

Only synthetic scenarios and authorized lab data should be used for testing. The example records in this README are illustrative.

## Why VANTHEX?

Security investigations are not just about finding suspicious log entries. They require understanding how events relate to one another, preserving the evidence, and reconstructing what may have happened.

VANTHEX focuses on that process: collecting records, structuring evidence, organizing activity, and making investigations easier to follow.

**Follow the evidence. Reconstruct the incident.**
