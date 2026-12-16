![vanthex demo](van.gif)
![vanthex dashboard](docs/screenshot.png)
# VANTHEX

### Digital Forensics and Cyber Incident Reconstruction

**Follow the evidence. Reconstruct the incident.**

VANTHEX is a Python-based digital forensics tool that brings together security events from Linux and Windows systems to help investigate cyber incidents.

Security logs often tell different parts of the same story. A failed login, a privilege change, a process execution, a file modification, and an unusual network connection might be related, but finding those connections manually can be difficult.

VANTHEX takes these records, converts them into a common forensic event format, and organizes them into a chronological timeline. The goal is to make it easier to follow suspicious activity, understand how events are connected, and identify the evidence behind an investigation.

## Main Features

- Linux authentication log parsing
- Windows Sysmon event parsing
- Standardized forensic event representation
- SHA-256 evidence hashing and manifest verification
- Deterministic event identification
- Chronological timeline reconstruction
- Event severity assessment
- Suspicious time-gap detection
- Relationship analysis between users, processes, files, and network activity
- MITRE ATT&CK technique mapping
- Evidence-based investigation reports

## Development Milestones

- [x] Step 1: Event schema, evidence integrity, Linux authentication parser and CLI
- [x] Step 2: Timeline engine and Windows Sysmon parser
- [x ] Step 3: Entity relationship graph using NetworkX
- [x ] Step 4: Explainable detection rules and MITRE ATT&CK mapping
- [x ] Step 5: FastAPI backend
- [ ] Step 6: React investigation interface

## Example Investigation

The following example shows how VANTHEX brings Linux and Windows security events into one timeline.

```text
$ vanthex timeline \
    --auth ../datasets/sample_logs/auth.log \
    --sysmon ../datasets/sample_logs/sysmon.xml \
    --host mixed

timeline: 9 events, 0 gaps

2026-01-15 03:12:45  high    auth.failure      root        203.0.113.45
2026-01-15 03:12:47  high    auth.failure      root        203.0.113.45
2026-01-15 03:13:01  medium  auth.login        admin       10.0.1.55
2026-01-15 03:13:02  high    privilege.change  admin       -
2026-01-15 03:14:15  medium  auth.login        deploy      10.0.1.55
2026-01-15 03:15:00  medium  process.start     CORP\deploy -
2026-01-15 03:15:10  medium  process.start     CORP\deploy -
2026-01-15 03:15:30  high    file.modify       CORP\deploy -
2026-01-15 03:16:00  medium  network.connect   CORP\deploy 198.51.100.7
```

The example combines authentication, privilege, process, file, and network events into a single chronological view.

The events are illustrative and do not, by themselves, prove that an attack occurred.

## Technologies

| Technology | Use |
|---|---|
| Python | Core processing and investigation logic |
| SHA-256 | Evidence integrity |
| Pandas | Event data processing |
| NetworkX | Entity relationships and graph algorithms |
| SQLite | Evidence storage |
| FastAPI | Backend development |
| React | Investigation interface |
| Pytest | Automated testing |
| Git | Version control |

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

```bash
git clone https://github.com/kaliiinaaa/vanthex.git
cd vanthex/backend

python3 -m venv .venv
source .venv/bin/activate

python -m pip install -e .
python -m pytest -v
```

## Usage

Parse Linux authentication logs:

```bash
vanthex parse --source auth \
    --input ../datasets/sample_logs/auth.log \
    --host web01
```

Parse Windows Sysmon events:

```bash
vanthex parse --source sysmon \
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

## Technical Notes

- Original log records are retained with their SHA-256 hashes.
- Event identifiers use `sha256(source + raw_line)[:16]` to produce consistent IDs for repeated input.
- Evidence manifests provide a reference for checking whether records have changed.
- Linux syslog timestamps do not include a year, so the parser currently assumes 2026.

## Data and Testing

VANTHEX uses synthetic attack scenarios and authorized laboratory logs. Its sample datasets are intended for controlled investigation and testing.

---

**VANTHEX**

*Follow the evidence. Reconstruct the incident.*
