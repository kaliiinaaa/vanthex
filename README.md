>> VANTHEX
>  Digital Forensics & Cyber Incident Reconstruction

Follow the evidence. Reconstruct the incident.

VANTHEX is a Python-based digital forensics project focused on investigating cyber incidents through system logs and digital evidence.

The idea is to connect information from different sources, such as Linux authentication logs, Windows events, process activity, file changes, and network connections, to understand how an incident happened and what evidence supports the investigation.

Instead of looking at each security event separately, VANTHEX aims to bring related events together into timelines and relationship graphs that make investigations easier to understand.

>  Key Features

- **Log Analysis:** Parse and normalize security logs into structured forensic events.
- **Evidence Integrity:** Use SHA-256 hashing to identify changes to original log records.
- **Event Tracking:** Generate deterministic IDs to identify repeated records.
- **Timeline Reconstruction:** Organize related events chronologically.
- **Relationship Analysis:** Connect users, processes, files, hosts, and network activity.
- **Threat Mapping:** Associate relevant findings with MITRE ATT&CK techniques.
- **Explainable Investigation:** Show the evidence and reasoning behind suspicious activity.

>  Technologies

| Technology | Purpose |
|---|---|
| Python | Core investigation engine |
| SHA-256 | Evidence integrity |
| Pandas | Event processing |
| NetworkX | Graph analysis |
| SQLite | Evidence storage |
| FastAPI | Backend API |
| React | User interface |
| Pytest | Automated testing |

>  Project Structure

```text
vanthex/
├── backend/
│   ├── vanthex/
│   │   ├── schema.py
│   │   ├── evidence.py
│   │   ├── cli.py
│   │   └── parsers/
│   ├── tests/
│   └── pyproject.toml
├── datasets/
│   └── sample_logs/
├── docs/
└── README.md
```

>  Running VANTHEX

```bash
git clone https://github.com/kaliiinaaa/vanthex.git
cd vanthex/backend

python3 -m venv .venv
source .venv/bin/activate

python -m pip install -e .
python -m pytest -v
```

Run the Linux authentication log parser:

```bash
vanthex parse --input ../datasets/sample_logs/auth.log --host web01
```

>  What I'm Exploring

- Digital forensics and evidence handling
- Linux and Windows security logs
- Cryptography and data integrity
- Data structures and graph algorithms
- Cyberattack investigation and reconstruction
- Explainable security analysis
- Backend and full-stack development

VANTHEX uses synthetic attack scenarios and authorized laboratory data for investigation and testing.


VANTHEX — Follow the evidence. Reconstruct the incident.**
