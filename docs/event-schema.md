# event schema

Every log source is normalized into one `ForensicEvent`. Downstream code
(timeline, graph, detection) never reads raw logs — only these objects.

## fields

| field | type | required | description |
|-------|------|----------|-------------|
| event_id | str | yes | sha256(source:raw_line)[:16] |
| timestamp | datetime (UTC) | yes | when it happened |
| event_type | EventType | yes | normalized category |
| host | str | yes | hostname or IP |
| user | str or None | no | account involved |
| process_name | str or None | no | executable name |
| process_id | int or None | no | pid |
| parent_process_id | int or None | no | ppid |
| file_path | str or None | no | file touched |
| remote_ip | str or None | no | network peer |
| remote_port | int or None | no | network port |
| raw_source | str | yes | original log line |
| source_hash | str | yes | sha256 of raw_source |
| confidence | float | yes | 0.0 to 1.0 |
| mitre_technique | str or None | no | e.g. T1059.001 |
| tags | list[str] | yes | free-form labels |

## event types

auth.login, auth.failure, process.start, process.exit,
file.modify, file.access, network.connect, network.failure,
privilege.change

## provenance

Every event carries `raw_source` and `source_hash`. If the raw line
changes, the hash changes and `verify_manifest` fails. That's the
tamper-detection guarantee.
