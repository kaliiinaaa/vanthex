"""tests for the sysmon xml parser"""
from vanthex.parsers.sysmon import parse_file, parse_xml
from vanthex.schema import EventType


SAMPLE = """<?xml version="1.0"?>
<Events>
  <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
    <System>
      <EventID>1</EventID>
      <TimeCreated SystemTime="2026-01-15 03:15:00.000"/>
    </System>
    <EventData>
      <Data Name="Image">C:\\Windows\\System32\\cmd.exe</Data>
      <Data Name="ProcessId">4400</Data>
      <Data Name="ParentProcessId">1234</Data>
      <Data Name="User">CORP\\deploy</Data>
    </EventData>
  </Event>
  <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
    <System>
      <EventID>3</EventID>
      <TimeCreated SystemTime="2026-01-15 03:16:00.000"/>
    </System>
    <EventData>
      <Data Name="Image">C:\\Windows\\System32\\cmd.exe</Data>
      <Data Name="ProcessId">4400</Data>
      <Data Name="DestinationIp">198.51.100.7</Data>
      <Data Name="DestinationPort">443</Data>
    </EventData>
  </Event>
  <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
    <System>
      <EventID>11</EventID>
      <TimeCreated SystemTime="2026-01-15 03:15:30.000"/>
    </System>
    <EventData>
      <Data Name="Image">C:\\Windows\\System32\\cmd.exe</Data>
      <Data Name="TargetFilename">C:\\Users\\Public\\exfil.zip</Data>
    </EventData>
  </Event>
</Events>
"""


def test_parse_process_create():
    events = parse_xml(SAMPLE, host="win01")
    starts = [e for e in events if e.event_type == EventType.PROCESS_START]
    assert len(starts) == 1
    e = starts[0]
    assert e.process_name.endswith("cmd.exe")
    assert e.process_id == 4400
    assert e.parent_process_id == 1234
    assert e.user == "CORP\\deploy"
    assert "sysmon:1" in e.tags


def test_parse_network_connect():
    events = parse_xml(SAMPLE, host="win01")
    nets = [e for e in events if e.event_type == EventType.NETWORK_CONNECT]
    assert len(nets) == 1
    assert nets[0].remote_ip == "198.51.100.7"
    assert nets[0].remote_port == 443
    assert "sysmon:3" in nets[0].tags


def test_parse_file_create():
    events = parse_xml(SAMPLE, host="win01")
    files = [e for e in events if e.event_type == EventType.FILE_MODIFY]
    assert len(files) == 1
    assert files[0].file_path.endswith("exfil.zip")
    assert "sysmon:11" in files[0].tags


def test_parse_file_from_disk():
    events = parse_file("../datasets/sample_logs/sysmon.xml", host="win01")
    assert len(events) == 4
    types = [e.event_type for e in events]
    assert types.count(EventType.PROCESS_START) == 2
    assert types.count(EventType.NETWORK_CONNECT) == 1
    assert types.count(EventType.FILE_MODIFY) == 1


def test_source_hash_is_set():
    events = parse_xml(SAMPLE, host="win01")
    for e in events:
        assert len(e.source_hash) == 64
