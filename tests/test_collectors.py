"""
tests/test_collectors.py

FIM and the process side of process/registry monitoring are fully
cross-platform and tested here against a real filesystem / real OS
processes. Network packet *parsing* is tested with real, synthetically
constructed scapy packets (no live capture needed to validate parsing
correctness). Registry reading itself (`winreg`) is Windows-only and is
NOT exercised here - see collectors/process_registry_collector.py's
docstring; only its pure diff_registry_snapshots() logic is covered.
"""

import subprocess
import time

import pytest

from collectors.file_integrity_collector import FileIntegrityCollector, hash_file, build_baseline
from collectors.process_registry_collector import (
    diff_process_snapshots, diff_registry_snapshots, get_process_snapshot, ProcessRegistryCollector,
)
from collectors.network_collector import packet_to_event
from core.event_bus import EventBus


# ---------- File Integrity ----------

def test_hash_file_changes_with_content(tmp_path):
    f = tmp_path / "a.txt"
    f.write_text("hello world")
    h1 = hash_file(str(f))
    f.write_text("hello world - changed")
    h2 = hash_file(str(f))
    assert h1 is not None and len(h1) == 64
    assert h1 != h2


def test_build_baseline_walks_directory(tmp_path):
    (tmp_path / "a.txt").write_text("x")
    (tmp_path / "b.txt").write_text("y")
    baseline = build_baseline([str(tmp_path)])
    assert len(baseline) == 2


def test_fim_collector_real_filesystem_events(tmp_path):
    bus = EventBus(max_size=100)
    collector = FileIntegrityCollector(bus, [str(tmp_path)])
    collector.start()
    time.sleep(0.5)

    (tmp_path / "new_file.txt").write_text("initial content")
    time.sleep(0.7)
    collector.stop()

    events = []
    while bus.qsize() > 0:
        events.append(bus.consume(timeout=1))
    types = [e["event_type"] for e in events]
    assert "file_created" in types


def test_fim_collector_detects_real_hash_change(tmp_path):
    f = tmp_path / "watched.txt"
    f.write_text("original")

    bus = EventBus(max_size=100)
    collector = FileIntegrityCollector(bus, [str(tmp_path)])
    collector.start()
    time.sleep(0.5)

    f.write_text("TAMPERED CONTENT")
    time.sleep(0.7)
    collector.stop()

    events = []
    while bus.qsize() > 0:
        events.append(bus.consume(timeout=1))
    hash_change_events = [e for e in events if e["event_type"] == "file_hash_changed"]
    assert len(hash_change_events) >= 1
    assert hash_change_events[0]["details"]["old_hash"] != hash_change_events[0]["details"]["new_hash"]
    assert hash_change_events[0]["severity_hint"] == "high"


# ---------- Process / Registry ----------

def test_diff_registry_snapshots_detects_added_value():
    old = {"OneDrive": "C:\\OneDrive.exe"}
    new = {"OneDrive": "C:\\OneDrive.exe", "EvilPersistence": "C:\\Temp\\evil.exe"}
    changes = diff_registry_snapshots(old, new)
    assert len(changes) == 1
    assert changes[0]["change"] == "added"
    assert changes[0]["name"] == "EvilPersistence"


def test_diff_registry_snapshots_detects_modified_and_removed():
    a = {"X": "1"}
    b = {"X": "2"}
    assert diff_registry_snapshots(a, b)[0]["change"] == "modified"
    assert diff_registry_snapshots(b, {})[0]["change"] == "removed"


def test_diff_process_snapshots_detects_started_and_stopped():
    old = {100: {"name": "explorer.exe"}, 200: {"name": "chrome.exe"}}
    new = {100: {"name": "explorer.exe"}, 300: {"name": "powershell.exe"}}
    changes = diff_process_snapshots(old, new)
    started = [c for c in changes if c["change"] == "started"]
    stopped = [c for c in changes if c["change"] == "stopped"]
    assert len(started) == 1 and started[0]["pid"] == 300
    assert len(stopped) == 1 and stopped[0]["pid"] == 200


def test_process_collector_detects_real_spawned_process():
    bus = EventBus(max_size=100)
    collector = ProcessRegistryCollector(bus, registry_keys=[], poll_interval=1)
    collector._poll_processes()  # baseline

    p = subprocess.Popen(["sleep", "3"])
    time.sleep(0.3)
    collector._poll_processes()

    events = []
    while bus.qsize() > 0:
        events.append(bus.consume(timeout=1))
    started = [e for e in events if e["event_type"] == "process_started"]
    assert any("sleep" in e["details"]["name"] for e in started)
    p.wait()


# ---------- Network packet parsing ----------

def test_packet_to_event_classifies_bare_syn():
    from scapy.all import IP, TCP
    pkt = IP(src="10.0.0.5", dst="10.0.0.100") / TCP(sport=51000, dport=445, flags="S")
    event = packet_to_event(pkt)
    assert event["event_type"] == "tcp_syn"
    assert event["details"]["dst_port"] == 445


def test_packet_to_event_distinguishes_synack_from_syn():
    from scapy.all import IP, TCP
    pkt = IP(src="10.0.0.100", dst="10.0.0.5") / TCP(sport=445, dport=51000, flags="SA")
    event = packet_to_event(pkt)
    assert event["event_type"] == "tcp_segment"
    assert set(event["details"]["flags"]) == {"SYN", "ACK"}


def test_packet_to_event_skips_non_tcp():
    from scapy.all import ARP, Ether
    pkt = Ether() / ARP()
    assert packet_to_event(pkt) is None
