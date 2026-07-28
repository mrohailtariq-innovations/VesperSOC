"""
collectors/network_collector.py

Real-time network traffic monitoring via scapy + Npcap.

Only TCP is captured by default (bpf_filter: "tcp" in config.yaml) - this
keeps event volume manageable on an 8GB host. We emit one normalized event
per TCP segment we see, tagged with its flags, and let the detection engine
(rule_engine.py) do the stateful analysis - e.g. counting unique
destination ports per source IP in a time window to catch port scans
(MITRE T1046).

packet_to_event() is a pure function: given a scapy packet, it returns our
normalized event dict or None if the packet isn't one we care about. This
is what's actually tested here, using synthetically constructed packets -
scapy can build a fully valid in-memory TCP/IP packet without any real
network access, which is exactly what a unit test needs.

sniff() itself (live capture) requires Npcap + admin privileges and only
works where the actual driver is present - that part is validated on your
Windows host, not in this sandbox.
"""

import threading
from typing import Optional

from core.event_bus import EventBus, make_event
from core.logger import get_logger

logger = get_logger(__name__)

# TCP flag bit meanings (from the TCP header spec - standard networking reference)
FLAG_FIN = 0x01
FLAG_SYN = 0x02
FLAG_RST = 0x04
FLAG_PSH = 0x08
FLAG_ACK = 0x10


def _decode_flags(flags: int) -> list:
    names = []
    if flags & FLAG_SYN:
        names.append("SYN")
    if flags & FLAG_ACK:
        names.append("ACK")
    if flags & FLAG_FIN:
        names.append("FIN")
    if flags & FLAG_RST:
        names.append("RST")
    if flags & FLAG_PSH:
        names.append("PSH")
    return names


def packet_to_event(pkt) -> Optional[dict]:
    """Pure function: scapy Packet -> normalized event dict, or None to skip.
    Only emits an event for TCP-over-IP packets - anything else (ARP, IPv6
    without TCP, etc.) is silently skipped in this build."""
    if not pkt.haslayer("IP") or not pkt.haslayer("TCP"):
        return None

    ip_layer = pkt["IP"]
    tcp_layer = pkt["TCP"]
    flag_names = _decode_flags(int(tcp_layer.flags))

    event_type = "tcp_syn" if flag_names == ["SYN"] else "tcp_segment"
    # A bare SYN (no ACK) with no data is a *connection attempt* - the
    # single most useful signal for port-scan detection. We flag it as its
    # own event_type so the rule engine can filter cheaply.

    severity_hint = "low"

    details = {
        "src_ip": ip_layer.src,
        "dst_ip": ip_layer.dst,
        "src_port": int(tcp_layer.sport),
        "dst_port": int(tcp_layer.dport),
        "flags": flag_names,
        "length": len(pkt),
    }
    return make_event("network", event_type, severity_hint, details)


class NetworkCollector:
    def __init__(self, bus: EventBus, bpf_filter: str = "tcp", interface: Optional[str] = None):
        self._bus = bus
        self._bpf_filter = bpf_filter
        self._interface = interface

    def _on_packet(self, pkt):
        try:
            event = packet_to_event(pkt)
            if event:
                self._bus.publish(event)
        except Exception:
            logger.exception("Failed to parse a captured packet")

    def run_blocking_until_stopped(self, stop_event: threading.Event):
        logger.info("Network collector starting (filter=%r, interface=%r) - requires admin + Npcap on Windows",
                     self._bpf_filter, self._interface)
        try:
            # Imported here, not at module load time, so the rest of the project
            # (and its tests) can run on a machine/OS where scapy's Windows/Npcap
            # capture backend isn't available. Importing inside the try means an
            # import failure (e.g. scapy not installed in this venv) gets the
            # same clear logging as a capture failure, instead of a bare traceback.
            from scapy.all import sniff

            sniff_kwargs = dict(
                prn=self._on_packet,
                filter=self._bpf_filter,
                store=False,
                stop_filter=lambda _pkt: stop_event.is_set(),
            )
            if self._interface:  # only pass iface if actually set - let scapy auto-select otherwise
                sniff_kwargs["iface"] = self._interface
            sniff(**sniff_kwargs)
        except PermissionError:
            logger.error(
                "Network collector could not open a capture device - PERMISSION DENIED. "
                "Run VS Code / PowerShell as Administrator and confirm Npcap is installed."
            )
        except OSError as e:
            logger.error(
                "Network collector failed to start (%s). Common causes on Windows: Npcap not installed, "
                "or not running elevated. See README troubleshooting section.", e
            )
        except Exception:
            # Catch-all: scapy can raise several other exception types (e.g. Scapy_Exception
            # if no capturable interface is found at all) that aren't PermissionError/OSError -
            # without this, those would silently kill the thread with no specific diagnosis logged.
            logger.exception(
                "Network collector failed with an unexpected error. If interface=null in "
                "config.yaml isn't finding your adapter, try setting it explicitly - run "
                "`from scapy.all import show_interfaces; show_interfaces()` in a Python shell "
                "to list valid interface names."
            )
        logger.info("Network collector stopped")
