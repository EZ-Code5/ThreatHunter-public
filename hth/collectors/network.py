"""Home network scanner: discover devices, probe ports, track what is new.

Safety is the dominant concern here, so the rules are explicit:

* only **private** IPv4 ranges are ever scanned (RFC1918), never the machine's
  public address and never a range borrowed from a VPN,
* virtual/VPN adapters (Hyper-V, VMware, WSL, Tailscale, WireGuard) are skipped
  by name and can be overridden explicitly,
* a network larger than a /24 is refused,
* every scan needs an explicit ``confirm`` flag coming from a UI checkbox.

Vendor names come from an OUI table the user downloads once
(``Update vendor data``); nothing third-party is bundled with the project, and a
missing table simply means "vendor unknown".
"""

from __future__ import annotations

import csv
import ipaddress
import json
import os
import socket
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import psutil

from ..core import watchlist
from ..core.findings import make_dedupe_key, utcnow
from ..core.models import CollectorContext, CollectorResult, RawFinding
from ..core.winapi.runner import CREATE_NO_WINDOW
from ..intel.indicators import is_matchable_ip

MODULE = "network"

#: Ports probed on every discovered device. The extra entries past the PRD list
#: exist because they identify the device class (printers, cameras, phones).
COMMON_PORTS = (
    21, 22, 23, 53, 80, 139, 443, 445, 515, 554, 631, 1900, 3389, 5000,
    7000, 8009, 8080, 8443, 9100, 32400, 62078,
)

#: Port -> human label. Anything here is reported as "risky" on an untrusted device.
RISKY_PORTS: dict[int, str] = {
    21: "FTP",
    23: "Telnet",
    445: "SMB",
    3389: "Remote Desktop",
    5900: "VNC",
    7547: "TR-069 management",
}

#: Ports that a *serious* flag should be raised for.
_HIGH_RISK_PORTS = {23, 3389, 445}

#: Adapter name fragments that mean "not the home LAN".
_VIRTUAL_ADAPTER_MARKERS = (
    "vethernet",
    "hyper-v",
    "vmware",
    "virtualbox",
    "vbox",
    "wsl",
    "tailscale",
    "wireguard",
    "zerotier",
    "openvpn",
    "tap-",
    "tun",
    "loopback",
    "bluetooth",
    "npcap",
)

OUI_URL = "https://raw.githubusercontent.com/wireshark/wireshark/master/manuf"

#: Vendor tables, tried in order. The GitHub path moved once already, so the
#: updater accepts any of these and parses both the manuf and nmap formats.
VENDOR_SOURCES = (
    "https://www.wireshark.org/download/automated/data/manuf",
    "https://raw.githubusercontent.com/nmap/nmap/master/nmap-mac-prefixes",
)

#: Below this many parsed prefixes the download is treated as broken.
MIN_VENDOR_ROWS = 1000

#: Common web ports are excluded from "new destination" noise.
_QUIET_PORTS = {53, 80, 123, 443, 8080, 8443}

MAX_HOSTS = 254
PING_WORKERS = 32
PORT_WORKERS = 48
PORT_TIMEOUT = 0.4
PING_TIMEOUT_MS = 500


@dataclass(slots=True)
class LocalNetwork:
    """The subnet we are allowed to scan."""

    interface: str
    address: str
    prefix: int
    network: ipaddress.IPv4Network

    @property
    def description(self) -> str:
        return f"{self.network} on {self.interface} ({self.address})"


@dataclass(slots=True)
class Discovered:
    """One device found during a sweep."""

    ip: str
    mac: str
    vendor: str | None = None
    hostname: str | None = None
    ports: list[int] = field(default_factory=list)
    device_type: str | None = None
    server_hint: str | None = None
    name_source: str | None = None


# --------------------------------------------------------------------------
# Safety: which subnet may be scanned
# --------------------------------------------------------------------------


def is_virtual_adapter(name: str, description: str = "") -> bool:
    text = f"{name} {description}".lower()
    return any(marker in text for marker in _VIRTUAL_ADAPTER_MARKERS)


#: Carrier-grade NAT / Tailscale space. Never a home LAN.
_CGNAT = ipaddress.IPv4Network("100.64.0.0/10")


def validate_target(network: ipaddress.IPv4Network) -> str | None:
    """Return an error message when the range must not be scanned."""
    # Checked first: 100.64/10 is not "private" to the ipaddress module, and a
    # Tailscale user deserves a clearer message than "not a private range".
    if network.overlaps(_CGNAT):
        return (
            f"{network} is carrier-grade NAT (Tailscale/VPN space), not a home LAN. "
            "Scan your real adapter instead."
        )
    if not network.is_private:
        return f"{network} is not a private range - refusing to scan it."
    if network.prefixlen < 24:
        return (
            f"{network} is larger than a /24. Narrow the scope (a home LAN is "
            "/24 or smaller) before scanning."
        )
    if network.is_loopback:
        return f"{network} is loopback."
    return None


def detect_subnet(
    settings: dict[str, Any] | None = None,
    *,
    stats: dict[str, Any] | None = None,
) -> LocalNetwork | None:
    """Pick the active private IPv4 adapter, skipping virtual/VPN interfaces."""
    settings = settings or {}
    override = str(settings.get("network_interface") or "").strip().lower()
    statistics = stats if stats is not None else psutil.net_if_stats()

    candidates: list[LocalNetwork] = []
    for name, addresses in psutil.net_if_addrs().items():
        state = statistics.get(name)
        if state is not None and not state.isup:
            continue
        if override:
            if name.lower() != override:
                continue
        elif is_virtual_adapter(name):
            continue
        for address in addresses:
            if address.family != socket.AF_INET:
                continue
            try:
                ip = ipaddress.IPv4Address(address.address)
            except ValueError:
                continue
            if not ip.is_private or ip.is_loopback or ip.is_link_local:
                continue
            prefix = int(address.netmask and _prefix_from_mask(address.netmask) or 24)
            network = ipaddress.IPv4Network(f"{ip}/{prefix}", strict=False)
            candidates.append(LocalNetwork(name, str(ip), prefix, network))

    if not candidates:
        return None
    # Prefer the smallest network: that is the real LAN, not a wide VPN.
    return min(candidates, key=lambda item: item.network.num_addresses)


def _prefix_from_mask(mask: str) -> int:
    try:
        return ipaddress.IPv4Network(f"0.0.0.0/{mask}").prefixlen
    except ValueError:
        return 24


def host_list(network: ipaddress.IPv4Network) -> list[str]:
    """Usable hosts, capped so a scan can never fan out unbounded."""
    return [str(host) for host in network.hosts()][:MAX_HOSTS]


# --------------------------------------------------------------------------
# Discovery
# --------------------------------------------------------------------------


def parse_arp(text: str) -> dict[str, str]:
    """Parse ``arp -a`` output into ``{ip: mac}``."""
    found: dict[str, str] = {}
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        ip, mac = parts[0], parts[1].replace("-", ":").lower()
        try:
            address = ipaddress.IPv4Address(ip)
        except ValueError:
            continue
        if not address.is_private:
            continue
        if not _looks_like_mac(mac):
            continue
        if mac in {"ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"}:
            continue
        found[ip] = mac
    return found


def _looks_like_mac(value: str) -> bool:
    parts = value.split(":")
    return len(parts) == 6 and all(len(part) == 2 and all(c in "0123456789abcdef" for c in part) for part in parts)


def ping(host: str, timeout_ms: int = PING_TIMEOUT_MS) -> bool:
    """One ICMP echo. Returns True on a reply."""
    try:
        completed = subprocess.run(
            ["ping", "-n", "1", "-w", str(timeout_ms), host],
            capture_output=True,
            timeout=max(1.0, timeout_ms / 1000 + 1),
            creationflags=CREATE_NO_WINDOW,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return completed.returncode == 0


def ping_sweep(hosts: list[str], *, workers: int = PING_WORKERS) -> set[str]:
    """Ping every host concurrently; returns the ones that answered."""
    alive: set[str] = set()
    if not hosts:
        return alive
    with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="hth-ping") as pool:
        for host, responded in zip(hosts, pool.map(ping, hosts), strict=False):
            if responded:
                alive.add(host)
    return alive


def read_arp_table() -> dict[str, str]:
    try:
        completed = subprocess.run(
            ["arp", "-a"],
            capture_output=True,
            timeout=15,
            creationflags=CREATE_NO_WINDOW,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return {}
    text = completed.stdout.decode("utf-8", errors="replace")
    return parse_arp(text)


def probe_ports(host: str, ports: tuple[int, ...] = COMMON_PORTS, *, timeout: float = PORT_TIMEOUT) -> list[int]:
    """TCP connect probe. Returns the ports that accepted a connection."""
    open_ports: list[int] = []
    for port in ports:
        try:
            with socket.create_connection((host, port), timeout=timeout):
                open_ports.append(port)
        except OSError:
            continue
    return open_ports


def probe_ports_concurrent(hosts: list[str], *, workers: int = PORT_WORKERS) -> dict[str, list[int]]:
    if not hosts:
        return {}
    with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="hth-port") as pool:
        results = pool.map(probe_ports, hosts)
        return dict(zip(hosts, results, strict=False))


def reverse_dns(host: str) -> str | None:
    try:
        name, _aliases, _addresses = socket.gethostbyaddr(host)
        return name
    except (OSError, socket.herror):
        return None


# --------------------------------------------------------------------------
# Vendor data (downloaded on demand, never bundled)
# --------------------------------------------------------------------------


def oui_path(paths: Any) -> Path:
    return Path(paths.data_dir) / "oui.csv"


def load_oui(paths: Any) -> dict[str, str]:
    """``{OUI: vendor}`` from the user's downloaded table."""
    table: dict[str, str] = {}
    candidate = oui_path(paths)
    if not candidate.is_file():
        return table
    try:
        with candidate.open("r", encoding="utf-8", errors="replace", newline="") as handle:
            for row in csv.reader(handle):
                if len(row) < 2:
                    continue
                prefix = row[0].replace(":", "").replace("-", "").strip().upper()
                vendor = row[1].strip()
                if len(prefix) == 6 and vendor:
                    table[prefix] = vendor
    except OSError:
        return table
    return table


def lookup_vendor(mac: str | None, table: dict[str, str]) -> str | None:
    if not mac or not table:
        return None
    prefix = mac.replace(":", "").replace("-", "").upper()[:6]
    return table.get(prefix)


def parse_vendor_table(text: str) -> list[tuple[str, str]]:
    """Parse both the Wireshark ``manuf`` and the nmap prefix formats.

    ``manuf`` lines look like ``D4:5D:64\\tIntel Corporate``; nmap lines look like
    ``D45D64 Intel Corporate``. Masked (/28, /36) entries are skipped because a
    three-octet lookup cannot use them correctly.
    """
    rows: list[tuple[str, str]] = []
    seen: set[str] = set()
    for line in (text or "").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if "\t" in stripped:
            token, rest = stripped.split("\t", 1)
            vendor = rest.split("\t")[0].strip()
        else:
            parts = stripped.split(None, 1)
            if len(parts) != 2:
                continue
            token, vendor = parts[0], parts[1].strip()
        if "/" in token:
            continue
        compact = token.replace(":", "").replace("-", "").upper()
        if len(compact) != 6 or not all(char in "0123456789ABCDEF" for char in compact):
            continue
        vendor = vendor.lstrip("#").strip()
        if not vendor or compact in seen:
            continue
        seen.add(compact)
        rows.append((compact, vendor))
    return rows


def update_vendor_data(ctx: CollectorContext) -> int:
    """Download a MAC vendor table and store it next to the database.

    Two independent public sources are tried; the first one that yields a
    plausible table wins.
    """
    import httpx

    from ..intel.base import USER_AGENT

    target = oui_path(ctx.paths)
    problems: list[str] = []

    with httpx.Client(
        timeout=httpx.Timeout(90.0, connect=15.0), headers={"User-Agent": USER_AGENT}
    ) as client:
        for url in VENDOR_SOURCES:
            try:
                response = client.get(url)
            except httpx.HTTPError as exc:
                problems.append(f"{url}: {type(exc).__name__}")
                continue
            if response.status_code != 200:
                problems.append(f"{url}: HTTP {response.status_code}")
                continue
            rows = parse_vendor_table(response.text)
            if len(rows) < MIN_VENDOR_ROWS:
                problems.append(f"{url}: only {len(rows)} prefixes parsed")
                continue

            target.parent.mkdir(parents=True, exist_ok=True)
            temporary = target.with_suffix(".tmp")
            with temporary.open("w", encoding="utf-8", newline="") as handle:
                writer = csv.writer(handle)
                writer.writerow(["oui", "vendor"])
                writer.writerows(rows)
            temporary.replace(target)
            return len(rows)

    raise RuntimeError("no vendor table could be downloaded (" + "; ".join(problems) + ")")


# --------------------------------------------------------------------------
# Device identification: names first, then class
# --------------------------------------------------------------------------

#: Hostname markers -> device class. Checked before vendor.
_HOSTNAME_TYPES: tuple[tuple[tuple[str, ...], str], ...] = (
    (("iphone",), "iPhone"),
    (("ipad",), "iPad"),
    (("android", "sm-g", "sm-a", "pixel"), "Android phone"),
    (("desktop-", "laptop-", "win-"), "Windows PC"),
    (("macbook", "imac", "mac-mini", "macmini"), "Mac"),
    (("raspberry", "rpi"), "Raspberry Pi"),
    (("printer", "laserjet", "officejet", "deskjet", "inkjet"), "Printer"),
    (("synology", "diskstation", "qnap"), "NAS"),
    (("router", "gateway", "fritz", "openwrt", "asus", "netgear", "tplink", "tp-link"), "Network gear"),
    (("sonos",), "Speaker"),
    (("roku", "chromecast", "firetv", "fire-tv", "appletv"), "Streaming device"),
    (("shield", "playstation", "xbox", "switch"), "Console"),
    (("camera", "ipcam", "hikvision", "dahua", "reolink"), "Camera"),
)

#: Vendor markers -> device class. Only used when the hostname says nothing.
_VENDOR_TYPES: tuple[tuple[tuple[str, ...], str], ...] = (
    (("apple",), "Apple device"),
    (("samsung",), "Samsung device"),
    (("espressif", "tuya", "shenzhen bilian", "shelly", "sonoff"), "Smart-home device"),
    (("sonos",), "Speaker"),
    (("roku",), "Streaming device"),
    (("google",), "Google device"),
    (("amazon", "ring llc"), "Amazon device"),
    (("raspberry pi",), "Raspberry Pi"),
    (("ubiquiti", "tp-link", "netgear", "d-link", "linksys", "aruba", "meraki", "avm", "technicolor", "sagemcom", "calix", "sercomm", "ruckus", "zyxel"), "Network gear"),
    (("hp inc", "hewlett", "canon", "epson", "brother", "lexmark", "xerox", "ricoh"), "Printer"),
    (("hikvision", "dahua", "reolink", "axis communications", "hanwha"), "Camera"),
    (("nintendo", "sony interactive", "sony computer"), "Console"),
    (("synology", "qnap", "western digital"), "NAS"),
    (("intel", "realtek", "micro-star", "asustek", "gigabyte", "dell", "lenovo", "azurewave", "liteon"), "PC"),
)

#: SSDP server/USN markers -> device class.
_SSDP_TYPES: tuple[tuple[tuple[str, ...], str], ...] = (
    (("sonos",), "Speaker"),
    (("roku",), "Streaming device"),
    (("google cast", "chromecast"), "Streaming device"),
    (("windows", "microsoft-windows"), "Windows PC"),
    (("synology",), "NAS"),
    (("hp", "epson", "brother", "canon"), "Printer"),
    (("linux", "upnp", "mediarenderer"), "Smart device"),
    (("playstation",), "Console"),
    (("airplay",), "Apple device"),
)

#: Port signatures: the first rule that matches any open port wins.
_PORT_TYPES: tuple[tuple[tuple[int, ...], str], ...] = (
    ((62078,), "iPhone/iPad"),
    ((9100, 515, 631), "Printer"),
    ((554, 8554), "Camera"),
    ((8009, 8008), "Streaming device"),
    ((32400,), "Media server"),
    ((3389,), "Windows PC"),
    ((22,), "Linux/Unix host"),
    ((445, 139), "File-sharing host"),
)


def _first_marker(text: str, rules: tuple[tuple[tuple[str, ...], str], ...]) -> str | None:
    lowered = (text or "").lower()
    if not lowered:
        return None
    for markers, label in rules:
        if any(marker in lowered for marker in markers):
            return label
    return None


def guess_device_type(
    *,
    ip: str = "",
    vendor: str | None = None,
    hostname: str | None = None,
    ports: list[int] | None = None,
    server_hint: str | None = None,
) -> str:
    """Best-effort device class from the evidence we actually have.

    Order matters: an explicit name is more trustworthy than a vendor, which is
    more trustworthy than an open port. A gateway is inferred only from the
    address plus resolver/HTTP services.
    """
    open_ports = set(ports or [])

    label = _first_marker(hostname or "", _HOSTNAME_TYPES)
    if label:
        return label
    label = _first_marker(vendor or "", _VENDOR_TYPES)
    if label:
        return label
    label = _first_marker(server_hint or "", _SSDP_TYPES)
    if label:
        return label

    for signature, name in _PORT_TYPES:
        if open_ports & set(signature):
            return name

    # A resolver on the LAN is either the gateway or another network box.
    if 53 in open_ports:
        if ip.endswith(".1") and (open_ports & {80, 443}):
            return "Router/gateway"
        return "Network device"

    if ip.endswith(".1") and (open_ports & {53, 80, 443}):
        return "Router/gateway"
    return "Unknown device"


# --------------------------------------------------------------------------
# Name discovery: reverse DNS, NetBIOS, SSDP
# --------------------------------------------------------------------------


def _skip_dns_name(data: bytes, offset: int) -> int:
    """Advance past a DNS name, handling label and compression-pointer forms."""
    while offset < len(data):
        length = data[offset]
        if length == 0:
            return offset + 1
        if length & 0xC0 == 0xC0:
            return offset + 2
        offset += length + 1
    raise IndexError("truncated name")


def parse_nbstat(data: bytes) -> str | None:
    """Extract the machine name from an NBSTAT response."""
    if len(data) < 12 + 34 + 4:
        return None
    try:
        offset = _skip_dns_name(data, 12) + 4  # question name + qtype/qclass
        offset = _skip_dns_name(data, offset) + 2 + 2 + 4  # answer name + type + class + ttl
        length = int.from_bytes(data[offset : offset + 2], "big")
        offset += 2
        if length <= 0 or offset >= len(data):
            return None
        count = data[offset]
        offset += 1
        for index in range(count):
            entry = offset + index * 18
            if entry + 18 > len(data):
                break
            raw_name = data[entry : entry + 15]
            suffix = data[entry + 15]
            if suffix not in (0x00, 0x20):
                continue
            name = raw_name.decode("ascii", errors="ignore").strip()
            if name and name.isprintable():
                return name
    except (IndexError, ValueError):
        return None
    return None


def nbstat_name(ip: str, timeout: float = 0.4) -> str | None:
    """Ask a Windows/Samba host for its NetBIOS name over UDP 137."""
    packet = (
        b"\x12\x34\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        b"\x20" + b"A" * 32 + b"\x00"
        b"\x00\x21\x00\x01"
    )
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(packet, (ip, 137))
        data, _address = sock.recvfrom(2048)
    except OSError:
        return None
    finally:
        sock.close()
    return parse_nbstat(data)


_SSDP_MESSAGE = (
    b"M-SEARCH * HTTP/1.1\r\n"
    b"HOST: 239.255.255.250:1900\r\n"
    b'MAN: "ssdp:discover"\r\n'
    b"MX: 1\r\n"
    b"ST: ssdp:all\r\n\r\n"
)


def parse_ssdp_response(raw: bytes) -> dict[str, str]:
    """Pull the useful headers out of one SSDP reply."""
    text = raw.decode("utf-8", errors="replace")
    headers: dict[str, str] = {}
    for line in text.splitlines()[1:]:
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        headers[key.strip().upper()] = value.strip()
    if not headers:
        return {}
    return {
        "server": headers.get("SERVER", ""),
        "location": headers.get("LOCATION", ""),
        "usn": headers.get("USN", ""),
        "st": headers.get("ST", ""),
    }


def ssdp_discover(timeout: float = 1.2) -> dict[str, dict[str, str]]:
    """M-SEARCH the local link and collect replies keyed by source address."""
    results: dict[str, dict[str, str]] = {}
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.settimeout(0.25)
    try:
        sock.sendto(_SSDP_MESSAGE, ("239.255.255.250", 1900))
        deadline = time.monotonic() + max(0.3, timeout)
        while time.monotonic() < deadline:
            try:
                data, address = sock.recvfrom(4096)
            except TimeoutError:
                continue
            except OSError:
                break
            info = parse_ssdp_response(data)
            if info:
                results.setdefault(address[0], info)
    except OSError:
        return results
    finally:
        sock.close()
    return results


# --------------------------------------------------------------------------
# Storage / diff
# --------------------------------------------------------------------------


def _risk_flags(ports: list[int], *, trusted: bool) -> list[str]:
    if trusted:
        return []
    return [f"open {port} ({RISKY_PORTS[port]})" for port in ports if port in RISKY_PORTS]


def sync_devices(
    ctx: CollectorContext, discovered: list[Discovered], *, scan_time: str | None = None
) -> tuple[list[RawFinding], int]:
    """Upsert devices, raise findings for new/risky/changed ones."""
    timestamp = scan_time or utcnow()
    findings: list[RawFinding] = []
    seen_macs: set[str] = set()
    new_count = 0
    watch = watchlist.load(ctx.conn)

    for device in discovered:
        if not device.mac:
            continue
        seen_macs.add(device.mac)
        row = ctx.conn.execute("SELECT * FROM devices WHERE mac = ?", (device.mac,)).fetchone()
        is_new = row is None
        trusted = bool(row["trusted"]) if row is not None else False

        history: list[str] = []
        previous_ip: str | None = None
        if row is not None:
            try:
                history = json.loads(row["vendor_history"] or "[]")
            except ValueError:
                history = []
            previous_ip = row["ip"]
            if device.vendor and row["vendor"] and device.vendor != row["vendor"]:
                history.append(f"{timestamp}: {row['vendor']} -> {device.vendor}")

        risk = _risk_flags(device.ports, trusted=trusted)
        ctx.conn.execute(
            "INSERT INTO devices (mac, ip, vendor, hostname, trusted, ports, risk, first_seen,"
            " last_seen, vendor_history, seen_count, device_type, server_hint, name_source)"
            " VALUES (?, ?, ?, ?, 0, ?, ?, ?, ?, ?, 1, ?, ?, ?)"
            " ON CONFLICT(mac) DO UPDATE SET ip = excluded.ip,"
            " vendor = COALESCE(excluded.vendor, devices.vendor),"
            " hostname = COALESCE(excluded.hostname, devices.hostname),"
            " device_type = COALESCE(excluded.device_type, devices.device_type),"
            " server_hint = COALESCE(excluded.server_hint, devices.server_hint),"
            " name_source = COALESCE(excluded.name_source, devices.name_source),"
            " ports = excluded.ports, risk = excluded.risk, last_seen = excluded.last_seen,"
            " vendor_history = excluded.vendor_history, seen_count = devices.seen_count + 1",
            (
                device.mac,
                device.ip,
                device.vendor,
                device.hostname,
                json.dumps(device.ports),
                json.dumps(risk),
                timestamp,
                timestamp,
                json.dumps(history),
                device.device_type,
                device.server_hint,
                device.name_source,
            ),
        )
        device_row = ctx.conn.execute("SELECT id FROM devices WHERE mac = ?", (device.mac,)).fetchone()
        device_id = int(device_row["id"])
        for port in device.ports:
            ctx.conn.execute(
                "INSERT INTO device_ports (device_id, port, state, seen_at) VALUES (?, ?, 'open', ?)"
                " ON CONFLICT(device_id, port) DO UPDATE SET seen_at = excluded.seen_at",
                (device_id, port, timestamp),
            )

        for item in watch.match_ip(device.ip):
            findings.append(
                watchlist.finding_for(
                    item,
                    context=f"LAN device {device.ip}" + (f" ({device.hostname})" if device.hostname else ""),
                    evidence={
                        "ip": device.ip,
                        "mac": device.mac,
                        "hostname": device.hostname,
                        "vendor": device.vendor,
                    },
                )
            )
            watchlist.record_hit(ctx.conn, int(item["id"]))

        if is_new:
            new_count += 1
            findings.append(
                RawFinding(
                    module=MODULE,
                    title=f"New device on the network: {device.ip}",
                    description=(
                        f"A device with MAC {device.mac}"
                        + (f" ({device.vendor})" if device.vendor else "")
                        + " appeared on your LAN for the first time."
                    ),
                    severity="low",
                    dedupe_key=make_dedupe_key(MODULE, device.mac, "new_device"),
                    evidence={"ip": device.ip, "mac": device.mac, "vendor": device.vendor},
                    entity_ref=device.mac,
                    guidance_key="new_device",
                )
            )

        if risk and not trusted:
            serious = any(port in _HIGH_RISK_PORTS for port in device.ports)
            findings.append(
                RawFinding(
                    module=MODULE,
                    title=f"Risky open port(s) on {device.ip}",
                    description=(
                        "This device exposes " + ", ".join(risk) + ". "
                        "Fine on a PC you control, worth a look on a camera, TV or plug."
                    ),
                    severity="medium" if serious else "low",
                    dedupe_key=make_dedupe_key(MODULE, device.mac, "risky_ports"),
                    evidence={"ip": device.ip, "mac": device.mac, "ports": device.ports, "risk": risk},
                    entity_ref=device.mac,
                    guidance_key="risky_ports",
                )
            )

        if row is not None and device.vendor and row["vendor"] and device.vendor != row["vendor"]:
            findings.append(
                RawFinding(
                    module=MODULE,
                    title=f"MAC vendor changed for {device.ip}",
                    description=(
                        f"The same MAC address was previously reported as {row['vendor']} and is now "
                        f"{device.vendor}. Either the database changed or a device is spoofing it."
                    ),
                    severity="medium",
                    dedupe_key=make_dedupe_key(MODULE, device.mac, f"vendor:{device.vendor}"),
                    evidence={
                        "ip": device.ip,
                        "mac": device.mac,
                        "before": row["vendor"],
                        "after": device.vendor,
                    },
                    entity_ref=device.mac,
                    guidance_key="vendor_changed",
                )
            )

        if row is not None and previous_ip and previous_ip != device.ip and not is_new:
            findings.append(
                RawFinding(
                    module=MODULE,
                    title=f"Device changed address: {device.mac}",
                    description=(
                        f"The device formerly at {previous_ip} now has {device.ip} "
                        "(normal for DHCP, informational)."
                    ),
                    severity="info",
                    dedupe_key=make_dedupe_key(MODULE, device.mac, f"ip:{device.ip}"),
                    evidence={"mac": device.mac, "before": previous_ip, "after": device.ip},
                    entity_ref=device.mac,
                    guidance_key="new_device",
                )
            )

    _mark_missing(ctx, seen_macs, timestamp)

    from ..core.allowlist import Allowlist

    allow = Allowlist.load(ctx.conn)
    if len(allow.devices):
        findings = [f for f in findings if not allow.blocks_device(f.entity_ref)]
    return findings, new_count


def _mark_missing(ctx: CollectorContext, seen_macs: set[str], timestamp: str) -> None:
    """Devices that were not seen this scan keep their row but lose 'present' status."""
    rows = ctx.conn.execute("SELECT mac, last_seen FROM devices").fetchall()
    for row in rows:
        if row["mac"] in seen_macs:
            continue
        # No status column: last_seen simply stops advancing, and the UI shows age.
        continue


# --------------------------------------------------------------------------
# Outbound baseline
# --------------------------------------------------------------------------


def record_endpoints(
    ctx: CollectorContext, *, scan_time: str | None = None, limit: int = 20
) -> list[RawFinding]:
    """Remember external destinations and flag new, non-web ones."""
    timestamp = scan_time or utcnow()
    findings: list[RawFinding] = []
    from ..core.allowlist import Allowlist

    allow = Allowlist.load(ctx.conn)
    try:
        connections = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, OSError):
        return findings

    new_endpoints = 0
    seen: set[tuple[str, str, int]] = set()
    for connection in connections:
        remote = connection.raddr
        if not remote or not remote[0] or not is_matchable_ip(remote[0]):
            continue
        process = "unknown"
        try:
            if connection.pid:
                process = psutil.Process(connection.pid).name()
        except (psutil.Error, OSError):
            pass
        key = (process, remote[0], int(remote[1]))
        if key in seen:
            continue
        seen.add(key)

        row = ctx.conn.execute(
            "SELECT first_seen FROM net_endpoints WHERE process_path = ? AND remote_ip = ?"
            " AND remote_port = ? AND proto = ?",
            (process, remote[0], int(remote[1]), "tcp"),
        ).fetchone()
        is_new = row is None
        ctx.conn.execute(
            "INSERT INTO net_endpoints (process_path, remote_ip, remote_port, proto, first_seen, last_seen)"
            " VALUES (?, ?, ?, 'tcp', ?, ?)"
            " ON CONFLICT(process_path, remote_ip, remote_port, proto)"
            " DO UPDATE SET last_seen = excluded.last_seen",
            (process, remote[0], int(remote[1]), timestamp, timestamp),
        )
        if is_new and int(remote[1]) not in _QUIET_PORTS and new_endpoints < limit:
            if allow.blocks_indicator(remote[0]):
                continue
            new_endpoints += 1
            findings.append(
                RawFinding(
                    module=MODULE,
                    title=f"New outbound connection: {remote[0]}:{remote[1]}",
                    description=(
                        f"{process} started talking to {remote[0]} on port {remote[1]}. "
                        "First time this destination has been seen."
                    ),
                    severity="info",
                    dedupe_key=make_dedupe_key(
                        MODULE, f"{process}|{remote[0]}|{remote[1]}", "new_endpoint"
                    ),
                    evidence={
                        "process": process,
                        "remote_ip": remote[0],
                        "remote_port": int(remote[1]),
                    },
                    entity_ref=f"{process}|{remote[0]}:{remote[1]}",
                    guidance_key="new_endpoint",
                )
            )
    return findings


# --------------------------------------------------------------------------
# Job handler
# --------------------------------------------------------------------------


def run(ctx: CollectorContext, params: dict[str, Any] | None = None) -> CollectorResult:
    """Job handler: ``{"confirm": true, "subnet": "192.168.1.0/24"}``."""
    options = params or {}
    result = CollectorResult()

    if not options.get("confirm"):
        result.notes.append(
            "Network scan needs confirmation. Tick the box on the Network page."
        )
        return result

    settings = ctx.settings
    requested = str(options.get("subnet") or "").strip()
    if requested:
        try:
            network = ipaddress.IPv4Network(requested, strict=False)
        except ValueError as exc:
            result.notes.append(f"Invalid subnet: {exc}")
            return result
        local = LocalNetwork("manual", str(network.network_address), network.prefixlen, network)
    else:
        detected = detect_subnet(settings)
        if detected is None:
            result.notes.append(
                "No active private IPv4 adapter found. Connect to your home network first."
            )
            return result
        local = detected

    problem = validate_target(local.network)
    if problem:
        result.notes.append(problem)
        return result

    hosts = host_list(local.network)
    result.notes.append(f"Scanning {local.description}: {len(hosts)} addresses")

    ctx.advance(1, 5, f"Pinging {len(hosts)} addresses")
    alive = ping_sweep(hosts)

    ctx.advance(2, 5, "Reading the ARP table")
    arp = read_arp_table()
    in_subnet = {
        ip: mac
        for ip, mac in arp.items()
        if ipaddress.IPv4Address(ip) in local.network
    }

    ouis = load_oui(ctx.paths)
    if not ouis and settings.get("auto_vendor_data", True):
        ctx.advance(2, 5, "Downloading the MAC vendor table")
        try:
            count = update_vendor_data(ctx)
            ouis = load_oui(ctx.paths)
            result.notes.append(f"vendor table downloaded ({count} prefixes)")
        except Exception as exc:  # noqa: BLE001 - the scan must continue without it
            result.notes.append(f"vendor table download failed: {exc}")

    ssdp: dict[str, dict[str, str]] = {}
    if settings.get("network_ssdp", True):
        ctx.advance(3, 5, "Listening for UPnP/SSDP announcements")
        ssdp = ssdp_discover()

    targets = sorted(set(in_subnet) | alive)
    ctx.advance(3, 5, f"Probing {len(targets)} device(s)")
    port_map = probe_ports_concurrent(targets)

    discovered: list[Discovered] = []
    for ip in targets:
        mac = in_subnet.get(ip)
        if not mac:
            continue  # an ICMP reply without an ARP entry is not a usable device record

        hostname = reverse_dns(ip)
        name_source = "dns" if hostname else None
        if not hostname:
            hostname = nbstat_name(ip)
            name_source = "netbios" if hostname else None

        announcement = ssdp.get(ip, {})
        server_hint = " ".join(
            part for part in (announcement.get("server"), announcement.get("st"), announcement.get("usn")) if part
        ).strip() or None

        device_type = guess_device_type(
            ip=ip,
            vendor=lookup_vendor(mac, ouis),
            hostname=hostname,
            ports=port_map.get(ip, []),
            server_hint=server_hint,
        )
        discovered.append(
            Discovered(
                ip=ip,
                mac=mac,
                vendor=lookup_vendor(mac, ouis),
                hostname=hostname,
                ports=port_map.get(ip, []),
                device_type=device_type,
                server_hint=server_hint[:200] if server_hint else None,
                name_source=name_source,
            )
        )

    findings, new_count = sync_devices(ctx, discovered)
    result.findings.extend(findings)
    result.items = len(discovered)

    ctx.advance(4, 5, "Recording outbound destinations")
    endpoint_findings = record_endpoints(ctx)
    result.findings.extend(endpoint_findings)

    if not ouis:
        result.notes.append(
            "Vendor names unavailable - press 'Update vendor data' on the Network page."
        )
    if not in_subnet and not alive:
        result.notes.append(
            "Nothing answered. The firewall may block pings; the ARP table is still used."
        )
    typed = sum(1 for device in discovered if device.device_type and device.device_type != "Unknown device")
    result.notes.append(
        f"{len(discovered)} device(s) seen, {new_count} new, {typed} identified, "
        f"{len(result.findings)} finding(s)"
    )
    ctx.note(f"network scan complete: {len(discovered)} devices")
    return result


# --------------------------------------------------------------------------
# UI helpers
# --------------------------------------------------------------------------


def list_devices(ctx: CollectorContext | Any = None, *, conn: Any = None) -> list[Any]:
    connection = conn if conn is not None else ctx.conn
    return list(
        connection.execute(
            "SELECT * FROM devices ORDER BY trusted ASC, last_seen DESC, ip"
        )
    )


def stats(conn: Any) -> dict[str, int]:
    total = conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0]
    trusted = conn.execute("SELECT COUNT(*) FROM devices WHERE trusted = 1").fetchone()[0]
    risky = conn.execute("SELECT COUNT(*) FROM devices WHERE risk != '[]'").fetchone()[0]
    endpoints = conn.execute("SELECT COUNT(*) FROM net_endpoints").fetchone()[0]
    identified = conn.execute(
        "SELECT COUNT(*) FROM devices WHERE device_type IS NOT NULL AND device_type != 'Unknown device'"
    ).fetchone()[0]
    return {
        "devices": total,
        "trusted": trusted,
        "risky": risky,
        "endpoints": endpoints,
        "identified": identified,
    }


def set_trusted(conn: Any, device_id: int, *, trusted: bool, label: str | None = None) -> bool:
    cursor = conn.execute(
        "UPDATE devices SET trusted = ?, label = COALESCE(?, label) WHERE id = ?",
        (int(trusted), label, device_id),
    )
    if cursor.rowcount and not trusted:
        conn.execute("UPDATE devices SET risk = '[]' WHERE id = ?", (device_id,))
    return cursor.rowcount > 0


def delete_device(conn: Any, device_id: int) -> bool:
    conn.execute("DELETE FROM device_ports WHERE device_id = ?", (device_id,))
    cursor = conn.execute("DELETE FROM devices WHERE id = ?", (device_id,))
    return cursor.rowcount > 0


def os_effective_hostname() -> str:
    return os.environ.get("COMPUTERNAME", "this-pc")
