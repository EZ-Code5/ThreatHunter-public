"""Network scanner: safety rules, ARP parsing, port probes and device diffing."""

from __future__ import annotations

import ipaddress
import socket

from hth import config
from hth.collectors import network
from hth.core.models import CollectorContext


def ctx_for(conn) -> CollectorContext:
    return CollectorContext(
        conn=conn, paths=config.PATHS, settings={}, run_powershell=None, run_command=None
    )


# --------------------------------------------------------------------------
# Safety
# --------------------------------------------------------------------------


def test_private_ranges_are_allowed():
    for candidate in ("192.168.1.0/24", "10.0.0.0/24", "172.16.5.0/25"):
        assert network.validate_target(ipaddress.IPv4Network(candidate)) is None


def test_public_range_is_refused():
    message = network.validate_target(ipaddress.IPv4Network("8.8.8.0/24"))
    assert message and "not a private range" in message


def test_huge_range_is_refused():
    message = network.validate_target(ipaddress.IPv4Network("10.0.0.0/16"))
    assert message and "larger than a /24" in message


def test_loopback_is_refused():
    assert network.validate_target(ipaddress.IPv4Network("127.0.0.0/24"))


def test_carrier_grade_nat_is_refused():
    message = network.validate_target(ipaddress.IPv4Network("100.64.0.0/24"))
    assert message and "carrier-grade NAT" in message


def test_virtual_adapters_are_recognised():
    assert network.is_virtual_adapter("vEthernet (WSL)")
    assert network.is_virtual_adapter("Tailscale")
    assert network.is_virtual_adapter("Ethernet 2", "VMware Virtual Ethernet Adapter")
    assert not network.is_virtual_adapter("Ethernet 3", "Intel(R) Ethernet Controller I225-V")


def test_host_list_is_capped():
    network_obj = ipaddress.IPv4Network("192.168.1.0/24")
    hosts = network.host_list(network_obj)
    assert len(hosts) == 254
    assert "192.168.1.1" in hosts and "192.168.1.254" in hosts


# --------------------------------------------------------------------------
# Parsing
# --------------------------------------------------------------------------


def test_parse_arp_table():
    text = """
Interface: 192.168.1.10 --- 0x8
  Internet Address      Physical Address      Type
  192.168.1.1           aa-bb-cc-dd-ee-ff     dynamic
  192.168.1.20          11-22-33-44-55-66     dynamic
  224.0.0.22            01-00-5e-00-00-16     static
  255.255.255.255       ff-ff-ff-ff-ff-ff     static
  8.8.8.8               99-88-77-66-55-44     dynamic
"""
    table = network.parse_arp(text)
    assert table["192.168.1.1"] == "aa:bb:cc:dd:ee:ff"
    assert table["192.168.1.20"] == "11:22:33:44:55:66"
    assert "224.0.0.22" not in table
    assert "255.255.255.255" not in table
    assert "8.8.8.8" not in table, "public addresses are out of scope"


def test_parse_arp_ignores_garbage():
    assert network.parse_arp("") == {}
    assert network.parse_arp("nonsense line here") == {}


def test_lookup_vendor():
    table = {"D45D64": "ASUSTek Computer Inc.", "001122": "Acme"}
    assert network.lookup_vendor("d4:5d:64:b2:6e:07", table) == "ASUSTek Computer Inc."
    assert network.lookup_vendor("D4-5D-64-B2-6E-07", table) == "ASUSTek Computer Inc."
    assert network.lookup_vendor("aa:bb:cc:dd:ee:ff", table) is None
    assert network.lookup_vendor(None, table) is None


def test_load_oui_missing_file_is_empty(tmp_path, monkeypatch):
    class Paths:
        data_dir = tmp_path

    assert network.load_oui(Paths()) == {}


def test_load_oui_parses_csv(tmp_path):
    (tmp_path / "oui.csv").write_text("oui,vendor\nD45D64,ASUS\n001122,Acme\n", encoding="utf-8")

    class Paths:
        data_dir = tmp_path

    table = network.load_oui(Paths())
    assert table["D45D64"] == "ASUS"
    assert len(table) == 2


# --------------------------------------------------------------------------
# Probing
# --------------------------------------------------------------------------


def test_probe_ports_finds_a_local_listener():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        port = server.getsockname()[1]

        assert network.probe_ports("127.0.0.1", (port,), timeout=1.0) == [port]


def test_probe_ports_on_closed_port_returns_empty():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        closed_port = probe.getsockname()[1]
    assert network.probe_ports("127.0.0.1", (closed_port,), timeout=0.2) == []


def test_ping_localhost():
    assert network.ping("127.0.0.1", timeout_ms=800) is True


# --------------------------------------------------------------------------
# Device diffing
# --------------------------------------------------------------------------


def test_new_device_raises_one_low_finding(conn):
    ctx = ctx_for(conn)
    findings, new_count = network.sync_devices(
        ctx,
        [network.Discovered(ip="192.168.1.50", mac="aa:bb:cc:00:11:22", vendor="Acme", ports=[80])],
    )
    assert new_count == 1
    assert len(findings) == 1
    assert findings[0].severity == "low"
    assert "New device" in findings[0].title
    assert conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0] == 1


def test_second_scan_does_not_repeat_the_new_device_finding(conn):
    ctx = ctx_for(conn)
    device = network.Discovered(ip="192.168.1.50", mac="aa:bb:cc:00:11:22", ports=[80])
    network.sync_devices(ctx, [device])
    findings, new_count = network.sync_devices(ctx, [device])
    assert new_count == 0
    assert not [f for f in findings if "New device" in f.title]


def test_risky_port_on_untrusted_device_is_high_signal(conn):
    ctx = ctx_for(conn)
    findings, _ = network.sync_devices(
        ctx,
        [network.Discovered(ip="192.168.1.60", mac="aa:bb:cc:00:11:33", ports=[3389])],
    )
    risky = [f for f in findings if "Risky open port" in f.title]
    assert risky and risky[0].severity == "medium"
    assert "Remote Desktop" in risky[0].description


def test_low_risk_port_is_low_severity(conn):
    ctx = ctx_for(conn)
    findings, _ = network.sync_devices(
        ctx, [network.Discovered(ip="192.168.1.61", mac="aa:bb:cc:00:11:44", ports=[21])]
    )
    risky = [f for f in findings if "Risky open port" in f.title]
    assert risky and risky[0].severity == "low"


def test_trusted_device_suppresses_port_flags(conn):
    ctx = ctx_for(conn)
    network.sync_devices(ctx, [network.Discovered(ip="192.168.1.62", mac="aa:bb:cc:00:11:55")])
    device_id = conn.execute("SELECT id FROM devices").fetchone()["id"]
    assert network.set_trusted(conn, device_id, trusted=True, label="My PC")

    findings, _ = network.sync_devices(
        ctx, [network.Discovered(ip="192.168.1.62", mac="aa:bb:cc:00:11:55", ports=[445])]
    )
    assert not [f for f in findings if "Risky open port" in f.title]


def test_vendor_change_is_reported(conn):
    ctx = ctx_for(conn)
    network.sync_devices(
        ctx, [network.Discovered(ip="192.168.1.70", mac="aa:bb:cc:00:11:66", vendor="Acme")]
    )
    findings, _ = network.sync_devices(
        ctx,
        [network.Discovered(ip="192.168.1.70", mac="aa:bb:cc:00:11:66", vendor="Other Corp")],
    )
    changed = [f for f in findings if "vendor changed" in f.title]
    assert changed and changed[0].severity == "medium"


def test_forget_device(conn):
    ctx = ctx_for(conn)
    network.sync_devices(ctx, [network.Discovered(ip="192.168.1.80", mac="aa:bb:cc:00:11:77")])
    device_id = conn.execute("SELECT id FROM devices").fetchone()["id"]
    assert network.delete_device(conn, device_id)
    assert conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM device_ports").fetchone()[0] == 0


# --------------------------------------------------------------------------
# Outbound baseline
# --------------------------------------------------------------------------


class FakeConnection:
    def __init__(self, ip: str, port: int, pid: int | None = 1) -> None:
        self.raddr = (ip, port)
        self.pid = pid


def test_new_outbound_destination_is_informational(conn, monkeypatch):
    ctx = ctx_for(conn)
    monkeypatch.setattr(
        network.psutil, "net_connections", lambda kind=None: [FakeConnection("8.8.4.4", 4444)]
    )
    findings = network.record_endpoints(ctx)
    assert len(findings) == 1
    assert findings[0].severity == "info"
    assert "New outbound connection" in findings[0].title

    again = network.record_endpoints(ctx)
    assert again == [], "a known destination must not be reported twice"


def test_common_web_ports_stay_quiet(conn, monkeypatch):
    ctx = ctx_for(conn)
    monkeypatch.setattr(
        network.psutil, "net_connections", lambda kind=None: [FakeConnection("1.1.1.1", 443)]
    )
    assert network.record_endpoints(ctx) == []
    assert conn.execute("SELECT COUNT(*) FROM net_endpoints").fetchone()[0] == 1


def test_private_remotes_are_ignored(conn, monkeypatch):
    ctx = ctx_for(conn)
    monkeypatch.setattr(
        network.psutil, "net_connections", lambda kind=None: [FakeConnection("192.168.1.5", 445)]
    )
    assert network.record_endpoints(ctx) == []


def test_scan_without_confirmation_does_nothing(conn):
    ctx = ctx_for(conn)
    result = network.run(ctx, {})
    assert result.items == 0
    assert any("confirmation" in note.lower() for note in result.notes)


def test_scan_with_public_subnet_is_refused(conn):
    ctx = ctx_for(conn)
    result = network.run(ctx, {"confirm": True, "subnet": "8.8.8.0/24"})
    assert result.items == 0
    assert any("not a private range" in note for note in result.notes)

# --------------------------------------------------------------------------
# Vendor tables and device identification
# --------------------------------------------------------------------------


def test_parse_vendor_table_handles_both_formats():
    text = (
        "# comment line\n"
        "D4:5D:64\tIntel Corporate\n"
        "00-1A-2B\tAcme Networks\t# long name\n"
        "D45D64\tDuplicate prefix, ignored because it is second\n"
        "00:50:C2:00:10:00/36\tMasked entry\n"
        "garbage\n"
    )
    rows = network.parse_vendor_table(text)
    mapping = dict(rows)
    assert mapping["D45D64"] == "Intel Corporate"
    assert mapping["001A2B"] == "Acme Networks"
    assert len(rows) == 2


def test_update_vendor_data_falls_back_to_the_second_source(monkeypatch, tmp_path):
    import httpx

    calls: list[str] = []

    class FakeResponse:
        def __init__(self, status: int, text: str = "") -> None:
            self.status_code = status
            self.text = text

    class FakeClient:
        def __init__(self, *args, **kwargs) -> None:
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args) -> None:
            return None

        def get(self, url: str):
            calls.append(url)
            if "first" in url:
                return FakeResponse(404)
            return FakeResponse(200, "D4:5D:64\tIntel Corporate\n")

    monkeypatch.setattr(httpx, "Client", FakeClient)
    monkeypatch.setattr(network, "VENDOR_SOURCES", ("https://first.invalid/manuf", "https://second.invalid/manuf"))
    monkeypatch.setattr(network, "MIN_VENDOR_ROWS", 1)

    class Paths:
        data_dir = tmp_path

    count = network.update_vendor_data(type("Ctx", (), {"paths": Paths()})())
    assert count == 1
    assert len(calls) == 2
    assert network.load_oui(Paths())["D45D64"] == "Intel Corporate"


def test_guess_device_type_priority():
    assert network.guess_device_type(hostname="DESKTOP-ABC123") == "Windows PC"
    assert network.guess_device_type(hostname="android-abc") == "Android phone"
    assert network.guess_device_type(hostname="printer-1", vendor="Apple, Inc.") == "Printer"
    assert network.guess_device_type(vendor="Apple, Inc.") == "Apple device"
    assert network.guess_device_type(vendor="Espressif Inc.") == "Smart-home device"
    assert network.guess_device_type(vendor="Sercomm Philippines") == "Network gear"
    assert network.guess_device_type(server_hint="Sonos/1.0 UPnP/1.1") == "Speaker"
    assert network.guess_device_type(ports=[62078]) == "iPhone/iPad"
    assert network.guess_device_type(ports=[9100]) == "Printer"
    assert network.guess_device_type(ports=[554]) == "Camera"
    assert network.guess_device_type(ports=[3389]) == "Windows PC"
    assert network.guess_device_type(ports=[22]) == "Linux/Unix host"


def test_gateway_is_inferred_from_address_and_ports():
    assert network.guess_device_type(ip="10.0.0.1", ports=[53, 80, 443]) == "Router/gateway"
    assert network.guess_device_type(ip="10.0.0.50", ports=[53, 80, 443]) == "Network device"


def test_unknown_when_nothing_is_known():
    assert network.guess_device_type(ip="10.0.0.77", ports=[]) == "Unknown device"


def test_parse_nbstat_extracts_the_machine_name():
    encoded_name = b"\x20" + b"A" * 32 + b"\x00"
    header = b"\x12\x34\x00\x00\x00\x01\x00\x01\x00\x00\x00\x00"
    question = encoded_name + b"\x00\x21\x00\x01"
    record = b"MYPC           " + b"\x00" + b"\x00\x00"
    answer = (
        encoded_name
        + b"\x00\x21\x00\x01\x00\x00\x00\x00"
        + (1 + len(record)).to_bytes(2, "big")
        + b"\x01"
        + record
    )
    assert network.parse_nbstat(header + question + answer) == "MYPC"


def test_parse_nbstat_tolerates_truncation():
    assert network.parse_nbstat(b"short") is None
    assert network.parse_nbstat(b"\x00" * 60) is None


def test_parse_ssdp_response():
    raw = (
        b"HTTP/1.1 200 OK\r\n"
        b"SERVER: Sonos/70.0 UPnP/1.1\r\n"
        b"LOCATION: http://10.0.0.5:1400/description.xml\r\n"
        b"ST: urn:schemas-upnp-org:device:MediaRenderer:1\r\n\r\n"
    )
    info = network.parse_ssdp_response(raw)
    assert "Sonos" in info["server"]
    assert info["location"].endswith("description.xml")
    assert network.parse_ssdp_response(b"garbage") == {}


def test_devices_store_type_and_hint(conn):
    ctx = ctx_for(conn)
    network.sync_devices(
        ctx,
        [
            network.Discovered(
                ip="10.0.0.9",
                mac="aa:bb:cc:00:00:09",
                vendor="Intel Corporate",
                hostname="DESKTOP-9",
                ports=[445],
                device_type="Windows PC",
                server_hint="Microsoft-Windows/10.0 UPnP/1.0",
                name_source="netbios",
            )
        ],
    )
    row = conn.execute("SELECT * FROM devices").fetchone()
    assert row["device_type"] == "Windows PC"
    assert row["name_source"] == "netbios"
    assert network.stats(conn)["identified"] == 1
