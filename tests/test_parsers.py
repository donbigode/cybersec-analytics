import sys, os, csv, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from parsers.hosts import aggregate_hosts
from parsers.vulns import load_vulns, _parse_vuln_string
from parsers.cameras import parse_m3u, check_deps


# ── helpers ──────────────────────────────────────────────────────────────────

def _make_data_dir(result_files: dict[str, str], vuln_csv: str = "") -> str:
    d = tempfile.mkdtemp()
    scan_dir = os.path.join(d, "output", "scan_results")
    os.makedirs(scan_dir)
    for name, content in result_files.items():
        with open(os.path.join(scan_dir, name), "w") as f:
            f.write(content)
    vuln_dir = os.path.join(d, "output", "vulnerabilities")
    os.makedirs(vuln_dir)
    if vuln_csv:
        with open(os.path.join(vuln_dir, "vulnerability_summary.csv"), "w") as f:
            f.write(vuln_csv)
    return d


RESULT_CSV = """\
IP,Hostname,Alive,MAC Address,22,80,443
192.168.1.10,router.lan,1,AA:BB:CC:DD:EE:FF,22,80,443
192.168.1.20,,1,11:22:33:44:55:66,,80,
"""

RESULT_CSV_2 = """\
IP,Hostname,Alive,MAC Address,22,80
192.168.1.10,router.lan,1,AA:BB:CC:DD:EE:FF,22,80
192.168.1.30,,0,77:88:99:AA:BB:CC,,
"""

VULN_CSV = """\
IP,Hostname,MAC Address,Port,Vulnerabilities
192.168.1.10,router.lan,AA:BB:CC:DD:EE:FF,"22,80","| CVE-2025-0001 9.8 https://vulners.com/cve/CVE-2025-0001 *EXPLOIT*; | CVE-2025-0002 6.5 https://vulners.com/cve/CVE-2025-0002;"
192.168.1.20,,11:22:33:44:55:66,,
"""


# ── hosts ────────────────────────────────────────────────────────────────────

def test_aggregate_returns_list():
    d = _make_data_dir({"result_192.168.1.0_20260518_100000.csv": RESULT_CSV})
    hosts = aggregate_hosts(d)
    assert isinstance(hosts, list)

def test_aggregate_mac_count():
    d = _make_data_dir({"result_192.168.1.0_20260518_100000.csv": RESULT_CSV})
    hosts = aggregate_hosts(d)
    assert len(hosts) == 2

def test_aggregate_mac_upper():
    d = _make_data_dir({"result_192.168.1.0_20260518_100000.csv": RESULT_CSV})
    macs = {h["mac"] for h in aggregate_hosts(d)}
    assert "AA:BB:CC:DD:EE:FF" in macs

def test_aggregate_open_ports():
    d = _make_data_dir({"result_192.168.1.0_20260518_100000.csv": RESULT_CSV})
    hosts = aggregate_hosts(d)
    router = next(h for h in hosts if h["mac"] == "AA:BB:CC:DD:EE:FF")
    assert set(router["ports"]) == {"22", "80", "443"}

def test_aggregate_alive():
    d = _make_data_dir({"result_192.168.1.0_20260518_100000.csv": RESULT_CSV})
    hosts = aggregate_hosts(d)
    router = next(h for h in hosts if h["mac"] == "AA:BB:CC:DD:EE:FF")
    assert router["alive"] is True

def test_aggregate_merge_two_files():
    d = _make_data_dir({
        "result_192.168.1.0_20260518_100000.csv": RESULT_CSV,
        "result_192.168.1.0_20260518_110000.csv": RESULT_CSV_2,
    })
    hosts = aggregate_hosts(d)
    macs = {h["mac"] for h in hosts}
    assert "AA:BB:CC:DD:EE:FF" in macs
    assert "11:22:33:44:55:66" in macs
    assert "77:88:99:AA:BB:CC" in macs

def test_aggregate_ports_union():
    d = _make_data_dir({
        "result_192.168.1.0_20260518_100000.csv": RESULT_CSV,
        "result_192.168.1.0_20260518_110000.csv": RESULT_CSV_2,
    })
    hosts = aggregate_hosts(d)
    router = next(h for h in hosts if h["mac"] == "AA:BB:CC:DD:EE:FF")
    assert "443" in router["ports"]
    assert "22" in router["ports"]

def test_aggregate_hostname():
    d = _make_data_dir({"result_192.168.1.0_20260518_100000.csv": RESULT_CSV})
    hosts = aggregate_hosts(d)
    router = next(h for h in hosts if h["mac"] == "AA:BB:CC:DD:EE:FF")
    assert "router.lan" in router["hostnames"]

def test_aggregate_sorted_last_seen():
    d = _make_data_dir({
        "result_192.168.1.0_20260518_100000.csv": RESULT_CSV,
        "result_192.168.1.0_20260518_110000.csv": RESULT_CSV_2,
    })
    hosts = aggregate_hosts(d)
    ts = [h["last_seen"] for h in hosts]
    assert ts == sorted(ts, reverse=True)

def test_aggregate_empty_dir():
    d = _make_data_dir({})
    assert aggregate_hosts(d) == []


# ── vulns ────────────────────────────────────────────────────────────────────

def test_parse_vuln_string_cve():
    vulns = _parse_vuln_string(
        "| CVE-2025-0001 9.8 https://vulners.com/cve/CVE-2025-0001 *EXPLOIT*;"
    )
    assert len(vulns) == 1
    assert vulns[0]["id"] == "CVE-2025-0001"
    assert vulns[0]["score"] == 9.8
    assert vulns[0]["exploit"] is True

def test_parse_vuln_string_no_exploit():
    vulns = _parse_vuln_string(
        "| CVE-2025-0002 6.5 https://vulners.com/cve/CVE-2025-0002;"
    )
    assert vulns[0]["exploit"] is False

def test_parse_vuln_string_multiple():
    raw = (
        "| CVE-2025-0001 9.8 https://vulners.com/cve/CVE-2025-0001 *EXPLOIT*; "
        "| CVE-2025-0002 6.5 https://vulners.com/cve/CVE-2025-0002;"
    )
    assert len(_parse_vuln_string(raw)) == 2

def test_parse_vuln_string_empty():
    assert _parse_vuln_string("") == []

def test_load_vulns_by_mac():
    d = _make_data_dir({}, VULN_CSV)
    vulns = load_vulns(d)
    assert "AA:BB:CC:DD:EE:FF" in vulns

def test_load_vulns_sorted_by_score():
    d = _make_data_dir({}, VULN_CSV)
    vulns = load_vulns(d)
    scores = [v["score"] for v in vulns["AA:BB:CC:DD:EE:FF"]]
    assert scores == sorted(scores, reverse=True)

def test_load_vulns_dedup():
    dup_csv = """\
IP,Hostname,MAC Address,Port,Vulnerabilities
192.168.1.10,,AA:BB:CC:DD:EE:FF,,"| CVE-2025-0001 9.8 https://vulners.com/cve/CVE-2025-0001;"
192.168.1.10,,AA:BB:CC:DD:EE:FF,,"| CVE-2025-0001 9.8 https://vulners.com/cve/CVE-2025-0001;"
"""
    d = _make_data_dir({}, dup_csv)
    vulns = load_vulns(d)
    assert len(vulns["AA:BB:CC:DD:EE:FF"]) == 1

def test_load_vulns_no_vulns_for_mac():
    d = _make_data_dir({}, VULN_CSV)
    vulns = load_vulns(d)
    assert vulns.get("11:22:33:44:55:66", []) == []

def test_load_vulns_missing_file():
    d = _make_data_dir({})
    assert load_vulns(d) == {}


# ── cameras ───────────────────────────────────────────────────────────────────

M3U_CONTENT = """\
#EXTM3U
#EXTINF:-1,Camera 1
rtsp://admin:pass@192.168.1.50:554/stream1
#EXTINF:-1,Camera 2
rtsp://192.168.1.51:8554/live
not-a-rtsp-line
"""

def test_parse_m3u_returns_list():
    assert isinstance(parse_m3u(M3U_CONTENT), list)

def test_parse_m3u_count():
    assert len(parse_m3u(M3U_CONTENT)) == 2

def test_parse_m3u_ip():
    streams = parse_m3u(M3U_CONTENT)
    ips = {s["ip"] for s in streams}
    assert "192.168.1.50" in ips
    assert "192.168.1.51" in ips

def test_parse_m3u_credentials():
    streams = parse_m3u(M3U_CONTENT)
    cam = next(s for s in streams if s["ip"] == "192.168.1.50")
    assert cam["username"] == "admin"
    assert cam["password"] == "pass"

def test_parse_m3u_no_credentials():
    streams = parse_m3u(M3U_CONTENT)
    cam = next(s for s in streams if s["ip"] == "192.168.1.51")
    assert cam["username"] == ""
    assert cam["password"] == ""

def test_parse_m3u_port():
    streams = parse_m3u(M3U_CONTENT)
    cam = next(s for s in streams if s["ip"] == "192.168.1.51")
    assert cam["port"] == 8554

def test_parse_m3u_default_port():
    streams = parse_m3u("rtsp://192.168.1.99/stream\n")
    assert streams[0]["port"] == 554

def test_parse_m3u_route():
    streams = parse_m3u(M3U_CONTENT)
    cam = next(s for s in streams if s["ip"] == "192.168.1.50")
    assert cam["route"] == "/stream1"

def test_parse_m3u_url_preserved():
    url = "rtsp://admin:pass@192.168.1.50:554/stream1"
    streams = parse_m3u(url + "\n")
    assert streams[0]["url"] == url

def test_parse_m3u_empty():
    assert parse_m3u("") == []

def test_parse_m3u_skips_non_rtsp():
    content = "http://example.com/cam\nrtsp://10.0.0.1/live\n"
    assert len(parse_m3u(content)) == 1

def test_check_deps_returns_dict():
    deps = check_deps()
    assert isinstance(deps, dict)
    assert "cameradar" in deps
    assert "nmap" in deps

def test_check_deps_values_bool():
    deps = check_deps()
    assert all(isinstance(v, bool) for v in deps.values())
