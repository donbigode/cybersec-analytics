import csv
import re
from datetime import datetime
from pathlib import Path

_RESULT_RE = re.compile(r"result_.+?_(\d{8})_(\d{6})\.csv$")


def _parse_result_file(path: Path) -> tuple[datetime | None, list[dict]]:
    m = _RESULT_RE.search(path.name)
    if not m:
        return None, []
    ts = datetime.strptime(m.group(1) + m.group(2), "%Y%m%d%H%M%S")

    rows = []
    with open(path, newline="", encoding="utf-8", errors="replace") as f:
        reader = csv.DictReader(f)
        fixed = {"IP", "Hostname", "Alive", "MAC Address"}
        port_cols = [c for c in (reader.fieldnames or []) if c not in fixed]
        for row in reader:
            mac = (row.get("MAC Address") or "").strip().upper()
            if not mac or mac == "MAC ADDRESS":
                continue
            rows.append({
                "ip":       (row.get("IP") or "").strip(),
                "hostname": (row.get("Hostname") or "").strip(),
                "alive":    (row.get("Alive") or "0").strip() == "1",
                "mac":      mac,
                "ports":    [c for c in port_cols if (row.get(c) or "").strip()],
                "ts":       ts,
            })
    return ts, rows


def aggregate_hosts(data_dir: str) -> list[dict]:
    scan_dir = Path(data_dir) / "output" / "scan_results"
    by_mac: dict[str, dict] = {}

    for path in sorted(scan_dir.glob("result_*.csv")):
        ts, rows = _parse_result_file(path)
        if ts is None:
            continue
        for h in rows:
            mac = h["mac"]
            if mac not in by_mac:
                by_mac[mac] = {
                    "mac":        mac,
                    "ips":        set(),
                    "hostnames":  set(),
                    "ports":      set(),
                    "first_seen": ts,
                    "last_seen":  ts,
                    "alive":      h["alive"],
                }
            e = by_mac[mac]
            e["ips"].add(h["ip"])
            if h["hostname"]:
                e["hostnames"].add(h["hostname"])
            e["ports"].update(h["ports"])
            if ts < e["first_seen"]:
                e["first_seen"] = ts
            if ts > e["last_seen"]:
                e["last_seen"] = ts
                e["alive"] = h["alive"]

    def _port_key(p: str) -> int:
        return int(p) if p.isdigit() else 0

    result = []
    for mac, d in sorted(by_mac.items(), key=lambda x: x[1]["last_seen"], reverse=True):
        result.append({
            "mac":        mac,
            "ips":        sorted(d["ips"]),
            "hostnames":  sorted(d["hostnames"]),
            "ports":      sorted(d["ports"], key=_port_key),
            "first_seen": d["first_seen"].strftime("%Y-%m-%d %H:%M:%S"),
            "last_seen":  d["last_seen"].strftime("%Y-%m-%d %H:%M:%S"),
            "alive":      d["alive"],
        })
    return result
