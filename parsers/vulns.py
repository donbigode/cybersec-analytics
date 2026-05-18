import csv
import re
from pathlib import Path

_VULN_RE = re.compile(
    r"\|\s+(\S+)\s+(\S+)\s+(https?://\S+?)(?:\s+(\*\w+\*))?\s*;"
)


def _parse_vuln_string(raw: str) -> list[dict]:
    vulns = []
    for m in _VULN_RE.finditer(raw):
        try:
            score = float(m.group(2))
        except ValueError:
            score = 0.0
        vulns.append({
            "id":      m.group(1),
            "score":   score,
            "url":     m.group(3),
            "exploit": m.group(4) is not None,
        })
    return vulns


def load_vulns(data_dir: str) -> dict[str, list[dict]]:
    path = Path(data_dir) / "output" / "vulnerabilities" / "vulnerability_summary.csv"
    by_mac: dict[str, list[dict]] = {}
    if not path.exists():
        return {}

    with open(path, newline="", encoding="utf-8", errors="replace") as f:
        reader = csv.DictReader(f)
        for row in reader:
            mac = (row.get("MAC Address") or "").strip().upper()
            if not mac:
                continue
            vulns = _parse_vuln_string(row.get("Vulnerabilities") or "")
            if mac not in by_mac:
                by_mac[mac] = []
            by_mac[mac].extend(vulns)

    for mac in by_mac:
        seen: set[str] = set()
        deduped = []
        for v in by_mac[mac]:
            if v["id"] not in seen:
                seen.add(v["id"])
                deduped.append(v)
        by_mac[mac] = sorted(deduped, key=lambda v: v["score"], reverse=True)

    return by_mac
