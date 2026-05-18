import json
import os
import subprocess
import threading
from datetime import datetime
from pathlib import Path

from flask import Flask, jsonify, request, render_template
import config
from parsers.hosts import aggregate_hosts
from parsers.vulns import load_vulns
from parsers.oui import vendor
from parsers.cameras import check_deps, parse_m3u

app = Flask(__name__)

_RESULTS_DIR = Path(os.environ.get("RESULTS_DIR", "/tmp/cybersec-analytics"))
_RESULTS_DIR.mkdir(parents=True, exist_ok=True)
_CAMERA_RESULTS_FILE = _RESULTS_DIR / "camera_results.json"

_scan_lock = threading.Lock()
_scan_state: dict = {"running": False, "started_at": None, "finished_at": None, "error": None}


# ── hosts ────────────────────────────────────────────────────────────────────

@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/hosts")
def api_hosts():
    hosts = aggregate_hosts(config.BJORN_DATA_DIR)
    vulns = load_vulns(config.BJORN_DATA_DIR)
    for h in hosts:
        mac_vulns = vulns.get(h["mac"], [])
        h["vuln_count"] = len(mac_vulns)
        h["has_exploit"] = any(v["exploit"] for v in mac_vulns)
        h["vendor"] = vendor(h["mac"])
    return jsonify(hosts)


@app.route("/api/vulns/<mac>")
def api_vulns(mac):
    vulns = load_vulns(config.BJORN_DATA_DIR)
    return jsonify(vulns.get(mac.upper(), []))


# ── cameras ──────────────────────────────────────────────────────────────────

@app.route("/api/cameras/deps")
def api_cameras_deps():
    return jsonify(check_deps())


@app.route("/api/cameras/results")
def api_cameras_results():
    if not _CAMERA_RESULTS_FILE.exists():
        return jsonify([])
    return jsonify(json.loads(_CAMERA_RESULTS_FILE.read_text()))


@app.route("/api/cameras/status")
def api_cameras_status():
    return jsonify(_scan_state)


@app.route("/api/cameras/scan", methods=["POST"])
def api_cameras_scan():
    data = request.json or {}
    targets = (data.get("targets") or "").strip()
    ports   = (data.get("ports") or "554,5554,8554").strip()
    speed   = int(data.get("speed", 4))

    if not targets:
        return jsonify({"ok": False, "message": "targets is required"})

    deps = check_deps()
    missing = [k for k, v in deps.items() if not v]
    if missing:
        return jsonify({"ok": False, "message": f"Missing: {', '.join(missing)}"})

    with _scan_lock:
        if _scan_state["running"]:
            return jsonify({"ok": False, "message": "Scan already running"})
        _scan_state["running"] = True
        _scan_state["started_at"] = datetime.now().isoformat()
        _scan_state["finished_at"] = None
        _scan_state["error"] = None

    t = threading.Thread(target=_do_scan, args=(targets, ports, speed), daemon=True)
    t.start()
    return jsonify({"ok": True, "message": f"Scan started on {targets}"})


def _do_scan(targets: str, ports: str, speed: int):
    m3u_path = str(_RESULTS_DIR / "cameras.m3u")
    cmd = [
        "cameradar",
        "-t", targets,
        "-p", ports,
        "-s", str(speed),
        "--output", m3u_path,
        "--ui", "plain",
    ]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
        streams = []
        if Path(m3u_path).exists():
            streams = parse_m3u(Path(m3u_path).read_text())
        payload = {
            "targets":     targets,
            "scanned_at":  datetime.now().isoformat(),
            "streams":     streams,
            "raw_output":  r.stdout[-4000:] if r.stdout else "",
        }
        _CAMERA_RESULTS_FILE.write_text(json.dumps(payload, indent=2))
        with _scan_lock:
            _scan_state["error"] = None
    except subprocess.TimeoutExpired:
        with _scan_lock:
            _scan_state["error"] = "Scan timed out after 10 minutes"
    except Exception as e:
        with _scan_lock:
            _scan_state["error"] = str(e)
    finally:
        with _scan_lock:
            _scan_state["running"] = False
            _scan_state["finished_at"] = datetime.now().isoformat()


if __name__ == "__main__":
    app.run(host=config.HOST, port=config.PORT, debug=True)
