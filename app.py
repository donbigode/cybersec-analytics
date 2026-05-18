from flask import Flask, jsonify, render_template
import config
from parsers.hosts import aggregate_hosts
from parsers.vulns import load_vulns
from parsers.oui import vendor

app = Flask(__name__)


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


if __name__ == "__main__":
    app.run(host=config.HOST, port=config.PORT, debug=True)
