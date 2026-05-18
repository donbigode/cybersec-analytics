import shutil
from urllib.parse import urlparse


def check_deps() -> dict[str, bool]:
    return {
        "cameradar": shutil.which("cameradar") is not None,
        "nmap":      shutil.which("nmap") is not None,
    }


def parse_m3u(content: str) -> list[dict]:
    streams = []
    for line in content.splitlines():
        line = line.strip()
        if not line.startswith("rtsp://"):
            continue
        p = urlparse(line)
        streams.append({
            "url":      line,
            "ip":       p.hostname or "",
            "port":     p.port or 554,
            "username": p.username or "",
            "password": p.password or "",
            "route":    p.path or "/",
        })
    return streams
