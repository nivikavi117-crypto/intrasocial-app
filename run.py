"""Single-command launcher for IntraSocial (FastAPI REST API + Streamlit UI)."""

from __future__ import annotations

import os
import signal
import socket
import subprocess
import sys
import time

from app.config import get_settings
from app.database import init_db


def detect_lan_ip() -> str:
    """Determine the host machine's active LAN IPv4 address."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("10.255.255.255", 1))
            ip = sock.getsockname()[0]
            if ip and not ip.startswith("127."):
                return ip
    except OSError:
        pass
    try:
        hostname_ip = socket.gethostbyname(socket.gethostname())
        if hostname_ip:
            return hostname_ip
    except OSError:
        pass
    return "127.0.0.1"


def main() -> int:
    settings = get_settings()
    init_db(settings.db_path)

    lan_ip = detect_lan_ip()
    scheme = "https" if settings.ssl_certfile and settings.ssl_keyfile else "http"

    cloud_port = os.environ.get("PORT")
    ui_host = "0.0.0.0" if cloud_port else settings.ui_host
    ui_port = int(cloud_port) if cloud_port else settings.ui_port
    api_host = "127.0.0.1" if cloud_port else settings.api_host

    env = os.environ.copy()
    env["INTRASOCIAL_API_URL"] = f"{scheme}://127.0.0.1:{settings.api_port}"

    api_cmd = [
        sys.executable,
        "-m",
        "uvicorn",
        "app.api.main:app",
        "--host",
        api_host,
        "--port",
        str(settings.api_port),
    ]
    ui_cmd = [
        sys.executable,
        "-m",
        "streamlit",
        "run",
        "app/ui/streamlit_app.py",
        "--server.address",
        ui_host,
        "--server.port",
        str(ui_port),
        "--server.headless",
        "true",
        "--browser.gatherUsageStats",
        "false",
    ]

    if cloud_port:
        ui_cmd.extend(["--server.enableCORS", "false", "--server.enableXsrfProtection", "false"])

    if settings.ssl_certfile and settings.ssl_keyfile:
        api_cmd.extend(
            ["--ssl-certfile", settings.ssl_certfile, "--ssl-keyfile", settings.ssl_keyfile]
        )
        ui_cmd.extend(
            [
                "--server.sslCertFile",
                settings.ssl_certfile,
                "--server.sslKeyFile",
                settings.ssl_keyfile,
            ]
        )

    print("=" * 64)
    print("IntraSocial - Internal Social Media Platform")
    print("=" * 64)
    print(f"Web UI (Local) : {scheme}://127.0.0.1:{ui_port}")
    print(f"Web UI (LAN)   : {scheme}://{lan_ip}:{ui_port}")
    print(f"REST API       : {scheme}://{api_host}:{settings.api_port}")
    print("Press Ctrl+C to stop both services.")
    print("=" * 64)

    api_proc = subprocess.Popen(api_cmd, env=env)
    time.sleep(1.5)
    ui_proc = subprocess.Popen(ui_cmd, env=env)

    def _shutdown(*_args: object) -> None:
        for proc in (ui_proc, api_proc):
            if proc.poll() is None:
                proc.terminate()

    signal.signal(signal.SIGINT, _shutdown)
    signal.signal(signal.SIGTERM, _shutdown)

    try:
        while True:
            api_rc = api_proc.poll()
            ui_rc = ui_proc.poll()
            if api_rc is not None or ui_rc is not None:
                _shutdown()
                return api_rc if api_rc not in (None, 0) else (ui_rc or 0)
            time.sleep(0.5)
    except KeyboardInterrupt:
        _shutdown()
        return 0
    finally:
        for proc in (ui_proc, api_proc):
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()


if __name__ == "__main__":
    raise SystemExit(main())
