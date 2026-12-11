"""Start/stop a per-run mitmdump process with the flow-logging addon."""
from __future__ import annotations

import socket
import subprocess
import time
from pathlib import Path

from common.certs import mitm_ca_path
from common.config import ROOT, repo_path

ADDON = ROOT / "proxy" / "mitm_addon.py"


def _wait_port(host: str, port: int, timeout: float) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection((host, port), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.2)
    return False


class MitmProxy:
    def __init__(self, settings: dict, run_dir: Path):
        self.cfg = settings["proxy"]
        self.testsite = settings["testsite"]
        self.run_dir = run_dir
        self.proc: subprocess.Popen | None = None
        self._log = None

    @property
    def address(self) -> str:
        return f"{self.cfg['host']}:{self.cfg['port']}"

    @property
    def ca_path(self) -> Path:
        return mitm_ca_path(repo_path(self.cfg["confdir"]))

    def start(self, timeout: float = 20) -> None:
        if _wait_port(self.cfg["host"], self.cfg["port"], 0.3):
            raise RuntimeError(f"port {self.address} already in use; stop the other proxy first")
        cmd = [
            str(repo_path(self.cfg["mitmdump"])),
            "--listen-host", self.cfg["host"],
            "--listen-port", str(self.cfg["port"]),
            "--set", f"confdir={repo_path(self.cfg['confdir'])}",
            "--set", "connection_strategy=lazy",
            "--set", f"flowlog={self.run_dir / 'mitm.jsonl'}",
            "--set", f"testsite_domain={self.testsite['domain']}",
            "--set", f"testsite_port={self.testsite['port']}",
            "-s", str(ADDON),
        ]
        if self.cfg.get("save_flows"):
            cmd += ["-w", str(self.run_dir / "flows.mitm")]
        self._log = open(self.run_dir / "mitm.log", "w")
        self.proc = subprocess.Popen(cmd, stdout=self._log, stderr=subprocess.STDOUT)
        if not _wait_port(self.cfg["host"], self.cfg["port"], timeout):
            self.stop()
            raise RuntimeError(f"mitmdump did not start; see {self.run_dir / 'mitm.log'}")
        if not self.ca_path.exists():
            self.stop()
            raise RuntimeError(f"mitmproxy CA not found at {self.ca_path}")

    def stop(self) -> None:
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()  # SIGTERM lets the addon's done() flush the log
            try:
                self.proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        self.proc = None
        if self._log:
            self._log.close()
            self._log = None


def ensure_mitm_ca(settings: dict, tmp_dir: Path) -> Path:
    """Start mitmdump once so it generates its CA (first run on a machine)."""
    proxy = MitmProxy(settings, tmp_dir)
    if proxy.ca_path.exists():
        return proxy.ca_path
    tmp_dir.mkdir(parents=True, exist_ok=True)
    proxy.start()
    proxy.stop()
    return proxy.ca_path
