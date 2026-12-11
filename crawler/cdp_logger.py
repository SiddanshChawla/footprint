"""Layer 2 of attribution: browser-wide CDP network logging.

Opens a second DevTools connection (alongside chromedriver's) to the browser
endpoint and auto-attaches to every target: pages, iframes, dedicated/shared
workers, and extension service workers. Each attached session gets
Network.enable, and every network event is written to cdp.jsonl together with
the target it came from (type + URL), so a request can be tied to
chrome-extension://<id> either by its target or by its initiator stack.

waitForDebuggerOnStart pauses new targets (e.g. an MV3 service worker waking
up) until Network is enabled, so their first requests are not missed. Targets
that started before this logger connected (e.g. the extension's install-time
work) are only covered by NetLog.
"""
from __future__ import annotations

import itertools
import json
import threading
import time
from pathlib import Path

import requests
import websocket

NETWORK_EVENTS = {
    "Network.requestWillBeSent",
    "Network.requestWillBeSentExtraInfo",
    "Network.responseReceived",
    "Network.loadingFinished",
    "Network.loadingFailed",
    "Network.webSocketCreated",
    "Network.webSocketFrameSent",
}
TARGET_EVENTS = {"Target.targetCreated", "Target.targetInfoChanged", "Target.targetDestroyed"}
# Target types that have a Network domain worth enabling.
NETWORK_TARGETS = {"page", "iframe", "worker", "shared_worker", "service_worker", "background_page", "webview", "other"}


class CDPLogger:
    def __init__(self, debugger_address: str, out_path: Path):
        self.debugger_address = debugger_address
        self.out_path = out_path
        self._ids = itertools.count(1)
        self._ws: websocket.WebSocket | None = None
        self._thread: threading.Thread | None = None
        self._fh = None
        self._write_lock = threading.Lock()
        self._sessions: dict[str, dict] = {}  # sessionId -> targetInfo
        self._stop = threading.Event()
        self.errors: list[str] = []

    # --- plumbing -------------------------------------------------------------
    def _send(self, method: str, params: dict | None = None, session_id: str | None = None) -> int:
        msg_id = next(self._ids)
        msg = {"id": msg_id, "method": method, "params": params or {}}
        if session_id:
            msg["sessionId"] = session_id
        self._ws.send(json.dumps(msg))
        return msg_id

    def _write(self, rec: dict) -> None:
        with self._write_lock:
            self._fh.write(json.dumps(rec) + "\n")

    def _auto_attach(self, session_id: str | None) -> None:
        # Chrome attaches pages via their "tab" target, and rejects a filter
        # that allows both. Browser level: tabs, workers, service workers.
        # Child sessions (tab -> page -> iframe/worker): everything but tabs.
        if session_id is None:
            filt = [{"type": "browser", "exclude": True}, {"type": "page", "exclude": True}, {}]
        else:
            filt = [{"type": "tab", "exclude": True}, {}]
        self._send(
            "Target.setAutoAttach",
            {"autoAttach": True, "waitForDebuggerOnStart": True, "flatten": True, "filter": filt},
            session_id,
        )

    # --- lifecycle --------------------------------------------------------------
    def start(self) -> None:
        info = requests.get(f"http://{self.debugger_address}/json/version", timeout=10).json()
        self._ws = websocket.create_connection(
            info["webSocketDebuggerUrl"], suppress_origin=True, enable_multithread=True, timeout=5
        )
        self._fh = open(self.out_path, "a", buffering=1)
        self._write({"t": time.time(), "method": "_meta.browser", "params": info})
        self._thread = threading.Thread(target=self._loop, name="cdp-logger", daemon=True)
        self._thread.start()
        self._send("Target.setDiscoverTargets", {"discover": True})
        self._auto_attach(None)

    def stop(self) -> None:
        self._stop.set()
        if self._ws:
            try:
                self._ws.close()
            except Exception:
                pass
        if self._thread:
            self._thread.join(timeout=5)
        if self._fh:
            self._fh.close()
            self._fh = None

    # --- event loop ---------------------------------------------------------------
    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                raw = self._ws.recv()
            except websocket.WebSocketTimeoutException:
                continue
            except Exception as e:  # connection closed (browser quit) or stop()
                if not self._stop.is_set():
                    self.errors.append(f"recv: {e!r}")
                return
            if not raw:
                continue
            try:
                self._handle(json.loads(raw))
            except Exception as e:
                self.errors.append(f"handle: {e!r}")

    def _handle(self, msg: dict) -> None:
        method = msg.get("method")
        if method is None:
            if "error" in msg:  # e.g. Network.enable on a target without Network
                self._write({"t": time.time(), "method": "_cdp.error", "params": msg})
            return
        params = msg.get("params", {})
        sid = msg.get("sessionId")

        if method == "Target.attachedToTarget":
            child_sid = params["sessionId"]
            tinfo = params["targetInfo"]
            self._sessions[child_sid] = tinfo
            self._write({"t": time.time(), "method": method, "session": child_sid, "params": params})
            if tinfo.get("type") in NETWORK_TARGETS:
                self._send("Network.enable", {"maxPostDataSize": 65536}, child_sid)
            if tinfo.get("type") in ("page", "iframe"):
                # Keep async call stacks so requests triggered after a content
                # script returns (e.g. an injected <img>) can still carry
                # chrome-extension:// frames in their initiator stack.
                self._send("Runtime.setAsyncCallStackDepth", {"maxDepth": 32}, child_sid)
            if tinfo.get("type") != "browser":
                self._auto_attach(child_sid)  # nested workers / OOPIFs
            self._send("Runtime.runIfWaitingForDebugger", None, child_sid)
            return

        if method == "Target.detachedFromTarget":
            self._write({"t": time.time(), "method": method, "session": params.get("sessionId"), "params": params})
            return

        if method in TARGET_EVENTS:
            if method == "Target.targetInfoChanged":  # e.g. page navigated to a new URL
                new = params["targetInfo"]
                for s, info in self._sessions.items():
                    if info.get("targetId") == new.get("targetId"):
                        self._sessions[s] = new
            self._write({"t": time.time(), "method": method, "params": params})
            return

        if method in NETWORK_EVENTS:
            tinfo = self._sessions.get(sid, {})
            self._write({
                "t": time.time(),
                "method": method,
                "session": sid,
                "target_id": tinfo.get("targetId"),
                "target_type": tinfo.get("type"),
                "target_url": tinfo.get("url"),
                "params": params,
            })
