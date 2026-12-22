"""Python client of the universal bridge (hua-proof-bridge-v1).

Gives Python access to the whole reference library: enrollment, WebAuthn presence, hardware attestation
(Android, TPM 2.0, Apple App Attest, FIDO2), distributed trust, recovery, post-quantum switch-over,
artifacts, media. Private keys stay inside the bridge process; Python only handles references.
"""
from __future__ import annotations

import base64
import json
import os
import subprocess
import threading
from pathlib import Path
from typing import Any, Callable


class BridgeError(RuntimeError):
    """Error returned by the library (message only, no internal detail)."""


def encode_bytes(data: bytes) -> dict:
    """Bytes to send to the bridge."""
    return {"$bytes": base64.urlsafe_b64encode(bytes(data)).decode("ascii").rstrip("=")}


def decode_bytes(value: dict) -> bytes:
    """Bytes received from the bridge."""
    text = value["$bytes"]
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def find_node(node: str = "node") -> str:
    """Absolute path of the Node.js program to start.

    A bare name is looked up in the absolute folders of PATH only, never in the current folder: on Windows a
    program started by name is taken from the current folder first, so a file dropped there would run instead
    of Node.js, with the rights of the application. A path is accepted as given once made absolute.
    """
    if os.sep in node or (os.altsep and os.altsep in node):
        path = os.path.abspath(node)
        if not os.path.isfile(path):
            raise BridgeError("Node.js program not found at the given path")
        return path
    here = os.path.normcase(os.path.abspath(os.getcwd()))
    names = [node] if os.name != "nt" or node.lower().endswith((".exe", ".com")) else [node + ".exe", node + ".com"]
    for folder in os.environ.get("PATH", "").split(os.pathsep):
        folder = folder.strip('"')
        if not folder or not os.path.isabs(folder) or os.path.normcase(os.path.abspath(folder)) == here:
            continue
        for name in names:
            path = os.path.join(folder, name)
            if os.path.isfile(path) and os.access(path, os.X_OK):
                return path
    raise BridgeError("Node.js not found in PATH (give its full path with node=...)")


class Bridge:
    """Starts the bridge (Node.js 24.24+) and exchanges JSON lines with it."""

    def __init__(self, node: str = "node", script: str | Path | None = None,
                 callbacks: dict[str, Callable[..., Any]] | None = None, timeout: float = 60.0):
        script = Path(script) if script else Path(__file__).resolve().parents[3] / "library" / "bin" / "bridge.mjs"
        if not script.is_file():
            raise BridgeError("bridge script not found (give the path of bin/bridge.mjs with script=..., for example "
                              "node_modules/hua-proof/bin/bridge.mjs)")
        self._process = subprocess.Popen([find_node(node), "--no-warnings", str(script)], stdin=subprocess.PIPE,
                                         stdout=subprocess.PIPE, text=True, encoding="utf-8", bufsize=1)
        self._callbacks = dict(callbacks or {})
        self._pending: dict[int, dict] = {}
        self._signal = threading.Condition()
        self._next = 0
        self._timeout = timeout
        self._ready: dict | None = None
        self._reader = threading.Thread(target=self._read, daemon=True)
        self._reader.start()
        with self._signal:
            if not self._signal.wait_for(lambda: self._ready is not None, timeout=timeout):
                raise BridgeError("the bridge did not start")
        if self._ready.get("ready") != "hua-proof-bridge-v1":
            raise BridgeError("unexpected bridge protocol")
        self.functions = set(self._ready["functions"])

    def _write(self, message: dict) -> None:
        line = json.dumps(message, separators=(",", ":"))
        with self._signal:
            self._process.stdin.write(line + "\n")
            self._process.stdin.flush()

    def _read(self) -> None:
        for line in self._process.stdout:
            message = json.loads(line)
            if "ready" in message:
                with self._signal:
                    self._ready = message
                    self._signal.notify_all()
            elif "callback" in message:
                threading.Thread(target=self._answer_callback, args=(message,), daemon=True).start()
            else:
                with self._signal:
                    self._pending[message.get("id")] = message
                    self._signal.notify_all()

    def _answer_callback(self, message: dict) -> None:
        try:
            result = self._callbacks[message["name"]](*message["args"])
            self._write({"callbackResult": message["callback"], "result": result})
        except Exception as error:  # the bridge receives the message only
            self._write({"callbackResult": message["callback"], "error": str(error)})

    def _request(self, message: dict) -> Any:
        with self._signal:
            self._next += 1
            number = self._next
        self._write({"id": number, **message})
        with self._signal:
            if not self._signal.wait_for(lambda: number in self._pending, timeout=self._timeout):
                raise BridgeError("no answer from the bridge")
            answer = self._pending.pop(number)
        if "error" in answer:
            raise BridgeError(answer["error"]["message"])
        return answer["result"]

    def call(self, function: str, *args: Any) -> Any:
        """Calls an exported function of the library."""
        return self._request({"call": function, "args": list(args)})

    def create(self, cls: str, *args: Any) -> dict:
        """Creates an object (only allowed class: IdentityStore)."""
        return self._request({"new": cls, "args": list(args)})

    def invoke(self, obj: dict, method: str, *args: Any) -> Any:
        """Calls a method of a store or verifier received from the bridge."""
        return self._request({"invoke": obj, "method": method, "args": list(args)})

    def release(self, *references: dict) -> None:
        self._request({"release": [r["$ref"] for r in references]})

    def close(self) -> None:
        if self._process.poll() is None:
            self._process.stdin.close()
            self._process.wait(timeout=self._timeout)
        self._reader.join(timeout=self._timeout)
        self._process.stdout.close()

    def __enter__(self) -> "Bridge":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()
