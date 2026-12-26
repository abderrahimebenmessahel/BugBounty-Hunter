"""Minimal Chrome DevTools Protocol client over a stdlib WebSocket.

No third-party browser package is installed on this host, so this module
implements only the framing and command/event loop the browser discovery
adapter needs.  It is not a general-purpose CDP library.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import socket
import struct
import time
from typing import Any, Callable, Dict, Mapping, Optional
from urllib.parse import urlsplit

__all__ = ["CDPError", "CDPConnection", "connect_to_page"]


class CDPError(RuntimeError):
    pass


class CDPConnection:
    """One DevTools WebSocket connection with command/event multiplexing."""

    def __init__(self, url: str, *, timeout: float = 10.0) -> None:
        parts = urlsplit(url)
        if parts.scheme != "ws":
            raise CDPError("only ws:// DevTools endpoints are supported")
        self._host = parts.hostname or "127.0.0.1"
        self._port = parts.port or 80
        self._path = parts.path or "/"
        if parts.query:
            self._path += "?" + parts.query
        self._sock = socket.create_connection(
            (self._host, self._port), timeout=timeout)
        self._sock.settimeout(timeout)
        self._buffer = b""
        self._next_id = 1
        self._events: list = []
        self._event_handler: Optional[Callable[[Mapping[str, Any]], None]] = None
        self.event_errors: list = []
        self._closed = False
        self._handshake()
        # Event loops need short idle reads; call() keeps its own deadline.
        self._sock.settimeout(min(1.0, timeout))
        self._send_frame(
            json.dumps({"id": 0, "method": "Runtime.enable",
                        "params": {}}), opcode=1)

    # -- handshake/frames -------------------------------------------------

    def _recv_until(self, marker: bytes) -> bytes:
        while marker not in self._buffer:
            chunk = self._sock.recv(65536)
            if not chunk:
                raise CDPError("DevTools connection closed during handshake")
            self._buffer += chunk
        head, _, rest = self._buffer.partition(marker)
        self._buffer = rest
        return head + marker

    def _handshake(self) -> None:
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        request = (
            "GET %s HTTP/1.1\r\n"
            "Host: %s:%d\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            "Sec-WebSocket-Key: %s\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
            % (self._path, self._host, self._port, key))
        self._sock.sendall(request.encode("ascii"))
        response = self._recv_until(b"\r\n\r\n")
        if b" 101 " not in response.split(b"\r\n", 1)[0]:
            raise CDPError("DevTools WebSocket upgrade refused")
        expected = base64.b64encode(hashlib.sha1(
            (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode(
                "ascii")).digest()).decode("ascii")
        lower = response.decode("latin-1").lower()
        if expected.lower() not in lower:
            raise CDPError("DevTools WebSocket accept digest mismatch")

    def _send_frame(self, payload: bytes, *, opcode: int = 1) -> None:
        if self._closed:
            raise CDPError("DevTools connection is closed")
        if isinstance(payload, str):
            payload = payload.encode("utf-8")
        mask = os.urandom(4)
        length = len(payload)
        header = bytearray([0x80 | opcode])
        if length < 126:
            header.append(0x80 | length)
        elif length <= 0xFFFF:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", length))
        header.extend(mask)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self._sock.sendall(bytes(header) + masked)

    def _read_exact(self, count: int) -> bytes:
        while len(self._buffer) < count:
            chunk = self._sock.recv(max(65536, count - len(self._buffer)))
            if not chunk:
                raise CDPError("DevTools connection closed")
            self._buffer += chunk
        out, self._buffer = self._buffer[:count], self._buffer[count:]
        return out

    def _read_frame(self) -> tuple:
        first = self._read_exact(2)
        fin = bool(first[0] & 0x80)
        opcode = first[0] & 0x0F
        masked = bool(first[1] & 0x80)
        length = first[1] & 0x7F
        if length == 126:
            length = struct.unpack("!H", self._read_exact(2))[0]
        elif length == 127:
            length = struct.unpack("!Q", self._read_exact(8))[0]
        mask = self._read_exact(4) if masked else b""
        payload = self._read_exact(length)
        if masked:
            payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        return fin, opcode, payload

    def _read_message(self) -> str:
        while True:
            fin, opcode, payload = self._read_frame()
            if opcode == 8:
                self._closed = True
                raise CDPError("DevTools closed the connection")
            if opcode == 9:
                self._send_frame(payload, opcode=10)
                continue
            if opcode != 1:
                continue
            data = payload
            while not fin:
                fin, opcode, more = self._read_frame()
                if opcode == 9:
                    self._send_frame(more, opcode=10)
                    continue
                data += more
            return data.decode("utf-8", "replace")

    # -- commands/events --------------------------------------------------

    def set_event_handler(
            self, handler: Optional[Callable[[Mapping[str, Any]], None]]
    ) -> None:
        self._event_handler = handler

    def send(self, method: str, params: Optional[Mapping[str, Any]] = None
             ) -> int:
        message_id = self._next_id
        self._next_id += 1
        self._send_frame(json.dumps(
            {"id": message_id, "method": method,
             "params": dict(params or {})}))
        return message_id

    def pump_once(self) -> Optional[Mapping[str, Any]]:
        try:
            message = json.loads(self._read_message())
        except (TimeoutError, socket.timeout):
            return None
        if "id" in message and "method" not in message:
            self._events.append(message)
            return message
        if self._event_handler is not None:
            try:
                self._event_handler(message)
            except Exception as exc:  # noqa: BLE001
                # An observer callback must never break the transport loop,
                # but its failure is recorded rather than silently hidden.
                self.event_errors.append("%s: %s" % (type(exc).__name__, exc))
        self._events.append(message)
        return message

    def call(self, method: str, params: Optional[Mapping[str, Any]] = None,
             *, timeout: float = 10.0) -> Mapping[str, Any]:
        message_id = self.send(method, params)
        deadline = time.monotonic() + timeout
        while True:
            if time.monotonic() > deadline:
                raise CDPError(
                    "CDP command timed out: %s; seen_ids=%s" % (
                        method, [m.get("id") for m in self._events[-12:]]))
            message = self.pump_once()
            if message is not None and int(message.get("id", -1)) == message_id:
                if message.get("error"):
                    raise CDPError(
                        "CDP %s failed: %s" % (method, message["error"]))
                return message.get("result") or {}

    def wait_for(self, method: str, *, timeout: float = 10.0
                 ) -> Mapping[str, Any]:
        deadline = time.monotonic() + timeout
        while True:
            for index, event in enumerate(self._events):
                if event.get("method") == method:
                    return self._events.pop(index)
            if time.monotonic() > deadline:
                raise CDPError("CDP event timed out: " + method)
            self.pump_once()

    def close(self) -> None:
        if self._closed:
            return
        try:
            self._send_frame(b"", opcode=8)
        except Exception:
            pass
        self._closed = True
        try:
            self._sock.close()
        except OSError:
            pass


def connect_to_page(websocket_url: str, *, timeout: float = 10.0
                    ) -> CDPConnection:
    return CDPConnection(websocket_url, timeout=timeout)
