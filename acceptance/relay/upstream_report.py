#!/usr/bin/env python3
"""
Independent HTTP/2 report service used by the relay acceptance driver.

It is a real separate process and owns the single upstream HTTP/2 connection
accepted by the gateway.  Reports are deterministic repetitions of a small
per-report pattern; the service streams them according to HTTP/2 flow control
instead of loading a whole 64 MiB report into memory.

Usage: upstream_report.py --portfile PATH --status PATH [--size BYTES]
"""
from __future__ import annotations

import argparse
import json
import os
import select
import signal
import socket
import sys
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
_PYDEPS = ROOT / ".pydeps"
if _PYDEPS.is_dir():
    sys.path.insert(0, str(_PYDEPS))

import h2.config  # noqa: E402
import h2.connection  # noqa: E402
import h2.events  # noqa: E402
import h2.exceptions  # noqa: E402

PATTERN_SIZE = 64 * 1024
HOST = "127.0.0.1"


def pattern_for_seed(seed: int) -> bytes:
    return bytes((seed * 37 + index * 7 + (index >> 8)) & 0xFF for index in range(PATTERN_SIZE))


def send_all(sock: socket.socket, data: bytes) -> None:
    if data:
        sock.sendall(data)


@dataclass(slots=True)
class ReportSender:
    stream_id: int
    report_id: str
    size: int
    pattern: bytes
    offset: int = 0


class StatusLog:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = __import__("threading").Lock()

    def emit(self, event: dict) -> None:
        event["pid"] = os.getpid()
        line = json.dumps(event, sort_keys=True)
        with self._lock:
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(line + "\n")
        print(f"[upstream] {line}", flush=True)


def resolve_report(path: str, default_size: int) -> tuple[str, int, int]:
    """Return (report id, size, pattern seed) for a request path."""
    if path.startswith("/small/"):
        report_id = path.rsplit("/", 1)[-1] or "small"
        seed = sum(report_id.encode("ascii")) & 0xFF
        return report_id, 1024, seed
    if path.startswith("/report/"):
        report_id = path.rsplit("/", 1)[-1] or "report"
        seeds = {"fast": 11, "slow": 29, "bad": 47, "reset": 71}
        return report_id, default_size, seeds.get(report_id, (sum(report_id.encode()) & 0xFF) or 1)
    report_id = path.strip("/") or "default"
    return report_id, min(default_size, 4096), sum(report_id.encode()) & 0xFF


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--portfile", required=True, type=Path)
    parser.add_argument("--status", required=True, type=Path)
    parser.add_argument("--size", type=int, default=64 * 1024 * 1024)
    args = parser.parse_args()

    status = StatusLog(args.status)

    def _shutdown(_signum: int, _frame: object) -> None:
        status.emit({"ev": "shutdown"})
        os._exit(0)

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)

    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind((HOST, 0))
    listener.listen(8)
    port = listener.getsockname()[1]
    with args.portfile.open("w", encoding="ascii") as handle:
        handle.write(str(port))
        handle.flush()
        os.fsync(handle.fileno())
    status.emit({"ev": "listening", "port": port, "size": args.size})

    upstream_sock, peer_addr = listener.accept()
    listener.close()
    status.emit({"ev": "accepted", "peer": peer_addr[0], "port": peer_addr[1]})

    conn = h2.connection.H2Connection(
        config=h2.config.H2Configuration(client_side=False, header_encoding=None),
    )
    conn.initiate_connection()
    send_all(upstream_sock, conn.data_to_send())

    senders: dict[int, ReportSender] = {}
    try:
        while True:
            readable, _, _ = select.select([upstream_sock], [], [], 0.2)
            if readable:
                try:
                    chunk = upstream_sock.recv(64 * 1024)
                except OSError as exc:
                    status.emit({"ev": "socket_error", "error": str(exc)})
                    break
                if not chunk:
                    status.emit({"ev": "peer_closed"})
                    break

                try:
                    events = conn.receive_data(chunk)
                except h2.exceptions.ProtocolError as exc:
                    code = getattr(exc.error_code, "value", exc.error_code)
                    status.emit({"ev": "protocol_error", "error": str(exc), "code": int(code)})
                    try:
                        send_all(upstream_sock, conn.data_to_send())
                    except OSError:
                        pass
                    break

                for event in events:
                    if isinstance(event, h2.events.RequestReceived):
                        headers = {name: value for name, value in event.headers}
                        path = headers.get(b":path", b"/").decode("latin1")
                        report_id, size, seed = resolve_report(path, args.size)
                        pattern = pattern_for_seed(seed)
                        conn.send_headers(
                            event.stream_id,
                            [
                                (b":status", b"200"),
                                (b"content-length", str(size).encode("ascii")),
                                (b"x-report-id", report_id.encode("ascii")),
                            ],
                            end_stream=False,
                        )
                        senders[event.stream_id] = ReportSender(
                            stream_id=event.stream_id,
                            report_id=report_id,
                            size=size,
                            pattern=pattern,
                        )
                        status.emit(
                            {
                                "ev": "request",
                                "stream": event.stream_id,
                                "path": path,
                                "report": report_id,
                                "size": size,
                                "seed": seed,
                            }
                        )
                    elif isinstance(event, h2.events.StreamReset):
                        sender = senders.pop(event.stream_id, None)
                        code = getattr(event.error_code, "value", event.error_code)
                        status.emit(
                            {
                                "ev": "reset",
                                "stream": event.stream_id,
                                "report": sender.report_id if sender else None,
                                "code": int(code),
                                "sent": sender.offset if sender else 0,
                            }
                        )
                    elif isinstance(event, h2.events.ConnectionTerminated):
                        status.emit(
                            {
                                "ev": "goaway",
                                "code": int(event.error_code or 0),
                                "last_stream": event.last_stream_id,
                            }
                        )
                        break

            for stream_id, sender in list(senders.items()):
                try:
                    while sender.offset < sender.size:
                        window = conn.local_flow_control_window(stream_id)
                        if window <= 0:
                            break
                        chunk_size = min(
                            window,
                            conn.max_outbound_frame_size,
                            sender.size - sender.offset,
                        )
                        if chunk_size <= 0:
                            break
                        start = sender.offset % PATTERN_SIZE
                        data = (sender.pattern * 2)[start : start + chunk_size]
                        end_stream = sender.offset + chunk_size == sender.size
                        conn.send_data(stream_id, data, end_stream=end_stream)
                        sender.offset += chunk_size
                        if end_stream:
                            status.emit(
                                {
                                    "ev": "complete",
                                    "stream": stream_id,
                                    "report": sender.report_id,
                                    "bytes": sender.offset,
                                }
                            )
                            senders.pop(stream_id, None)
                            break
                except h2.exceptions.FlowControlError:
                    # The window check is conservative; wait for WINDOW_UPDATE.
                    pass
                except h2.exceptions.ProtocolError as exc:
                    status.emit(
                        {
                            "ev": "sender_error",
                            "stream": stream_id,
                            "error": str(exc),
                        }
                    )
                    senders.pop(stream_id, None)

            outbound = conn.data_to_send()
            if outbound:
                try:
                    send_all(upstream_sock, outbound)
                except OSError as exc:
                    status.emit({"ev": "write_error", "error": str(exc)})
                    break
    finally:
        try:
            upstream_sock.close()
        except OSError:
            pass

    status.emit({"ev": "exit"})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
