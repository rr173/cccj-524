#!/usr/bin/env python3
"""
Acceptance service process for the h2 request-header quota feature.

A minimal threaded HTTP/2 gateway built on the *modified* h2 in /workspace/src
(installed editable into the project venv). It enables the per-connection
request header quota of 8 KiB on server connections and behaves like a gateway:

  * stream 1: an in-flight normal POST; its request headers are reported
    (the RSS baseline point) and its body is echoed with a 200 response;
  * stream 3: the giant over-quota request is rejected by h2 with an
    event + automatic RST_STREAM; the service records the rejection;
  * stream 5: a later normal GET whose HPACK block references the dynamic
    table entry added by the rejected block; answered 200;
  * a second TCP connection to the same process serves a normal request.

Usage: python service.py <portfile> <statusfile>
The service writes the listening port to <portfile> and JSON-lines status
events to <statusfile>. It is terminated by the driver with SIGTERM.
"""
from __future__ import annotations

import json
import os
import resource
import signal
import socket
import sys
import threading
import traceback
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

import h2.config
import h2.connection
import h2.events
import h2.exceptions

QUOTA = 8 * 1024
HOST = "127.0.0.1"

PORTFILE = sys.argv[1]
STATUSFILE = sys.argv[2]

_status_lock = threading.Lock()


def status(event: dict) -> None:
    event["pid"] = os.getpid()
    line = json.dumps(event)
    with _status_lock:
        with open(STATUSFILE, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")
    print(f"[service] {line}", flush=True)


def send_all(sock: socket.socket, data: bytes) -> None:
    if data:
        sock.sendall(data)


def handle_event(event: h2.events.Event, conn: h2.connection.H2Connection,
                 sock: socket.socket) -> None:
    if isinstance(event, h2.events.RequestReceived):
        headers = dict((n, v) for n, v in event.headers)
        if event.stream_id == 5:
            late = headers.get(b"late-entry", b"")
            status({"ev": "stream5_request", "stream": 5,
                    "late_entry": late.decode("latin1", "replace")})
            conn.send_headers(5, [(b":status", b"200"), (b"content-length", b"2")],
                              end_stream=False)
            conn.send_data(5, b"ok", end_stream=True)
            status({"ev": "stream5_done", "stream": 5,
                    "late_entry": late.decode("latin1", "replace")})
        elif event.stream_id == 1 and event.stream_ended is None:
            # The main connection's in-flight normal POST: headers established,
            # request body still to come. This is the RSS baseline point.
            status({"ev": "inflight_ready", "stream": 1,
                    "headers": {k.decode("latin1"): v.decode("latin1", "replace")
                               for k, v in headers.items()}})
        else:
            # A complete request on any other stream/connection (e.g. the
            # second legal connection's GET on stream 1 with END_STREAM).
            conn.send_headers(event.stream_id, [(b":status", b"200")],
                              end_stream=True)
            status({"ev": "generic_done", "stream": event.stream_id,
                    "has_authority": b":authority" in headers})

    elif isinstance(event, h2.events.RequestHeaderListSizeExceeded):
        status({"ev": "quota_rejected", "stream": event.stream_id,
                "header_list_size": event.header_list_size,
                "limit": event.limit,
                "error_code": int(event.error_code)})

    elif isinstance(event, h2.events.DataReceived):
        if event.stream_id == 1 and event.stream_ended is not None:
            conn.send_headers(1, [(b":status", b"200"), (b"content-length", b"5")])
            conn.send_data(1, b"world", end_stream=True)
            status({"ev": "stream1_done", "stream": 1, "body": event.data.decode("latin1")})

    elif isinstance(event, h2.events.ConnectionTerminated):
        status({"ev": "peer_goaway", "error_code": int(event.error_code or 0),
                "last_stream_id": event.last_stream_id})


def serve_connection(sock: socket.socket, addr: tuple) -> None:
    conn = h2.connection.H2Connection(
        config=h2.config.H2Configuration(
            client_side=False,
            request_header_list_size_limit=QUOTA,
            header_encoding=None,
        ),
    )
    try:
        conn.initiate_connection()
        send_all(sock, conn.data_to_send())

        while True:
            try:
                chunk = sock.recv(16384)
            except OSError:
                break
            if not chunk:
                break
            try:
                events = conn.receive_data(chunk)
            except h2.exceptions.ProtocolError as exc:
                code = getattr(exc.error_code, "value", exc.error_code)
                status({"ev": "connection_error", "error": str(exc), "code": int(code)})
                try:
                    send_all(sock, conn.data_to_send())
                except OSError:
                    pass
                break
            for event in events:
                try:
                    handle_event(event, conn, sock)
                except Exception:  # noqa: BLE001 - report and keep process alive
                    status({"ev": "handler_error", "traceback": traceback.format_exc()})
            try:
                send_all(sock, conn.data_to_send())
            except OSError:
                break
    finally:
        try:
            sock.close()
        except OSError:
            pass


def main() -> int:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((HOST, 0))
    srv.listen(16)
    port = srv.getsockname()[1]
    with open(PORTFILE, "w", encoding="ascii") as fh:
        fh.write(str(port))
        fh.flush()
        os.fsync(fh.fileno())
    status({"ev": "listening", "port": port})

    def _shutdown(signum, frame):  # noqa: ARG001
        maxrss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        status({"ev": "shutdown", "maxrss_kb": maxrss})
        try:
            srv.close()
        except OSError:
            pass
        os._exit(0)

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)

    while True:
        try:
            sock, addr = srv.accept()
        except OSError:
            break
        thread = threading.Thread(
            target=serve_connection, args=(sock, addr), daemon=True,
            name=f"h2-conn-{addr[1]}",
        )
        thread.start()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
