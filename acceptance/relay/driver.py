#!/usr/bin/env python3
"""
End-to-end acceptance driver for the shared-upstream h2 byte relay.

It spawns:
  * acceptance/relay/upstream_report.py (independent 64 MiB report peer), and
  * /workspace/gateway.py (the relay under test).

Then it drives three downstream connections whose stream 1 IDs collide,
stalls one client's flow window, kills another connection with malformed
HPACK, verifies the generous client finishes before the slow client resumes,
and measures the gateway process-tree RSS increment.

Run with the bundled dependencies on PYTHONPATH:
  PYTHONPATH=/workspace/src:/workspace/.pydeps \
    python3 /workspace/acceptance/relay/driver.py
"""
from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
RUN = HERE / "run"
GATEWAY = ROOT / "gateway.py"
UPSTREAM = HERE / "upstream_report.py"

sys.path.insert(0, str(ROOT / ".pydeps"))

from hpack.hpack import Decoder, Encoder  # noqa: E402
from hyperframe.frame import (  # noqa: E402
    DataFrame,
    HeadersFrame,
    RstStreamFrame,
    SettingsFrame,
    WindowUpdateFrame,
)

REPORT_SIZE = 64 * 1024 * 1024
PATTERN_SIZE = 64 * 1024
INITIAL_FLOW_WINDOW = 65535
BUDGET_KIB = 16 * 1024
CHUNK = 64 * 1024

failures: list[str] = []
checks: list[dict[str, Any]] = []
metrics: dict[str, Any] = {}


def check(condition: bool, name: str, detail: str = "") -> None:
    checks.append({"name": name, "ok": bool(condition), "detail": detail})
    print(("PASS" if condition else "FAIL"), "-", name, ("| " + detail if detail else ""), flush=True)
    if not condition:
        failures.append(f"{name} {detail}")


def pattern_for_seed(seed: int) -> bytes:
    return bytes((seed * 37 + index * 7 + (index >> 8)) & 0xFF for index in range(PATTERN_SIZE))


def small_seed(report_id: str) -> int:
    return sum(report_id.encode("ascii")) & 0xFF


# ---------------------------------------------------------------------------
# Process and RSS helpers
# ---------------------------------------------------------------------------

def proc_status(pid: int) -> tuple[int | None, int]:
    ppid: int | None = None
    rss = 0
    try:
        with open(f"/proc/{pid}/status", encoding="ascii") as handle:
            for line in handle:
                if line.startswith("PPid:"):
                    ppid = int(line.split()[1])
                elif line.startswith("VmRSS:"):
                    rss = int(line.split()[1])
    except FileNotFoundError:
        pass
    return ppid, rss


def tree_rss_kib(root_pid: int) -> int:
    info: dict[int, tuple[int | None, int]] = {}
    for name in os.listdir("/proc"):
        if name.isdigit():
            pid = int(name)
            info[pid] = proc_status(pid)
    total = 0
    stack = [root_pid]
    seen: set[int] = set()
    while stack:
        pid = stack.pop()
        if pid in seen:
            continue
        seen.add(pid)
        if pid in info:
            total += info[pid][1]
        for child, (ppid, _rss) in info.items():
            if ppid == pid and child not in seen:
                stack.append(child)
    return total


class RssSampler(threading.Thread):
    def __init__(self, root_pid: int, interval: float = 0.01) -> None:
        super().__init__(daemon=True)
        self.root_pid = root_pid
        self.interval = interval
        self.samples: list[tuple[float, int]] = []
        self._stop_event = threading.Event()

    def run(self) -> None:
        while not self._stop_event.is_set():
            self.samples.append((time.monotonic(), tree_rss_kib(self.root_pid)))
            self._stop_event.wait(self.interval)

    def stop(self) -> None:
        self._stop_event.set()
        self.join(timeout=2)

    def peak_between(self, start: float, end: float) -> int:
        return max(
            (rss for when, rss in self.samples if start - 0.05 <= when <= end + 0.05),
            default=tree_rss_kib(self.root_pid),
        )


class StatusLog:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.events: list[dict[str, Any]] = []
        self._pos = 0
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread = threading.Thread(target=self._tail, daemon=True)
        self._thread.start()

    def _tail(self) -> None:
        while not self._stop_event.is_set():
            try:
                if self.path.exists():
                    with self.path.open("rb") as handle:
                        handle.seek(self._pos)
                        chunk = handle.read()
                        self._pos = handle.tell()
                    for line in chunk.decode("utf-8", "replace").splitlines():
                        if line.strip():
                            with self._lock:
                                self.events.append(json.loads(line))
            except (OSError, json.JSONDecodeError):
                pass
            self._stop_event.wait(0.02)

    def wait_for(self, event: str, timeout: float = 30.0, **match: Any) -> dict[str, Any] | None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self._lock:
                for item in self.events:
                    if item.get("ev") == event and all(item.get(k) == v for k, v in match.items()):
                        return item
            time.sleep(0.02)
        return None

    def all(self, event: str) -> list[dict[str, Any]]:
        with self._lock:
            return [item for item in self.events if item.get("ev") == event]

    def stop(self) -> None:
        self._stop_event.set()


def wait_portfile(path: Path, proc: subprocess.Popen[bytes], timeout: float = 30.0) -> int:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists():
            try:
                return int(path.read_text(encoding="ascii").strip())
            except ValueError:
                pass
        if proc.poll() is not None:
            raise RuntimeError(f"process exited early: {proc.returncode}")
        time.sleep(0.02)
    raise TimeoutError(f"timed out waiting for {path}")


# ---------------------------------------------------------------------------
# Minimal HTTP/2 peer
# ---------------------------------------------------------------------------

def recv_exact(sock: socket.socket, size: int) -> bytes:
    buffer = bytearray()
    while len(buffer) < size:
        chunk = sock.recv(size - len(buffer))
        if not chunk:
            raise EOFError("socket closed")
        buffer.extend(chunk)
    return bytes(buffer)


def read_frame(sock: socket.socket) -> tuple[int, int, int, bytes]:
    header = recv_exact(sock, 9)
    length = int.from_bytes(header[0:3], "big")
    ftype = header[3]
    flags = header[4]
    stream_id = int.from_bytes(header[5:9], "big") & 0x7FFFFFFF
    body = recv_exact(sock, length) if length else b""
    return ftype, flags, stream_id, body


def open_client(port: int) -> socket.socket:
    sock = socket.create_connection(("127.0.0.1", port), timeout=30)
    sock.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
    settings = SettingsFrame(0)
    settings.settings = {}
    sock.sendall(settings.serialize())
    ftype, _flags, sid, _body = read_frame(sock)
    assert ftype == 0x4 and sid == 0, f"expected server SETTINGS, got type={ftype} sid={sid}"
    ack = SettingsFrame(0)
    ack.flags.add("ACK")
    sock.sendall(ack.serialize())
    sock.settimeout(None)
    return sock


def encode_get(path: str, authority: str = "127.0.0.1") -> bytes:
    encoder = Encoder()
    return encoder.encode(
        [
            (b":method", b"GET"),
            (b":path", path.encode("ascii")),
            (b":scheme", b"http"),
            (b":authority", authority.encode("ascii")),
        ],
        huffman=False,
    )


def headers_frame(stream_id: int, block: bytes, *, end_headers: bool = True, end_stream: bool = True) -> bytes:
    frame = HeadersFrame(stream_id)
    frame.data = block
    if end_headers:
        frame.flags.add("END_HEADERS")
    if end_stream:
        frame.flags.add("END_STREAM")
    return frame.serialize()


class ReportClient:
    def __init__(self, name: str, port: int, path: str, seed: int, give_credits: bool) -> None:
        self.name = name
        self.path = path
        self.seed = seed
        self.pattern = pattern_for_seed(seed)
        self.give_credits = give_credits
        self.sock = open_client(port)
        self.encoder = Encoder()
        self.decoder = Decoder()
        self.total = 0
        self.status: int | None = None
        self.headers: dict[str, str] = {}
        self.done = threading.Event()
        self.error: str | None = None
        self.goaway: tuple[int, int] | None = None
        self.reset_code: int | None = None
        self.end_seen = False
        self._thread = threading.Thread(target=self._reader, name=f"client-{name}", daemon=True)
        self._thread.start()

    def send_get(self) -> None:
        block = self.encoder.encode(
            [
                (b":method", b"GET"),
                (b":path", self.path.encode("ascii")),
                (b":scheme", b"http"),
                (b":authority", b"127.0.0.1"),
            ],
            huffman=False,
        )
        self.sock.sendall(headers_frame(1, block))

    def send_raw(self, payload: bytes) -> None:
        self.sock.sendall(payload)

    def resume_window(self, increment: int = REPORT_SIZE) -> None:
        stream_update = WindowUpdateFrame(1)
        stream_update.window_increment = increment
        connection_update = WindowUpdateFrame(0)
        connection_update.window_increment = increment
        self.sock.sendall(stream_update.serialize() + connection_update.serialize())

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass

    def wait_done(self, timeout: float = 120.0) -> bool:
        return self.done.wait(timeout)

    def _decode_headers(self, block: bytes) -> None:
        try:
            decoded = self.decoder.decode(block, raw=True)
            self.headers = {
                name.decode("latin1"): value.decode("latin1", "replace") for name, value in decoded
            }
            self.status = int(self.headers.get(":status", "0"))
        except Exception as exc:  # noqa: BLE001
            self.error = f"HPACK decode failed: {exc}"
            self.done.set()

    def _reader(self) -> None:
        header_buffer = bytearray()
        try:
            while True:
                ftype, flags, stream_id, body = read_frame(self.sock)
                if ftype == 0x1:  # HEADERS
                    if flags & 0x04:  # END_HEADERS
                        self._decode_headers(body)
                        if flags & 0x01:  # END_STREAM
                            self.end_seen = True
                            self.done.set()
                    else:
                        header_buffer = bytearray(body)
                elif ftype == 0x9:  # CONTINUATION
                    header_buffer.extend(body)
                    if flags & 0x04:
                        self._decode_headers(bytes(header_buffer))
                        header_buffer.clear()
                elif ftype == 0x0:  # DATA
                    if stream_id != 1:
                        continue
                    expected_start = self.total % PATTERN_SIZE
                    expected = (self.pattern * 2)[expected_start : expected_start + len(body)]
                    if body != expected:
                        self.error = (
                            f"content mismatch at offset {self.total}: "
                            f"got {len(body)} bytes, expected pattern slice"
                        )
                        self.done.set()
                        return
                    self.total += len(body)

                    if self.give_credits and body:
                        stream_update = WindowUpdateFrame(1)
                        stream_update.window_increment = len(body)
                        connection_update = WindowUpdateFrame(0)
                        connection_update.window_increment = len(body)
                        self.sock.sendall(stream_update.serialize() + connection_update.serialize())

                    if flags & 0x01:
                        self.end_seen = True
                        self.done.set()
                        return
                elif ftype == 0x3:  # RST_STREAM
                    self.reset_code = int.from_bytes(body, "big") if len(body) == 4 else None
                    self.error = f"RST_STREAM stream={stream_id} code={self.reset_code}"
                    self.done.set()
                    return
                elif ftype == 0x7:  # GOAWAY
                    last_stream = int.from_bytes(body[0:4], "big") & 0x7FFFFFFF
                    code = int.from_bytes(body[4:8], "big") if len(body) >= 8 else -1
                    self.goaway = (code, last_stream)
                    self.done.set()
                    return
                # SETTINGS ACK / PING / WINDOW_UPDATE / PRIORITY are ignored.
        except EOFError:
            if not self.done.is_set():
                self.error = self.error or "socket EOF before completion"
                self.done.set()
        except OSError as exc:
            if not self.done.is_set():
                self.error = f"socket error: {exc}"
                self.done.set()


def read_goaway(port: int, send_bytes: bytes, timeout: float = 15.0) -> tuple[int, int, list[tuple[int, int, int, bytes]]]:
    sock = open_client(port)
    sock.settimeout(timeout)
    sock.sendall(send_bytes)
    seen: list[tuple[int, int, int, bytes]] = []
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            frame = read_frame(sock)
        except socket.timeout:
            break
        except (EOFError, OSError):
            break
        seen.append(frame)
        if frame[0] == 0x7:
            body = frame[3]
            code = int.from_bytes(body[4:8], "big") if len(body) >= 8 else -1
            last = int.from_bytes(body[0:4], "big") & 0x7FFFFFFF
            sock.close()
            return code, last, seen
    sock.close()
    return -1, -1, seen


def malformed_hpack(kind: str) -> bytes:
    if kind == "invalid_index":
        block = b"\x80"
    elif kind == "truncated_literal":
        block = b"\x40\x0aab"
    elif kind == "bad_huffman":
        block = b"\x40\x81\xff"
    else:
        raise ValueError(kind)
    return headers_frame(7, block)


def illegal_continuation_sequence() -> bytes:
    first = HeadersFrame(7)
    first.data = b""
    # No END_HEADERS: the next frame must be CONTINUATION on stream 7.
    first_bytes = first.serialize()
    data = DataFrame(7, b"not-a-continuation")
    return first_bytes + data.serialize()


# ---------------------------------------------------------------------------
# Main scenario
# ---------------------------------------------------------------------------

def main() -> int:
    if RUN.exists():
        shutil.rmtree(RUN)
    RUN.mkdir(parents=True)

    env = os.environ.copy()
    env["PYTHONPATH"] = f"{ROOT / 'src'}:{ROOT / '.pydeps'}:{env.get('PYTHONPATH', '')}"

    upstream_log = (RUN / "upstream.log").open("wb")
    gateway_log = (RUN / "gateway.log").open("wb")
    upstream_portfile = RUN / "upstream.port"
    upstream_statusfile = RUN / "upstream.jsonl"
    gateway_portfile = RUN / "gateway.port"

    upstream_proc = subprocess.Popen(
        [sys.executable, str(UPSTREAM), "--portfile", str(upstream_portfile),
         "--status", str(upstream_statusfile), "--size", str(REPORT_SIZE)],
        stdout=upstream_log,
        stderr=subprocess.STDOUT,
        env=env,
        cwd=str(HERE),
    )
    status = StatusLog(upstream_statusfile)
    sampler: RssSampler | None = None
    gateway_proc: subprocess.Popen[bytes] | None = None

    try:
        upstream_port = wait_portfile(upstream_portfile, upstream_proc)
        check(status.wait_for("listening", timeout=10, port=upstream_port) is not None,
              "independent upstream report process is listening")

        gateway_proc = subprocess.Popen(
            [sys.executable, str(GATEWAY), "--listen-host", "127.0.0.1",
             "--listen-port", "0", "--portfile", str(gateway_portfile),
             "--upstream-host", "127.0.0.1", "--upstream-port", str(upstream_port),
             "--log-level", "WARNING"],
            stdout=gateway_log,
            stderr=subprocess.STDOUT,
            env=env,
            cwd=str(ROOT),
        )
        gateway_port = wait_portfile(gateway_portfile, gateway_proc)
        sampler = RssSampler(gateway_proc.pid)
        sampler.start()

        accepted = status.wait_for("accepted", timeout=10)
        check(accepted is not None and accepted.get("peer") == "127.0.0.1",
              "gateway opened the single upstream TCP connection")
        time.sleep(0.2)  # let initial settings/handshake settle

        # Three downstream connections, each using stream 1 for its GET.
        fast = ReportClient("fast", gateway_port, "/report/fast", 11, True)
        slow = ReportClient("slow", gateway_port, "/report/slow", 29, False)
        bad = ReportClient("bad", gateway_port, "/report/bad", 47, False)

        baseline_rss = tree_rss_kib(gateway_proc.pid)
        t_baseline = time.monotonic()
        metrics["baseline_rss_kib"] = baseline_rss
        print(f"baseline gateway tree RSS: {baseline_rss} KiB", flush=True)

        t0 = time.monotonic()
        fast.send_get()
        slow.send_get()
        bad.send_get()

        fast_req = status.wait_for("request", timeout=30, path="/report/fast")
        slow_req = status.wait_for("request", timeout=30, path="/report/slow")
        bad_req = status.wait_for("request", timeout=30, path="/report/bad")
        check(all((fast_req, slow_req, bad_req)),
              "three colliding downstream stream-1 GETs each reached upstream once",
              json.dumps({"fast": fast_req, "slow": slow_req, "bad": bad_req}, sort_keys=True))
        upstream_stream_ids = {
            "fast": fast_req["stream"] if fast_req else None,
            "slow": slow_req["stream"] if slow_req else None,
            "bad": bad_req["stream"] if bad_req else None,
        }
        metrics["upstream_stream_ids"] = upstream_stream_ids
        check(len(set(upstream_stream_ids.values())) == 3,
              "shared upstream allocated three distinct stream IDs",
              str(upstream_stream_ids))

        # Let the generous client move well into its 64 MiB report and let the
        # no-credit bad/slow clients exhaust their initial receive window.
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline and fast.total < 4 * 1024 * 1024:
            if fast.error:
                break
            time.sleep(0.02)
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline and bad.total < INITIAL_FLOW_WINDOW:
            if bad.error:
                break
            time.sleep(0.02)
        check(fast.total >= 4 * 1024 * 1024, "fast client was actively downloading before bad connection exit",
              f"fast_bytes={fast.total}")
        check(bad.total >= INITIAL_FLOW_WINDOW, "bad client exhausted its initial downstream window",
              f"bad_bytes={bad.total}")

        # The third connection now sends an undecodable HPACK block on a new
        # downstream stream.  Its existing upstream request must be canceled.
        bad.send_raw(malformed_hpack("invalid_index"))
        check(bad.wait_done(timeout=20), "bad connection received terminal GOAWAY/RST",
              f"goaway={bad.goaway} error={bad.error}")
        check(bad.goaway is not None and bad.goaway[0] == 0x09,
              "malformed HPACK connection receives GOAWAY COMPRESSION_ERROR (9)",
              str(bad.goaway))

        bad_reset = status.wait_for("reset", timeout=20, stream=upstream_stream_ids["bad"])
        check(bad_reset is not None and int(bad_reset.get("code", -1)) == 8,
              "fatal downstream HPACK error cancels only that client's upstream request",
              json.dumps(bad_reset) if bad_reset else "missing")

        # The generous client must finish all 64 MiB before the slow client is
        # allowed to send any further window credit.
        fast_finished = fast.wait_done(timeout=180)
        t_fast_done = time.monotonic()
        check(fast_finished and fast.error is None and fast.status == 200,
              "generous client received final 200 and completed its 64 MiB report",
              f"done={fast_finished} status={fast.status} total={fast.total} error={fast.error}")
        check(fast.total == REPORT_SIZE and fast.end_seen,
              "fast report length is exactly 64 MiB with END_STREAM",
              f"total={fast.total} end={fast.end_seen}")
        check(not slow.done.is_set() and slow.total <= PATTERN_SIZE,
              "slow client remained stalled with only its initial window delivered",
              f"done={slow.done.is_set()} total={slow.total} error={slow.error}")

        fast_complete = status.wait_for(
            "complete", timeout=10, stream=upstream_stream_ids["fast"], bytes=REPORT_SIZE
        )
        check(fast_complete is not None, "upstream reported fast report fully sent")

        # Recover the slow client with a large WINDOW_UPDATE.
        slow.resume_window(REPORT_SIZE)
        slow_finished = slow.wait_done(timeout=180)
        t_slow_done = time.monotonic()
        check(slow_finished and slow.error is None and slow.status == 200,
              "slow client recovered and received final 200 plus complete body",
              f"done={slow_finished} status={slow.status} total={slow.total} error={slow.error}")
        check(slow.total == REPORT_SIZE and slow.end_seen,
              "slow report is exactly 64 MiB and byte-verified without gaps/duplicates",
              f"total={slow.total} end={slow.end_seen}")
        slow_complete = status.wait_for(
            "complete", timeout=10, stream=upstream_stream_ids["slow"], bytes=REPORT_SIZE
        )
        check(slow_complete is not None, "upstream reported slow report fully sent")

        peak_rss = sampler.peak_between(t_baseline, t_slow_done)
        time.sleep(0.2)
        current_rss = tree_rss_kib(gateway_proc.pid)
        peak_rss = max(peak_rss, current_rss)
        delta_kib = peak_rss - baseline_rss
        metrics.update({
            "baseline_rss_kib": baseline_rss,
            "peak_rss_kib": peak_rss,
            "rss_delta_kib": delta_kib,
            "rss_delta_mib": round(delta_kib / 1024, 3),
            "fast_seconds": round(t_fast_done - t0, 3),
            "slow_phase_seconds": round(t_slow_done - t_fast_done, 3),
        })
        check(delta_kib <= BUDGET_KIB,
              "gateway process-tree RSS peak increment stayed within 16 MiB",
              f"delta={delta_kib} KiB ({delta_kib / 1024:.2f} MiB)")
        check(gateway_proc.poll() is None, "gateway process survived the parallel/error scenario")

        # A new normal request after the bad connection must use the same
        # original upstream connection.
        after = ReportClient("after", gateway_port, "/small/after", small_seed("after"), True)
        after.send_get()
        check(after.wait_done(timeout=30) and after.error is None and after.status == 200,
              "new normal request after bad connection completes on shared upstream",
              f"status={after.status} total={after.total} error={after.error}")
        after_req = status.wait_for("request", timeout=10, path="/small/after")
        check(after_req is not None, "post-error request reached upstream")

        # Explicit client RST on one stream cancels exactly its upstream stream;
        # a concurrent small request on another downstream connection completes.
        reset_client = ReportClient("reset", gateway_port, "/report/reset", 71, False)
        reset_client.send_get()
        reset_req = status.wait_for("request", timeout=20, path="/report/reset")
        assert reset_req is not None
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline and reset_client.total < INITIAL_FLOW_WINDOW:
            time.sleep(0.02)
        rst = RstStreamFrame(1)
        rst.error_code = 0x8
        reset_client.send_raw(rst.serialize())
        reset_up = status.wait_for("reset", timeout=20, stream=reset_req["stream"])
        check(reset_up is not None and int(reset_up.get("code", -1)) == 8,
              "downstream RST_STREAM cancels the matching upstream request only",
              json.dumps(reset_up) if reset_up else "missing")

        watch = ReportClient("watch", gateway_port, "/small/watch", small_seed("watch"), True)
        watch.send_get()
        check(watch.wait_done(timeout=30) and watch.error is None and watch.total == 1024,
              "another client/stream continues normally after a targeted reset",
              f"status={watch.status} total={watch.total} error={watch.error}")
        watch_complete = status.wait_for("complete", timeout=10, report="watch")
        check(watch_complete is not None, "watched upstream report completed")
        reset_client.close()
        fast.close()
        slow.close()
        bad.close()
        after.close()
        watch.close()

        # Protocol-specific GOAWAY codes for fragmented/header decoding errors.
        code, _last, frames = read_goaway(gateway_port, illegal_continuation_sequence())
        check(code == 0x01,
              "illegal header-fragment ordering -> GOAWAY PROTOCOL_ERROR (1)",
              f"code={code} frames={[(f[0], f[2]) for f in frames]}")

        for kind in ("invalid_index", "truncated_literal", "bad_huffman"):
            code, _last, frames = read_goaway(gateway_port, malformed_hpack(kind))
            check(code == 0x09,
                  f"undecodable HPACK {kind} -> GOAWAY COMPRESSION_ERROR (9)",
                  f"code={code} frames={[(f[0], f[2]) for f in frames]}")

        final_client = ReportClient("final", gateway_port, "/small/final", small_seed("final"), True)
        final_client.send_get()
        check(final_client.wait_done(timeout=30) and final_client.error is None,
              "gateway still serves a normal GET after all protocol errors",
              f"status={final_client.status} total={final_client.total} error={final_client.error}")
        final_client.close()

        accepted_connections = status.all("accepted")
        check(len(accepted_connections) == 1,
              "the gateway used exactly one upstream TCP connection for every request",
              json.dumps(accepted_connections))

    finally:
        if sampler is not None:
            sampler.stop()
        status.stop()
        if gateway_proc is not None and gateway_proc.poll() is None:
            gateway_proc.terminate()
            try:
                gateway_proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                gateway_proc.kill()
                gateway_proc.wait(timeout=5)
        if upstream_proc.poll() is None:
            upstream_proc.terminate()
            try:
                upstream_proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                upstream_proc.kill()
                upstream_proc.wait(timeout=5)
        upstream_log.close()
        gateway_log.close()

    result = {"ok": not failures, "checks": checks, "metrics": metrics, "failures": failures}
    (HERE / "result.json").write_text(json.dumps(result, indent=2, sort_keys=True), encoding="utf-8")
    print("\n=== METRICS ===")
    print(json.dumps(metrics, indent=2, sort_keys=True))
    if failures:
        print("\nFAILURES:")
        for item in failures:
            print(" -", item)
        print("\n--- gateway log tail ---")
        try:
            print((RUN / "gateway.log").read_text(errors="replace")[-12000:])
        except OSError:
            pass
        print("\n--- upstream status tail ---")
        try:
            print((RUN / "upstream.jsonl").read_text(errors="replace")[-12000:])
        except OSError:
            pass
        return 1

    print("\nALL RELAY ACCEPTANCE CHECKS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
