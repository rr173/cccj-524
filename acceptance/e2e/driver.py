#!/usr/bin/env python3
"""
Independent peer process + RSS acceptance driver for the h2 quota feature.

It spawns the service process (service.py, running the modified h2 from
/workspace/src), acts as the HTTP/2 peer, drives the exact acceptance
scenario from the task, samples the RSS of the service process tree, and
checks every protocol and memory criterion.

The peer process itself is deliberately not included in the RSS budget.

Run: /workspace/.venv/bin/python /tmp/h2-accept/e2e/driver.py
Writes result.json next to this script and exits non-zero on failure.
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

from hpack.hpack import Encoder
from hyperframe.frame import (
    ContinuationFrame,
    DataFrame,
    HeadersFrame,
    SettingsFrame,
)

HERE = Path(__file__).resolve().parent
WORKDIR = HERE / "run"
VENV_PY = sys.executable
SERVICE_PY = HERE / "service.py"

QUOTA = 8 * 1024
BUDGET_KIB = 24 * 1024  # 24 MiB
N_REPEATS = 720_000

results: dict = {"checks": [], "metrics": {}}
failures: list[str] = []


def check(cond: bool, name: str, detail: str = "") -> None:
    results["checks"].append({"name": name, "ok": bool(cond), "detail": detail})
    print(("PASS" if cond else "FAIL"), "-", name, ("| " + detail if detail else ""),
          flush=True)
    if not cond:
        failures.append(f"{name} {detail}")


# ---------------------------------------------------------------------------
# RSS sampling of the service process tree
# ---------------------------------------------------------------------------

def proc_status(pid: int) -> tuple[int | None, int]:
    ppid = None
    rss = 0
    try:
        with open(f"/proc/{pid}/status", encoding="ascii") as fh:
            for line in fh:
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
        if not name.isdigit():
            continue
        pid = int(name)
        ppid, rss = proc_status(pid)
        info[pid] = (ppid, rss)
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

    def peak_between(self, t0: float, t1: float) -> int:
        return max((rss for t, rss in self.samples if t0 - 0.05 <= t <= t1 + 0.05),
                   default=tree_rss_kib(self.root_pid))


# ---------------------------------------------------------------------------
# Status file tailing
# ---------------------------------------------------------------------------

class StatusLog:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.events: list[dict] = []
        self._pos = 0
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._tail, daemon=True)
        self._thread.start()

    def _tail(self) -> None:
        while not self._stop.is_set():
            try:
                if self.path.exists():
                    with open(self.path, encoding="utf-8") as fh:
                        fh.seek(self._pos)
                        chunk = fh.read()
                        self._pos = fh.tell()
                    for line in chunk.splitlines():
                        line = line.strip()
                        if line:
                            with self._lock:
                                self.events.append(json.loads(line))
            except (OSError, json.JSONDecodeError):
                pass
            self._stop.wait(0.02)

    def wait_for(self, ev: str, timeout: float = 15.0, **match) -> dict | None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self._lock:
                for event in self.events:
                    if event.get("ev") == ev and all(
                            event.get(k) == v for k, v in match.items()):
                        return event
            time.sleep(0.02)
        return None

    def wait_for_new(self, ev: str, start_index: int, timeout: float = 15.0) -> dict | None:
        """Wait for an ``ev`` event appended at/after ``start_index``."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self._lock:
                for event in self.events[start_index:]:
                    if event.get("ev") == ev:
                        return event
            time.sleep(0.02)
        return None

    def __len__(self) -> int:
        with self._lock:
            return len(self.events)

    def stop(self) -> None:
        self._stop.set()


# ---------------------------------------------------------------------------
# Minimal HTTP/2 frame peer
# ---------------------------------------------------------------------------

def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("socket closed")
        buf.extend(chunk)
    return bytes(buf)


def read_frame(sock: socket.socket) -> tuple[int, int, int, bytes]:
    """Return (type, flags, stream_id, body)."""
    header = recv_exact(sock, 9)
    length = int.from_bytes(header[0:3], "big")
    ftype = header[3]
    flags = header[4]
    stream_id = int.from_bytes(header[5:9], "big") & 0x7FFFFFFF
    body = recv_exact(sock, length) if length else b""
    return ftype, flags, stream_id, body


def open_connection(port: int) -> socket.socket:
    sock = socket.create_connection((HOST, port), timeout=15)
    sock.settimeout(15)
    sock.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
    settings = SettingsFrame(0)
    settings.settings = {}
    sock.sendall(settings.serialize())
    ftype, _flags, sid, _body = read_frame(sock)  # server SETTINGS
    assert ftype == 0x4 and sid == 0, f"expected server SETTINGS, got type {ftype}"
    ack = SettingsFrame(0)
    ack.flags.add("ACK")
    sock.sendall(ack.serialize())
    return sock


def drain_until(sock: socket.socket, predicate, deadline_s: float = 15.0):
    """Read frames until predicate(frame) is true; return (matched, frames)."""
    deadline = time.monotonic() + deadline_s
    seen: list[tuple] = []
    while time.monotonic() < deadline:
        remaining = deadline - time.monotonic()
        sock.settimeout(max(0.05, remaining))
        try:
            frame = read_frame(sock)
        except socket.timeout:
            continue
        except (EOFError, OSError):
            break
        seen.append(frame)
        if predicate(frame):
            return frame, seen
    return None, seen


def header_frames(stream_id: int, block: bytes, max_payload: int = 16384) -> bytes:
    chunks = [block[i:i + max_payload] for i in range(0, len(block), max_payload)]
    assert len(chunks) <= 64, f"{len(chunks)} header frames exceeds 64"
    out = bytearray()
    first = HeadersFrame(stream_id)
    first.data = chunks[0]
    if len(chunks) == 1:
        first.flags.add("END_HEADERS")
    out.extend(first.serialize())
    for index, chunk in enumerate(chunks[1:], start=1):
        cont = ContinuationFrame(stream_id)
        cont.data = chunk
        if index == len(chunks) - 1:
            cont.flags.add("END_HEADERS")
        out.extend(cont.serialize())
    return bytes(out)


def build_giant_block(enc: Encoder) -> bytes:
    big_insert = enc.encode([(b"x-huge", b"A" * 700)], huffman=False)
    trailing = enc.encode([(b"late-entry", b"good")], huffman=False)
    return big_insert + b"\xbe" * N_REPEATS + trailing


def build_malformed_block(kind: str) -> bytes:
    enc = Encoder()
    prefix = enc.encode([(b"x-huge", b"A" * 700)], huffman=False)
    cross = b"\xbe" * 20
    bad = {
        "invalid_index": b"\x80",
        "truncated_literal": b"\x40\x0aab",
        "bad_huffman": b"\x40\x81\xff",
    }[kind]
    return prefix + cross + bad


HOST = "127.0.0.1"


def main() -> int:
    if WORKDIR.exists():
        shutil.rmtree(WORKDIR)
    WORKDIR.mkdir(parents=True)
    portfile = WORKDIR / "port"
    statusfile = WORKDIR / "status.jsonl"
    service_log = open(WORKDIR / "service.log", "wb")

    proc = subprocess.Popen(
        [VENV_PY, str(SERVICE_PY), str(portfile), str(statusfile)],
        stdout=service_log,
        stderr=subprocess.STDOUT,
        cwd=str(HERE),
    )
    status = StatusLog(statusfile)
    sampler = RssSampler(proc.pid)
    sampler.start()

    try:
        # Wait for the listening port.
        port = None
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            if portfile.exists():
                try:
                    port = int(portfile.read_text().strip())
                    break
                except ValueError:
                    pass
            if proc.poll() is not None:
                raise RuntimeError(f"service exited early: {proc.returncode}")
            time.sleep(0.02)
        assert port is not None, "service did not open a port"
        results["metrics"]["port"] = port
        print(f"service pid={proc.pid} port={port}", flush=True)

        # ---- Connection 1: handshake + in-flight normal stream 1 ----------
        sock = open_connection(port)
        peer_enc = Encoder()
        s1_block = peer_enc.encode(
            [(b":method", b"POST"), (b":path", b"/upload"),
             (b":scheme", b"http"), (b":authority", b"127.0.0.1"),
             (b"content-length", b"5")],
            huffman=False,
        )
        s1_headers = HeadersFrame(1)
        s1_headers.data = s1_block
        s1_headers.flags.add("END_HEADERS")  # headers complete; body follows
        sock.sendall(s1_headers.serialize())

        inflight = status.wait_for("inflight_ready", timeout=15, stream=1)
        check(inflight is not None, "in-flight stream 1 established (baseline point)")
        t_baseline = time.monotonic()
        baseline_rss = tree_rss_kib(proc.pid)
        results["metrics"]["baseline_rss_kib"] = baseline_rss
        print(f"baseline service-tree RSS: {baseline_rss} KiB", flush=True)

        # ---- The giant over-quota request on stream 3 ---------------------
        giant = build_giant_block(peer_enc)
        results["metrics"]["giant_block_bytes"] = len(giant)
        check(len(giant) <= 768 * 1024, "representative block <= 768 KiB compressed",
              f"{len(giant)} bytes")
        attack = header_frames(3, giant)
        t_attack_start = time.monotonic()
        sock.sendall(attack)

        def rst3_predicate(frame):
            ftype, flags, sid, body = frame
            return ftype == 0x3 and sid == 3

        rst_frame, frames_after = drain_until(sock, rst3_predicate, deadline_s=40)
        t_reject = time.monotonic()
        check(rst_frame is not None, "received RST_STREAM for rejected stream 3")
        if rst_frame is not None:
            _ft, _fl, sid, body = rst_frame
            code = int.from_bytes(body, "big")
            check(code == 0x0B, "RST_STREAM(3) uses ENHANCE_YOUR_CALM (0x0b)", f"code={code}")
        goaway_frames = [f for f in frames_after if f[0] == 0x7]
        check(not goaway_frames, "no GOAWAY on the rejected connection",
              f"{len(goaway_frames)} goaway frames")

        rejected = status.wait_for("quota_rejected", timeout=10, stream=3)
        check(rejected is not None and rejected["limit"] == QUOTA
              and rejected["header_list_size"] == 531_360_784,
              "service recorded explicit quota rejection with stream id and size",
              json.dumps(rejected) if rejected else "missing")
        results["metrics"]["reject_wall_s"] = round(t_reject - t_attack_start, 3)

        # ---- Stream 1 continues: body + response --------------------------
        body_frame = DataFrame(1)
        body_frame.data = b"hello"
        body_frame.flags.add("END_STREAM")
        sock.sendall(body_frame.serialize())

        def s1_end_predicate(frame):
            ftype, flags, sid, body = frame
            return ftype == 0x0 and sid == 1 and bool(flags & 0x01)

        s1_end, _ = drain_until(sock, s1_end_predicate, deadline_s=15)
        check(s1_end is not None, "stream 1 body completed and response END_STREAM received")
        s1_done = status.wait_for("stream1_done", timeout=10, stream=1)
        check(s1_done is not None and s1_done.get("body") == "hello",
              "service processed stream 1 request body and responded")

        # ---- Stream 5 references the post-overflow dynamic entry ----------
        follow = peer_enc.encode(
            [(b":method", b"GET"), (b":path", b"/ok"), (b":scheme", b"http"),
             (b":authority", b"127.0.0.1"), (b"late-entry", b"good")],
            huffman=False,
        )
        s5 = HeadersFrame(5)
        s5.data = follow
        s5.flags.add("END_HEADERS")
        s5.flags.add("END_STREAM")
        sock.sendall(s5.serialize())

        def s5_resp_predicate(frame):
            ftype, flags, sid, body = frame
            return ftype == 0x1 and sid == 5 and bool(flags & 0x04)

        s5_resp, _ = drain_until(sock, s5_resp_predicate, deadline_s=15)
        check(s5_resp is not None, "stream 5 received response HEADERS")
        s5_done = status.wait_for("stream5_done", timeout=10, stream=5)
        check(s5_done is not None and s5_done.get("late_entry") == "good",
              "stream 5 referenced the HPACK entry added after quota crossing",
              json.dumps(s5_done) if s5_done else "missing")
        t_window_end = time.monotonic()

        # ---- RSS budget over the specified window -------------------------
        peak_rss = sampler.peak_between(t_baseline, t_window_end)
        # Take a couple of direct readings too.
        time.sleep(0.2)
        current_rss = tree_rss_kib(proc.pid)
        peak_rss = max(peak_rss, current_rss)
        delta_kib = peak_rss - baseline_rss
        results["metrics"].update({
            "baseline_rss_kib": baseline_rss,
            "peak_rss_kib_in_window": peak_rss,
            "rss_delta_kib": delta_kib,
            "rss_delta_mib": round(delta_kib / 1024, 2),
            "budget_kib": BUDGET_KIB,
        })
        check(delta_kib <= BUDGET_KIB,
              "service process-tree RSS peak increment within 24 MiB",
              f"delta={delta_kib} KiB ({delta_kib/1024:.2f} MiB), budget=24576 KiB")
        check(proc.poll() is None, "service process still alive after scenario")

        # Drain/close connection 1 gracefully.
        try:
            sock.close()
        except OSError:
            pass

        # ---- Second legal connection in the same service process ----------
        sock2 = open_connection(port)
        enc2 = Encoder()
        block2 = enc2.encode(
            [(b":method", b"GET"), (b":path", b"/second"),
             (b":scheme", b"http"), (b":authority", b"127.0.0.1")],
            huffman=False,
        )
        req2 = HeadersFrame(1)
        req2.data = block2
        req2.flags.add("END_HEADERS")
        req2.flags.add("END_STREAM")
        sock2.sendall(req2.serialize())

        def conn2_predicate(frame):
            ftype, flags, sid, body = frame
            return ftype == 0x1 and sid == 1 and bool(flags & 0x04)

        resp2, _ = drain_until(sock2, conn2_predicate, deadline_s=15)
        check(resp2 is not None, "second connection received a legal response")
        generic = status.wait_for("generic_done", timeout=10, stream=1)
        check(generic is not None, "service logged completion on second connection")
        sock2.close()

        # ---- Malformed HPACK after quota crossing -> connection errors -----
        for kind in ("invalid_index", "truncated_literal", "bad_huffman"):
            status_index = len(status)
            msock = open_connection(port)
            mblock = build_malformed_block(kind)
            mreq = HeadersFrame(7)
            mreq.data = mblock
            mreq.flags.add("END_HEADERS")
            msock.sendall(mreq.serialize())

            def goaway_predicate(frame):
                return frame[0] == 0x7

            ga, frames = drain_until(msock, goaway_predicate, deadline_s=15)
            ok = False
            code = None
            if ga is not None:
                body = ga[3]
                code = int.from_bytes(body[4:8], "big") if len(body) >= 8 else None
                ok = code == 0x09
            check(ok, f"malformed-after-overflow '{kind}' -> GOAWAY COMPRESSION_ERROR",
                  f"goaway_code={code}")
            err = status.wait_for_new("connection_error", status_index, timeout=5)
            check(err is not None and "Error decoding header block" in err.get("error", ""),
                  f"'{kind}' compression error explicitly reported",
                  err.get("error", "") if err else "missing")
            msock.close()

        # ---- Process still serves a legal connection after all errors -----
        sock3 = open_connection(port)
        enc3 = Encoder()
        block3 = enc3.encode(
            [(b":method", b"GET"), (b":path", b"/after-errors"),
             (b":scheme", b"http"), (b":authority", b"127.0.0.1")],
            huffman=False,
        )
        req3 = HeadersFrame(1)
        req3.data = block3
        req3.flags.add("END_HEADERS")
        req3.flags.add("END_STREAM")
        sock3.sendall(req3.serialize())
        resp3, _ = drain_until(sock3, conn2_predicate, deadline_s=15)
        check(resp3 is not None, "service still accepts a legal connection after errors")
        sock3.close()

    finally:
        sampler.stop()
        status.stop()
        # Give the service a moment to write its shutdown RSS report.
        proc.terminate()
        try:
            proc.wait(timeout=8)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
        service_log.close()

    # Collect service-reported peak RSS.
    try:
        for line in (statusfile).read_text(encoding="utf-8").splitlines():
            ev = json.loads(line)
            if ev.get("ev") == "shutdown":
                results["metrics"]["service_self_maxrss_kib"] = ev.get("maxrss_kb")
    except OSError:
        pass

    results["ok"] = not failures
    (HERE / "result.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    print("\n=== SUMMARY ===")
    print(json.dumps(results["metrics"], indent=2))
    if failures:
        print(f"\n{len(failures)} FAILURE(S):")
        for f in failures:
            print(" -", f)
        print("\n--- service log tail ---")
        log = (WORKDIR / "service.log").read_text(errors="replace")
        print("\n".join(log.splitlines()[-40:]))
        return 1
    print("\nALL E2E ACCEPTANCE CHECKS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
