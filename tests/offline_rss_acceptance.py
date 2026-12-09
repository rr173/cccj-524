#!/usr/bin/env python3
"""RSS/throughput acceptance test for h2.offline.

A feeder *process* generates a legal 256 MiB DATA recording on the fly and
writes it into a FIFO in <=64 KiB chunks. The analyzer process reads those
chunks, feeds an OfflineAnalyzer and consumes the diagnostic records
continuously. Only the analyzer process tree RSS is measured against the
32 MiB growth budget; the feeder is a separate process and is not counted.
"""
from __future__ import annotations

import os
import resource
import sys
import tempfile
import time
from multiprocessing import Process

sys.path.insert(0, "/workspace/.pydeps")
sys.path.insert(0, "/workspace/src")
sys.path.insert(0, "/workspace")

from h2.offline import (  # noqa: E402
    DataRecord,
    Direction,
    OfflineAnalyzer,
    WindowChangeRecord,
)
from tests._offline_helpers import (  # noqa: E402
    PREFACE,
    HpackBlocks,
    data_frame,
    headers_frame,
    settings_frame,
    window_update_frame,
)

TOTAL_DATA = 256 * 1024 * 1024
CHUNK = 64 * 1024
N_STREAMS = 8
RSS_BUDGET = 32 * 1024 * 1024


def frame_header(length: int, ftype: int, flags: int, stream_id: int) -> bytes:
    return (
        length.to_bytes(3, "big")
        + bytes((ftype, flags))
        + (stream_id & 0x7FFFFFFF).to_bytes(4, "big")
    )


def feeder(c2s_path: str, s2c_path: str) -> None:
    """Generate the recording without ever holding all of it in memory."""
    enc = HpackBlocks()
    c2s = os.open(c2s_path, os.O_WRONLY)
    s2c = os.open(s2c_path, os.O_WRONLY)

    def send(fd: int, data: bytes) -> None:
        view = memoryview(data)
        while view:
            written = os.write(fd, view[:CHUNK])
            view = view[written:]

    send(c2s, PREFACE)
    # Both sides exchange SETTINGS; server shrinks the c2s initial window so
    # some stream windows go negative during the run.
    send(c2s, settings_frame([]))
    # Eight concurrent upload streams.
    for sid in range(1, 2 * N_STREAMS, 2):
        block = enc.encode([(b":method", b"POST"), (b":path", f"/{sid}".encode())])
        send(c2s, headers_frame(sid, block))
    send(s2c, settings_frame([(4, 1024)]))

    # 256 MiB of c2s DATA, round-robin over the streams, 16 KiB per frame.
    per = TOTAL_DATA // N_STREAMS
    frame_payload = 16 * 1024
    counters = {sid: 0 for sid in range(1, 2 * N_STREAMS, 2)}
    order = list(counters)
    idx = 0
    while any(v < per for v in counters.values()):
        sid = order[idx % N_STREAMS]
        idx += 1
        if counters[sid] >= per:
            continue
        size = min(frame_payload, per - counters[sid])
        counters[sid] += size
        last = counters[sid] == per
        send(c2s, frame_header(size, 0, 1 if last else 0, sid))
        # Zero payload content is enough for window accounting; stream it.
        view = memoryview(b"\x00" * size)
        while view:
            written = os.write(c2s, view[:CHUNK])
            view = view[written:]

    # Stream- and connection-level replenishment, distinct targets.
    for sid in counters:
        send(c2s, window_update_frame(sid, 65535))
    send(c2s, window_update_frame(0, TOTAL_DATA))

    # Some s2c DATA for the bidirectional requirement (small).
    resp_enc = HpackBlocks()
    s2c_head = resp_enc.encode([(b":status", b"200")])
    send(s2c, headers_frame(1, s2c_head))
    send(s2c, data_frame(1, b"ok", end_stream=True))
    os.close(c2s)
    os.close(s2c)


def analyzer(c2s_path: str, s2c_path: str, conn_w: int) -> None:
    # Baseline: peak RSS while waiting for the first recorded byte.
    baseline_peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024
    c2s_fd = os.open(c2s_path, os.O_RDONLY)
    s2c_fd = os.open(s2c_path, os.O_RDONLY)
    analyzer = OfflineAnalyzer()
    count_data = 0
    count_s2c_data = 0
    count_bytes = 0
    count_window = 0
    start = time.monotonic()
    saw_first = False
    peak_rss = baseline_peak
    # Alternate drains so both FIFOs cannot block the feeder indefinitely.
    import selectors

    sel = selectors.DefaultSelector()
    sel.register(c2s_fd, selectors.EVENT_READ)
    sel.register(s2c_fd, selectors.EVENT_READ)
    open_fds = {c2s_fd, s2c_fd}
    while open_fds:
        for key, _ in sel.select():
            chunk = os.read(key.fileobj, CHUNK)
            if not chunk:
                sel.unregister(key.fileobj)
                open_fds.discard(key.fileobj)
                continue
            saw_first = True
            direction = (
                Direction.CLIENT_TO_SERVER
                if key.fileobj == c2s_fd
                else Direction.SERVER_TO_CLIENT
            )
            for record in analyzer.feed(direction, chunk):
                if isinstance(record, DataRecord):
                    count_data += 1
                    if direction is Direction.CLIENT_TO_SERVER:
                        count_bytes += record.length
                    else:
                        count_s2c_data += 1
                elif isinstance(record, WindowChangeRecord):
                    count_window += 1
            peak_rss = max(
                peak_rss, resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024
            )
    os.close(c2s_fd)
    os.close(s2c_fd)
    analyzer.finish()
    elapsed = time.monotonic() - start
    assert saw_first
    assert count_bytes == TOTAL_DATA, count_bytes
    assert count_s2c_data == 1
    os.write(
        conn_w,
        repr(
            {
                "baseline_peak": baseline_peak,
                "peak_rss": peak_rss,
                "growth": peak_rss - baseline_peak,
                "data_frames": count_data,
                "window_records": count_window,
                "elapsed": elapsed,
            }
        ).encode(),
    )
    os.close(conn_w)


def main() -> int:
    tmp = tempfile.mkdtemp(prefix="h2-offline-rss-")
    c2s_fifo = os.path.join(tmp, "c2s.bin")
    s2c_fifo = os.path.join(tmp, "s2c.bin")
    os.mkfifo(c2s_fifo)
    os.mkfifo(s2c_fifo)
    r, w = os.pipe()

    feed_proc = Process(target=feeder, args=(c2s_fifo, s2c_fifo), name="recording-feeder")
    feed_proc.start()
    ana_proc = Process(
        target=analyzer, args=(c2s_fifo, s2c_fifo, w), name="analyzer"
    )
    ana_proc.start()
    os.close(w)
    payload = b""
    while True:
        part = os.read(r, 1 << 20)
        if not part:
            break
        payload += part
    stats = eval(payload, {"__builtins__": {}}, {})
    ana_proc.join()
    feed_proc.join()
    os.close(r)

    print(f"baseline peak RSS : {stats['baseline_peak'] / 1024 / 1024:.2f} MiB")
    print(f"peak RSS          : {stats['peak_rss'] / 1024 / 1024:.2f} MiB")
    print(f"RSS growth        : {stats['growth'] / 1024 / 1024:.3f} MiB")
    print(f"DATA frames       : {stats['data_frames']}")
    print(f"window records    : {stats['window_records']}")
    print(f"elapsed           : {stats['elapsed']:.2f} s")
    print(f"throughput        : {256 / stats['elapsed']:.1f} MiB/s")
    print(f"feeder exit       : {feed_proc.exitcode}, analyzer exit: {ana_proc.exitcode}")

    ok = (
        ana_proc.exitcode == 0
        and feed_proc.exitcode == 0
        and stats["growth"] <= RSS_BUDGET
    )
    print("RESULT:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
