"""
In-process acceptance check for the per-connection request header quota.

Builds the exact representative scenario from the task:
  * quota 8 KiB on a server H2Connection (protocol defaults otherwise);
  * one in-flight normal stream (stream 1);
  * a rejected block on stream 3: a 700-byte-value dynamic entry, 720000
    indexed repetitions (0xBE -> dynamic index 62), then a trailing dynamic
    entry added AFTER the quota crossing;
  * all bytes handed to receive_data in <=16 KiB chunks split at seeded
    arbitrary byte boundaries;
  * stream 1 body/response continues;
  * a later stream 5 references the trailing table entry from the rejected
    block;
  * malformed-after-overflow cases are reported as compression errors and
    tear down the connection.

Run with the project venv:  /workspace/.venv/bin/python /tmp/h2-accept/inproc_check.py
"""
from __future__ import annotations

import os
import random
import resource
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import h2.config
import h2.connection
import h2.errors
import h2.events
import h2.exceptions
from hpack.hpack import Encoder
from hyperframe.frame import (
    ContinuationFrame,
    DataFrame,
    Frame,
    GoAwayFrame,
    HeadersFrame,
    RstStreamFrame,
    SettingsFrame,
)

QUOTA = 8 * 1024
N_REPEATS = 720_000
BIG_VALUE = b"A" * 700


def rss_kib() -> int:
    for line in open(f"/proc/{os.getpid()}/status", encoding="ascii"):
        if line.startswith("VmRSS:"):
            return int(line.split()[1])
    raise RuntimeError("VmRSS not found")


def parse_frames(blob: bytes) -> list[Frame]:
    """Parse a concatenation of HTTP/2 frames."""
    out: list[Frame] = []
    pos = 0
    while pos < len(blob):
        f, length = Frame.parse_frame_header(memoryview(blob[pos:pos + 9]))
        f.parse_body(memoryview(blob[pos + 9:pos + 9 + length]))
        pos += 9 + length
        out.append(f)
    return out


def build_giant_block() -> bytes:
    """
    Construct the representative rejected header block.

    Layout (all HPACK-valid):
      1. literal with incremental indexing of (b'x-huge', 700 A's) ->
         becomes dynamic index 62; every following 0xBE references it.
      2. 720000 copies of 0xBE (indexed representation of index 62).
      3. literal with incremental indexing of (b'late-entry', b'good')
         -> becomes the newest dynamic entry at index 62 (the big entry
         shifts to 63). This happens long after the 8 KiB quota is crossed.
    """
    enc = Encoder()
    first = enc.encode([(b"x-huge", BIG_VALUE)], huffman=False)
    assert first[0] == 0x40
    refs = b"\xbe" * N_REPEATS
    tail = enc.encode([(b"late-entry", b"good")], huffman=False)
    assert tail[0] == 0x40
    block = first + refs + tail
    assert len(block) <= 768 * 1024, len(block)
    return block


def frameize_header_block(stream_id: int, block: bytes, chunk: int = 16384) -> bytes:
    """Split a header block into HEADERS + CONTINUATION frames (<=64 frames)."""
    pieces = [block[i:i + chunk] for i in range(0, len(block), chunk)]
    assert len(pieces) <= 64, len(pieces)
    frames: list[Frame] = []
    hf = HeadersFrame(stream_id)
    hf.data = pieces[0]
    if len(pieces) == 1:
        hf.flags.add("END_HEADERS")
    frames.append(hf)
    for idx, piece in enumerate(pieces[1:], start=1):
        cf = ContinuationFrame(stream_id)
        cf.data = piece
        if idx == len(pieces) - 1:
            cf.flags.add("END_HEADERS")
        frames.append(cf)
    return b"".join(f.serialize() for f in frames)


def chunked_feed(conn: h2.connection.H2Connection, blob: bytes, seed: int) -> list:
    """Feed blob to conn.receive_data in random <=16 KiB slices."""
    rng = random.Random(seed)
    events: list = []
    pos = 0
    calls = 0
    while pos < len(blob):
        size = rng.randint(1, 16384)
        chunk = blob[pos:pos + size]
        events.extend(conn.receive_data(chunk))
        pos += len(chunk)
        calls += 1
    return events, calls


def normal_stream1_request() -> bytes:
    enc = Encoder()
    headers = [
        (b":method", b"POST"),
        (b":path", b"/upload"),
        (b":authority", b"127.0.0.1"),
        (b":scheme", b"http"),
        (b"content-length", b"5"),
    ]
    f = HeadersFrame(1)
    f.data = enc.encode(headers)
    f.flags.add("END_HEADERS")  # headers only; body follows as DATA
    # END_HEADERS alone; do NOT set END_STREAM (we want an in-flight stream).
    f.flags.discard("END_STREAM")
    return f.serialize()


def stream5_request_referencing_trailing_entry() -> bytes:
    # Pure indexed representations against the decoder table state left by
    # stream 1 + the rejected block (verified):
    #   static 2  = :method GET
    #   static 4  = :path /
    #   static 6  = :scheme http
    #   dynamic 65 = :authority 127.0.0.1 (added by stream 1)
    #   dynamic 62 = late-entry: good (added LAST in the rejected block,
    #                 after the quota crossing; newest entry -> index 62)
    block = b"".join([
        b"\x82",            # :method GET (static 2)
        b"\x84",            # :path / (static 4)
        b"\x86",            # :scheme http (static 6)
        b"\xc1",            # indexed dynamic 65 -> :authority 127.0.0.1
        b"\xbe",            # indexed dynamic 62 -> late-entry: good
    ])
    f = HeadersFrame(5)
    f.data = block
    f.flags.add("END_HEADERS")
    f.flags.add("END_STREAM")
    return f.serialize()


def client_settings() -> bytes:
    f = SettingsFrame(0)
    f.settings = {}
    return f.serialize()


def main() -> int:
    failures: list[str] = []

    def check(cond: bool, msg: str) -> None:
        print(("PASS" if cond else "FAIL"), "-", msg)
        if not cond:
            failures.append(msg)

    giant = build_giant_block()
    print(f"giant block: {len(giant)} bytes ({len(giant)/1024:.1f} KiB), "
          f"frames needed at 16KiB: {(len(giant)+16383)//16384}")

    config = h2.config.H2Configuration(
        client_side=False,
        request_header_list_size_limit=QUOTA,
    )
    conn = h2.connection.H2Connection(config=config)
    conn.initiate_connection()  # queue server SETTINGS
    conn.clear_outbound_data_buffer()

    # Handshake-ish input: client preamble + client SETTINGS.
    conn.receive_data(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
    conn.receive_data(client_settings())
    conn.clear_outbound_data_buffer()

    # In-flight normal stream 1: headers established, waiting for body.
    s1_blob = normal_stream1_request()
    ev1 = conn.receive_data(s1_blob)
    req1 = [e for e in ev1 if isinstance(e, h2.events.RequestReceived)]
    check(len(req1) == 1 and req1[0].stream_id == 1, "stream 1 RequestReceived delivered")
    baseline_rss = rss_kib()
    print(f"baseline VmRSS after in-flight stream 1: {baseline_rss} KiB")

    # The rejected giant request on stream 3, fed in arbitrary <=16KiB slices.
    attack_blob = frameize_header_block(3, giant)
    print(f"attack wire blob: {len(attack_blob)} bytes")
    before_maxrss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    events, calls = chunked_feed(conn, attack_blob, seed=20261209)
    after_maxrss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    print(f"fed in {calls} receive_data calls; ru_maxrss before={before_maxrss} "
          f"after={after_maxrss} KiB (delta {after_maxrss - before_maxrss} KiB)")

    quota_events = [e for e in events
                    if isinstance(e, h2.events.RequestHeaderListSizeExceeded)]
    check(len(quota_events) == 1, f"exactly one quota event (got {len(quota_events)})")
    if quota_events:
        qe = quota_events[0]
        check(qe.stream_id == 3, f"quota event carries stream id 3 (got {qe.stream_id})")
        check(qe.limit == QUOTA, f"quota event limit=8192 (got {qe.limit})")
        check(qe.header_list_size > QUOTA and qe.header_list_size > 500_000_000,
              f"measured full list size is huge ({qe.header_list_size})")
        check(qe.error_code == h2.errors.ErrorCodes.ENHANCE_YOUR_CALM,
              f"reset error code ENHANCE_YOUR_CALM (got {qe.error_code})")
        print("quota reason:", qe.reason)

    check(not any(isinstance(e, h2.events.RequestReceived) and e.stream_id == 3
                  for e in events),
          "no RequestReceived delivered for rejected stream 3")
    check(not any(isinstance(e, h2.events.DataReceived) and e.stream_id == 3
                  for e in events),
          "no DataReceived delivered for rejected stream 3")

    out = conn.data_to_send()
    out_frames = parse_frames(out)
    rst3 = [f for f in out_frames if isinstance(f, RstStreamFrame) and f.stream_id == 3]
    check(len(rst3) == 1, f"exactly one RST_STREAM for stream 3 (got {len(rst3)})")
    if rst3:
        check(rst3[0].error_code == h2.errors.ErrorCodes.ENHANCE_YOUR_CALM,
              f"RST_STREAM(3) code ENHANCE_YOUR_CALM (got {rst3[0].error_code})")
    check(not any(isinstance(f, GoAwayFrame) for f in out_frames),
          "no GOAWAY: connection survives the quota rejection")
    print("outbound frames after rejection:",
          [(type(f).__name__, getattr(f, 'stream_id', 0),
            getattr(f, 'error_code', None)) for f in out_frames])
    conn.clear_outbound_data_buffer()

    # Stream 1 continues: deliver its body + END_STREAM.
    d = DataFrame(1)
    d.data = b"hello"
    d.flags.add("END_STREAM")
    ev_body = conn.receive_data(d.serialize())
    data1 = [e for e in ev_body if isinstance(e, h2.events.DataReceived)]
    end1 = [e for e in ev_body if isinstance(e, h2.events.StreamEnded)]
    check(len(data1) == 1 and data1[0].data == b"hello", "stream 1 body delivered")
    check(len(end1) == 1 and end1[0].stream_id == 1, "stream 1 END_STREAM delivered")

    # Server (gateway) answers stream 1.
    conn.send_headers(1, [(":status", "200"), ("content-type", "text/plain")])
    conn.send_data(1, b"world", end_stream=True)
    conn.data_to_send()  # flush into buffer

    # Subsequent normal request on stream 5 referencing the table entry that
    # was added AFTER the quota crossing in the rejected block.
    ev5 = conn.receive_data(stream5_request_referencing_trailing_entry())
    req5 = [e for e in ev5 if isinstance(e, h2.events.RequestReceived)]
    check(len(req5) == 1 and req5[0].stream_id == 5,
          "stream 5 RequestReceived after rejection")
    if req5:
        hdrs = dict((n, v) for n, v in req5[0].headers)
        print("stream 5 headers:", req5[0].headers)
        check(hdrs.get(b"late-entry") == b"good",
              "stream 5 references trailing dynamic entry from rejected block")
    conn.send_headers(5, [(":status", "200")], end_stream=True)
    out2 = conn.data_to_send()
    out2_frames = parse_frames(out2)
    check(not any(isinstance(f, GoAwayFrame) for f in out2_frames),
          "still no GOAWAY after streams 1 and 5 complete")
    rst_any = [f for f in out2_frames if isinstance(f, RstStreamFrame)]
    check(all(f.stream_id == 3 for f in rst_any), "only stream 3 was reset")

    final_rss = rss_kib()
    print(f"final VmRSS: {final_rss} KiB (baseline {baseline_rss}, "
          f"delta {final_rss - baseline_rss} KiB)")

    # ---- Malformed HPACK after quota crossing must be a connection error ----
    malformed_cases = {
        "invalid_index": build_malformed_block("invalid_index"),
        "truncated_literal": build_malformed_block("truncated_literal"),
        "bad_huffman": build_malformed_block("bad_huffman"),
    }
    for name, block in malformed_cases.items():
        c = h2.connection.H2Connection(
            config=h2.config.H2Configuration(
                client_side=False,
                request_header_list_size_limit=QUOTA,
            ),
        )
        c.receive_data(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
        c.receive_data(client_settings())
        c.clear_outbound_data_buffer()
        blob = frameize_header_block(7, block)
        raised = None
        try:
            chunked_feed(c, blob, seed=1)
        except h2.exceptions.HeaderCompressionError as e:
            raised = e
            print(f"[{name}] HeaderCompressionError: {e}")
        except h2.exceptions.ProtocolError as e:
            raised = e
            print(f"[{name}] ProtocolError({e.error_code}): {e}")
        check(isinstance(raised, h2.exceptions.HeaderCompressionError),
              f"{name}: reported as HeaderCompressionError")
        goaway = [f for f in parse_frames(c.data_to_send()) if isinstance(f, GoAwayFrame)]
        check(len(goaway) == 1 and goaway[0].error_code == h2.errors.ErrorCodes.COMPRESSION_ERROR,
              f"{name}: GOAWAY COMPRESSION_ERROR queued (got {[(f.error_code) for f in goaway]})")

    # ---- Feature disabled: legacy behaviour unchanged ----
    c_off = h2.connection.H2Connection(config=h2.config.H2Configuration(client_side=False))
    c_off.receive_data(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
    c_off.clear_outbound_data_buffer()
    bomb = HeadersFrame(9)
    bomb.data = b"\xbe" * (2**14)  # references index 62; table empty -> invalid index!
    # Need a prior block to install the 4063-byte entry at index 62, like the
    # upstream hpack bomb test.
    from h2.utilities import utf8_encode_headers
    fac_enc = Encoder()
    setup = HeadersFrame(1)
    setup.data = fac_enc.encode(
        [(b":authority", b"example.com"), (b":path", b"/"),
         (b":scheme", b"https"), (b":method", b"GET"),
         (b"a", b"a" * 4063)],
    )
    setup.flags.add("END_HEADERS")
    c_off.receive_data(setup.serialize())
    c_off.clear_outbound_data_buffer()
    bomb = HeadersFrame(3)
    bomb.data = b"\xbe" * (2**14)
    bomb.flags.add("END_HEADERS")
    raised_off = None
    try:
        c_off.receive_data(bomb.serialize())
    except h2.exceptions.DenialOfServiceError as e:
        raised_off = e
        print(f"[disabled] DenialOfServiceError code={e.error_code}: {e}")
    check(isinstance(raised_off, h2.exceptions.DenialOfServiceError),
          "feature disabled: oversized block still raises DenialOfServiceError")
    goaway_off = [f for f in parse_frames(c_off.data_to_send()) if isinstance(f, GoAwayFrame)]
    check(len(goaway_off) == 1 and
          goaway_off[0].error_code == h2.errors.ErrorCodes.ENHANCE_YOUR_CALM,
          "feature disabled: GOAWAY ENHANCE_YOUR_CALM (legacy)")

    print()
    if failures:
        print(f"{len(failures)} FAILURE(S):")
        for f in failures:
            print(" -", f)
        return 1
    print("ALL IN-PROCESS CHECKS PASSED")
    return 0


def build_malformed_block(kind: str) -> bytes:
    """A block that crosses the 8 KiB quota before carrying a bad HPACK element."""
    enc = Encoder()
    prefix = enc.encode([(b"x-huge", BIG_VALUE)], huffman=False)
    cross = b"\xbe" * 20  # 20 * 738 = 14760 > 8192
    if kind == "invalid_index":
        # 0x80 -> indexed representation with index 0, which does not exist.
        bad = b"\x80"
    elif kind == "truncated_literal":
        # Literal incremental with a 10-byte name length but only 2 name bytes.
        bad = b"\x40\x0aab"
    elif kind == "bad_huffman":
        # Literal new name, Huffman flag set, length 1, payload 0xFF which is
        # not a valid single-symbol Huffman encoding.
        bad = b"\x40\x81\xff"
    else:
        raise ValueError(kind)
    return prefix + cross + bad


if __name__ == "__main__":
    raise SystemExit(main())
