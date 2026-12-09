"""Tests for h2.offline.OfflineAnalyzer."""
from __future__ import annotations

import pytest

from h2.offline import (
    DataRecord,
    Direction,
    ErrorCategory,
    OfflineAnalysisError,
    OfflineAnalyzer,
    RecordingFailedError,
    RequestRecord,
    ResponseRecord,
    StreamEndRecord,
    StreamResetRecord,
    WindowChangeRecord,
)

from ._offline_helpers import (
    PREFACE,
    HpackBlocks,
    continuation_frame,
    data_frame,
    frame,
    headers_frame,
    rst_frame,
    settings_frame,
    window_update_frame,
)

C2S = Direction.CLIENT_TO_SERVER
S2C = Direction.SERVER_TO_CLIENT


def feed_all(analyzer: OfflineAnalyzer, chunks: list[tuple[Direction, bytes]]) -> list:
    records: list = []
    for direction, chunk in chunks:
        records.extend(analyzer.feed(direction, chunk))
    return records


def types(records: list) -> list[type]:
    return [type(r) for r in records]


# ---------------------------------------------------------------------------
# Basics: preface, request/response records and offsets
# ---------------------------------------------------------------------------


def test_preface_and_request_response_offsets() -> None:
    enc = HpackBlocks()
    req_block = enc.encode([(b":method", b"POST"), (b":path", b"/")])
    resp_enc = HpackBlocks()
    resp_block = resp_enc.encode([(b":status", b"200")])

    c2s = PREFACE + headers_frame(1, req_block, end_stream=False)
    s2c = settings_frame([]) + headers_frame(1, resp_block, end_stream=True)

    analyzer = OfflineAnalyzer()
    records = feed_all(analyzer, [(C2S, c2s), (S2C, s2c)])
    analyzer.finish()

    requests = [r for r in records if isinstance(r, RequestRecord)]
    responses = [r for r in records if isinstance(r, ResponseRecord)]
    assert len(requests) == 1
    assert len(responses) == 1
    req = requests[0]
    # First frame starts right after the 24-byte preface.
    assert req.offset == len(PREFACE)
    assert req.stream_id == 1
    assert req.direction is C2S
    assert dict(req.headers)[b":method"] == b"POST"
    assert req.end_stream is False

    resp = responses[0]
    # First server frame is the SETTINGS; response starts 9 bytes later.
    assert resp.offset == 9
    assert resp.stream_id == 1
    assert resp.is_trailer is False
    assert dict(resp.headers)[b":status"] == b"200"
    assert resp.end_stream is True

    end = [r for r in records if isinstance(r, StreamEndRecord)]
    assert len(end) == 1
    assert end[0].direction is S2C
    assert end[0].offset == 9


def test_chunk_boundaries_do_not_change_records() -> None:
    enc = HpackBlocks()
    req_block = enc.encode([(b":method", b"GET"), (b":path", b"/x")])
    resp_enc = HpackBlocks()
    resp_block = resp_enc.encode([(b":status", b"204")])

    c2s = PREFACE + headers_frame(1, req_block, end_stream=True)
    s2c = headers_frame(1, resp_block, end_stream=True)

    def run(chunk_size: int) -> list:
        analyzer = OfflineAnalyzer()
        out: list = []
        blob = c2s
        for i in range(0, len(blob), chunk_size):
            out.extend(analyzer.feed(C2S, blob[i:i + chunk_size]))
        blob = s2c
        for i in range(0, len(blob), chunk_size):
            out.extend(analyzer.feed(S2C, blob[i:i + chunk_size]))
        analyzer.finish()
        return out

    reference = run(1 << 20)
    for size in (1, 2, 3, 7, 9, 13, 64, 65535):
        got = run(size)
        assert [
            (type(r), r.direction, r.offset, getattr(r, "stream_id", None))
            for r in got
        ] == [
            (type(r), r.direction, r.offset, getattr(r, "stream_id", None))
            for r in reference
        ]


def test_preface_split_across_chunks() -> None:
    enc = HpackBlocks()
    req_block = enc.encode([(b":method", b"GET"), (b":path", b"/")])
    analyzer = OfflineAnalyzer()
    out: list = []
    blob = PREFACE + headers_frame(1, req_block, end_stream=True)
    for i in range(0, len(blob), 5):
        out.extend(analyzer.feed(C2S, blob[i:i + 5]))
    analyzer.finish()
    req = next(r for r in out if isinstance(r, RequestRecord))
    assert req.offset == len(PREFACE)


def test_bad_preface() -> None:
    analyzer = OfflineAnalyzer()
    bad = b"XXX * HTTP/2.0\r\n\r\nSM\r\n\r\n"
    with pytest.raises(OfflineAnalysisError) as exc:
        analyzer.feed(C2S, bad)
    assert exc.value.category is ErrorCategory.BAD_PREFACE
    assert exc.value.direction is C2S
    assert exc.value.offset == 0
    with pytest.raises(RecordingFailedError):
        analyzer.feed(C2S, b"")


def test_fresh_analyzer_after_failure() -> None:
    analyzer = OfflineAnalyzer()
    with pytest.raises(OfflineAnalysisError):
        analyzer.feed(C2S, b"garbage")
    analyzer2 = OfflineAnalyzer()
    enc = HpackBlocks()
    block = enc.encode([(b":method", b"GET"), (b":path", b"/")])
    out = analyzer2.feed(C2S, PREFACE + headers_frame(1, block, end_stream=True))
    analyzer2.finish()
    assert any(isinstance(r, RequestRecord) for r in out)


# ---------------------------------------------------------------------------
# DATA, offsets, padding cost, body not retained
# ---------------------------------------------------------------------------


def test_data_records_and_flow_control_cost() -> None:
    enc = HpackBlocks()
    req_block = enc.encode([(b":method", b"POST"), (b":path", b"/")])
    head = headers_frame(1, req_block)
    d1 = data_frame(1, b"abc")
    d2 = data_frame(1, b"xy", end_stream=True, pad=4)
    c2s = PREFACE + head + d1 + d2

    analyzer = OfflineAnalyzer()
    records = feed_all(analyzer, [(C2S, c2s)])
    analyzer.finish()

    data = [r for r in records if isinstance(r, DataRecord)]
    assert [r.length for r in data] == [3, 2 + 1 + 4]
    assert data[0].offset == len(PREFACE) + len(head)
    assert data[0].end_stream is False
    assert data[1].end_stream is True
    # No body bytes are exposed by the record.
    assert not hasattr(data[0], "payload")

    # END_STREAM removed the stream state; finished direction lookup raises.
    with pytest.raises(KeyError):
        analyzer.get_window(C2S, 1)


def test_invalid_padding_raises_during_feed() -> None:
    enc = HpackBlocks()
    block = enc.encode([(b":method", b"POST"), (b":path", b"/")])
    bad = frame(0, 0x8, 1, b"\x09abcd")
    analyzer = OfflineAnalyzer()
    with pytest.raises(OfflineAnalysisError) as exc:
        analyzer.feed(C2S, PREFACE + headers_frame(1, block) + bad)
    assert exc.value.category is ErrorCategory.INVALID_FRAME
    assert exc.value.direction is C2S
    assert exc.value.offset == len(PREFACE) + len(headers_frame(1, block))


# ---------------------------------------------------------------------------
# Window accounting
# ---------------------------------------------------------------------------


def test_connection_and_stream_windows_drain_and_replenish() -> None:
    enc = HpackBlocks()
    block = enc.encode([(b":method", b"POST"), (b":path", b"/")])
    head = headers_frame(1, block)
    # 10 bytes out, then connection +5, then stream +7.
    data = data_frame(1, b"0123456789")
    conn_upd = window_update_frame(0, 5)
    stream_upd = window_update_frame(1, 7)

    analyzer = OfflineAnalyzer()
    analyzer.feed(C2S, PREFACE + head)
    snap0 = analyzer.get_window(C2S, 1)
    assert snap0.connection_window == 65535
    assert snap0.stream_window == 65535
    assert not snap0.connection_exhausted
    assert not snap0.stream_exhausted

    analyzer.feed(C2S, data)
    snap1 = analyzer.get_window(C2S, 1)
    assert snap1.connection_window == 65525
    assert snap1.stream_window == 65525

    recs = analyzer.feed(C2S, conn_upd)
    change = [r for r in recs if isinstance(r, WindowChangeRecord)]
    assert len(change) == 1
    assert change[0].stream_id == 0
    assert change[0].affected_direction is C2S
    assert (change[0].old_value, change[0].new_value) == (65525, 65530)
    assert change[0].cause == "window_update"
    assert analyzer.get_window(C2S, 1).connection_window == 65530

    recs = analyzer.feed(C2S, stream_upd)
    change = [r for r in recs if isinstance(r, WindowChangeRecord)]
    assert change[0].stream_id == 1
    assert (change[0].old_value, change[0].new_value) == (65525, 65532)
    snap2 = analyzer.get_window(C2S, 1)
    assert snap2.stream_window == 65532
    assert snap2.connection_window == 65530
    analyzer.finish()


def test_settings_shrink_makes_window_negative_and_distinguish_exhaustion() -> None:
    """
    The acceptance scenario: two uploads, one negative stream window and
    one still writable after an INITIAL_WINDOW_SIZE decrease, followed by a
    stream-level then connection-level WINDOW_UPDATE.
    """
    enc = HpackBlocks()
    head1 = headers_frame(1, enc.encode([(b":method", b"POST"), (b":path", b"/a")]))
    head3 = headers_frame(3, enc.encode([(b":method", b"POST"), (b":path", b"/b")]))

    analyzer = OfflineAnalyzer()
    analyzer.feed(C2S, PREFACE + head1 + head3)
    # Both streams start at the default 65535.
    assert analyzer.get_window(C2S, 1).stream_window == 65535

    # Stream 1 consumes 1000 bytes; stream 3 consumes 100 bytes.
    analyzer.feed(C2S, data_frame(1, b"x" * 1000))
    analyzer.feed(C2S, data_frame(3, b"y" * 100))
    assert analyzer.get_window(C2S, 1).stream_window == 64535
    assert analyzer.get_window(C2S, 3).stream_window == 65435

    # Server shrinks the c2s initial window to 64000: delta -1535.
    recs = analyzer.feed(S2C, settings_frame([(4, 64000)]))
    changes = [r for r in recs if isinstance(r, WindowChangeRecord)]
    assert {r.stream_id for r in changes} == {1, 3}
    assert all(r.cause == "settings" for r in changes)
    assert all(r.affected_direction is C2S for r in changes)
    by_stream = {r.stream_id: r for r in changes}
    assert (by_stream[1].old_value, by_stream[1].new_value) == (64535, 63000)
    assert (by_stream[3].old_value, by_stream[3].new_value) == (65435, 63900)

    # Now shrink to 100: stream 1 -> -900 (exhausted), stream 3 -> 0.
    analyzer.feed(S2C, settings_frame([(4, 100)]))
    s1 = analyzer.get_window(C2S, 1)
    s3 = analyzer.get_window(C2S, 3)
    assert s1.stream_window == -900
    assert s1.stream_exhausted is True
    assert s3.stream_window == 0
    assert s3.stream_exhausted is True
    # Connection window is still positive: the blocker is the stream window.
    assert s1.connection_exhausted is False
    assert s1.connection_window == 65535 - 1100

    # Stream-level replenishment first.
    recs = analyzer.feed(C2S, window_update_frame(1, 1000))
    change = next(r for r in recs if isinstance(r, WindowChangeRecord))
    assert change.stream_id == 1
    assert change.affected_direction is C2S
    assert (change.old_value, change.new_value) == (-900, 100)
    assert analyzer.get_window(C2S, 1).stream_window == 100

    # Then connection-level replenishment: distinct stream/direction target.
    recs = analyzer.feed(C2S, window_update_frame(0, 2000))
    change = next(r for r in recs if isinstance(r, WindowChangeRecord))
    assert change.stream_id == 0
    assert change.affected_direction is C2S
    assert (change.old_value, change.new_value) == (
        65535 - 1100,
        65535 - 1100 + 2000,
    )
    assert analyzer.get_window(C2S, 1).connection_window == 65535 - 1100 + 2000
    analyzer.finish()


def test_settings_ack_has_no_window_effect() -> None:
    enc = HpackBlocks()
    head = headers_frame(1, enc.encode([(b":method", b"POST"), (b":path", b"/")]))
    analyzer = OfflineAnalyzer()
    analyzer.feed(C2S, PREFACE + head + data_frame(1, b"abc"))
    recs = analyzer.feed(S2C, settings_frame([], ack=True))
    assert not [r for r in recs if isinstance(r, WindowChangeRecord)]
    assert analyzer.get_window(C2S, 1).stream_window == 65532
    analyzer.finish()


def test_rst_stream_does_not_refund_windows() -> None:
    enc = HpackBlocks()
    head1 = headers_frame(1, enc.encode([(b":method", b"POST"), (b":path", b"/a")]))
    head3 = headers_frame(3, enc.encode([(b":method", b"POST"), (b":path", b"/b")]))
    analyzer = OfflineAnalyzer()
    analyzer.feed(C2S, PREFACE + head1 + head3)
    analyzer.feed(C2S, data_frame(1, b"a" * 500))
    conn_before = analyzer.get_window(C2S, 3).connection_window
    recs = analyzer.feed(C2S, rst_frame(1, 8))  # CANCEL
    reset = [r for r in recs if isinstance(r, StreamResetRecord)]
    assert len(reset) == 1
    assert reset[0].error_code == 8
    assert reset[0].stream_id == 1
    # No window change record generated by the reset.
    assert not [r for r in recs if isinstance(r, WindowChangeRecord)]
    # Stream 1 is gone; stream 3 keeps the drained connection window.
    with pytest.raises(KeyError):
        analyzer.get_window(C2S, 1)
    assert analyzer.get_window(C2S, 3).connection_window == conn_before
    analyzer.finish()


def test_window_update_zero_increment_is_invalid() -> None:
    analyzer = OfflineAnalyzer()
    with pytest.raises(OfflineAnalysisError) as exc:
        analyzer.feed(C2S, PREFACE + window_update_frame(0, 0))
    assert exc.value.category is ErrorCategory.INVALID_FRAME


# ---------------------------------------------------------------------------
# HEADERS / CONTINUATION / trailers / HPACK dynamic table
# ---------------------------------------------------------------------------


def test_headers_continuation_and_trailers() -> None:
    enc = HpackBlocks()
    block = enc.encode([(b":method", b"POST"), (b":path", b"/")])
    cut = 3
    head = headers_frame(1, block[:cut], end_stream=False, end_headers=False)
    cont = continuation_frame(1, block[cut:], end_headers=True)
    trailer_block = enc.encode([(b"x-test", b"done")])
    trailer = headers_frame(1, trailer_block, end_stream=True)

    analyzer = OfflineAnalyzer()
    recs = feed_all(analyzer, [(C2S, PREFACE + head + cont + trailer)])
    analyzer.finish()

    requests = [r for r in recs if isinstance(r, RequestRecord)]
    assert len(requests) == 2
    assert requests[0].offset == len(PREFACE)
    assert dict(requests[0].headers)[b":method"] == b"POST"
    assert dict(requests[1].headers)[b"x-test"] == b"done"
    assert requests[1].end_stream is True


def test_response_trailer_flag() -> None:
    enc = HpackBlocks()
    head_block = enc.encode([(b":status", b"200")])
    trailer_block = enc.encode([(b"x-t", b"1")])
    s2c = (
        headers_frame(1, head_block, end_stream=False)
        + headers_frame(1, trailer_block, end_stream=True)
    )
    analyzer = OfflineAnalyzer()
    recs = feed_all(analyzer, [(S2C, s2c)])
    analyzer.finish()
    responses = [r for r in recs if isinstance(r, ResponseRecord)]
    assert responses[0].is_trailer is False
    assert responses[1].is_trailer is True


def test_dynamic_table_shared_across_frames_one_direction() -> None:
    enc = HpackBlocks()
    b1 = enc.encode([(b":method", b"GET"), (b":path", b"/"), (b"x-custom", b"v")])
    # Second block can reference the dynamic table entry from the first.
    b2 = enc.encode([(b":method", b"GET"), (b":path", b"/"), (b"x-custom", b"v")])
    assert b2 != b1
    assert len(b2) < len(b1)
    c2s = (
        PREFACE
        + headers_frame(1, b1, end_stream=True)
        + headers_frame(3, b2, end_stream=True)
    )
    analyzer = OfflineAnalyzer()
    recs = feed_all(analyzer, [(C2S, c2s)])
    analyzer.finish()
    requests = [r for r in recs if isinstance(r, RequestRecord)]
    assert dict(requests[1].headers)[b"x-custom"] == b"v"


def test_settings_header_table_size_applied_to_receiving_decoder() -> None:
    enc = HpackBlocks()
    # Server limits the table used to decode client-sent blocks. The client
    # encoder must honor the limit with a table-size update in the block.
    enc.encoder.header_table_size = 0
    block = enc.encode([(b":method", b"GET"), (b":path", b"/")])
    analyzer = OfflineAnalyzer()
    analyzer.feed(S2C, settings_frame([(1, 0)]))
    recs = analyzer.feed(C2S, PREFACE + headers_frame(1, block, end_stream=True))
    analyzer.finish()
    assert any(isinstance(r, RequestRecord) for r in recs)
    assert analyzer.parser(C2S).decoder.max_allowed_table_size == 0


def test_continuation_mismatch_locates_offending_frame() -> None:
    enc = HpackBlocks()
    block = enc.encode([(b":method", b"GET"), (b":path", b"/")])
    head = headers_frame(1, block[:2], end_headers=False)
    # A DATA frame interrupts the open header block.
    bad = data_frame(1, b"abc")
    analyzer = OfflineAnalyzer()
    with pytest.raises(OfflineAnalysisError) as exc:
        analyzer.feed(C2S, PREFACE + head + bad)
    assert exc.value.category is ErrorCategory.CONTINUATION_MISMATCH
    assert exc.value.offset == len(PREFACE) + len(head)
    assert exc.value.direction is C2S


def test_continuation_wrong_stream_locates_offending_frame() -> None:
    enc = HpackBlocks()
    block = enc.encode([(b":method", b"GET"), (b":path", b"/")])
    head = headers_frame(1, block[:2], end_headers=False)
    bad = continuation_frame(3, block[2:])
    analyzer = OfflineAnalyzer()
    with pytest.raises(OfflineAnalysisError) as exc:
        analyzer.feed(C2S, PREFACE + head + bad)
    assert exc.value.category is ErrorCategory.CONTINUATION_MISMATCH
    assert exc.value.offset == len(PREFACE) + len(head)


def test_hpack_error_locates_block_start() -> None:
    # 0x80 is an invalid HPACK start byte (index 0 is illegal).
    bad_block = b"\x80"
    head = headers_frame(1, bad_block)
    analyzer = OfflineAnalyzer()
    with pytest.raises(OfflineAnalysisError) as exc:
        analyzer.feed(C2S, PREFACE + head)
    assert exc.value.category is ErrorCategory.HPACK_ERROR
    assert exc.value.offset == len(PREFACE)
    assert exc.value.direction is C2S


def test_hpack_error_in_continuation_locates_first_headers() -> None:
    head = headers_frame(1, b"\x00", end_headers=False)  # literal name len 0...
    cont = continuation_frame(1, b"\x00garbage")
    analyzer = OfflineAnalyzer()
    with pytest.raises(OfflineAnalysisError) as exc:
        analyzer.feed(C2S, PREFACE + head + cont)
    assert exc.value.category is ErrorCategory.HPACK_ERROR
    assert exc.value.offset == len(PREFACE)


def test_hpack_error_when_block_completes_in_later_chunk() -> None:
    # The invalid block only becomes complete in a later feed; the location
    # must still be the HEADERS block start, not the CONTINUATION frame.
    head = headers_frame(1, b"\x80", end_headers=False)
    cont = continuation_frame(1, b"")
    blob = PREFACE + head + cont
    analyzer = OfflineAnalyzer()
    analyzer.feed(C2S, blob[: len(PREFACE) + 3])
    with pytest.raises(OfflineAnalysisError) as exc:
        analyzer.feed(C2S, blob[len(PREFACE) + 3:])
    assert exc.value.category is ErrorCategory.HPACK_ERROR
    assert exc.value.offset == len(PREFACE)


def test_finish_after_failure_raises_recording_failed() -> None:
    analyzer = OfflineAnalyzer()
    with pytest.raises(OfflineAnalysisError):
        analyzer.feed(C2S, b"BAD PREFACE")
    with pytest.raises(RecordingFailedError):
        analyzer.finish()


def test_finish_failure_marks_recording_failed() -> None:
    analyzer = OfflineAnalyzer()
    analyzer.feed(C2S, PREFACE + b"\x00\x00\x05\x00\x00")  # truncated frame
    with pytest.raises(OfflineAnalysisError):
        analyzer.finish()
    with pytest.raises(RecordingFailedError):
        analyzer.feed(S2C, b"")
    with pytest.raises(RecordingFailedError):
        analyzer.finish()


def test_headers_on_rst_terminated_stream_is_invalid() -> None:
    enc = HpackBlocks()
    head = headers_frame(1, enc.encode([(b":method", b"POST"), (b":path", b"/")]))
    analyzer = OfflineAnalyzer()
    analyzer.feed(C2S, PREFACE + head)
    rst = rst_frame(1, 8)
    analyzer.feed(C2S, rst)
    again = headers_frame(1, enc.encode([(b":method", b"POST"), (b":path", b"/")]))
    with pytest.raises(OfflineAnalysisError) as exc:
        analyzer.feed(C2S, again)
    assert exc.value.category is ErrorCategory.INVALID_FRAME
    assert exc.value.offset == len(PREFACE) + len(head) + len(rst)


# ---------------------------------------------------------------------------
# Truncation / end-of-recording errors
# ---------------------------------------------------------------------------


def test_truncated_frame_header_at_finish() -> None:
    analyzer = OfflineAnalyzer()
    blob = PREFACE + b"\x00\x00\x05\x00\x00\x00\x00"  # 7 of 9 header bytes
    analyzer.feed(C2S, blob)
    with pytest.raises(OfflineAnalysisError) as exc:
        analyzer.finish()
    assert exc.value.category is ErrorCategory.TRUNCATED_FRAME
    assert exc.value.offset == len(PREFACE)
    assert exc.value.direction is C2S


def test_truncated_frame_payload_at_finish() -> None:
    enc = HpackBlocks()
    block = enc.encode([(b":method", b"GET"), (b":path", b"/")])
    head = headers_frame(1, block)
    # DATA header declares 10 payload bytes, only 4 arrive.
    data_header = (10).to_bytes(3, "big") + b"\x00\x00" + (1).to_bytes(4, "big")
    analyzer = OfflineAnalyzer()
    analyzer.feed(C2S, PREFACE + head + data_header + b"abcd")
    with pytest.raises(OfflineAnalysisError) as exc:
        analyzer.finish()
    assert exc.value.category is ErrorCategory.TRUNCATED_FRAME
    assert exc.value.offset == len(PREFACE) + len(head)


def test_unterminated_header_block_locates_block_start() -> None:
    enc = HpackBlocks()
    block = enc.encode([(b":method", b"GET"), (b":path", b"/")])
    head = headers_frame(1, block[:3], end_headers=False)
    analyzer = OfflineAnalyzer()
    analyzer.feed(C2S, PREFACE + head)
    with pytest.raises(OfflineAnalysisError) as exc:
        analyzer.finish()
    assert exc.value.category is ErrorCategory.TRUNCATED_FRAME
    assert exc.value.offset == len(PREFACE)


def test_records_before_error_remain_valid() -> None:
    enc = HpackBlocks()
    good_block = enc.encode([(b":method", b"GET"), (b":path", b"/ok")])
    good = headers_frame(1, good_block, end_stream=True)
    analyzer = OfflineAnalyzer()
    delivered = analyzer.feed(C2S, PREFACE + good)
    assert any(isinstance(r, RequestRecord) for r in delivered)
    # Complete but structurally invalid frame: R bit set in its header.
    bad_frame = b"\x00\x00\x03\x00\x00\x80\x00\x00\x01abc"
    with pytest.raises(OfflineAnalysisError):
        analyzer.feed(C2S, bad_frame)
    # Delivered records remain usable; further input is rejected.
    assert isinstance(delivered[0], RequestRecord)
    with pytest.raises(RecordingFailedError):
        analyzer.feed(S2C, b"")


def test_input_after_error_not_reported_as_valid() -> None:
    analyzer = OfflineAnalyzer()
    with pytest.raises(OfflineAnalysisError):
        analyzer.feed(C2S, b"BAD")
    with pytest.raises(RecordingFailedError):
        analyzer.feed(C2S, PREFACE)


# ---------------------------------------------------------------------------
# Interleaved directions preserve receive order
# ---------------------------------------------------------------------------


def test_interleaved_direction_ordering() -> None:
    enc = HpackBlocks()
    h1 = headers_frame(1, enc.encode([(b":method", b"POST"), (b":path", b"/a")]))
    h3 = headers_frame(3, enc.encode([(b":method", b"POST"), (b":path", b"/b")]))
    chunks = [
        (C2S, PREFACE + h1),
        (S2C, settings_frame([])),
        (C2S, data_frame(1, b"q")),
        (C2S, h3),
        (S2C, window_update_frame(1, 10)),
        (C2S, data_frame(3, b"r", end_stream=True)),
    ]
    analyzer = OfflineAnalyzer()
    records = feed_all(analyzer, chunks)
    analyzer.finish()
    data = [(r.direction, r.stream_id) for r in records if isinstance(r, DataRecord)]
    assert data == [(C2S, 1), (C2S, 3)]
    # Offsets are per-direction counters.
    assert records[0].offset == len(PREFACE)


# ---------------------------------------------------------------------------
# Invalid frame structural cases
# ---------------------------------------------------------------------------


def test_settings_on_nonzero_stream_invalid() -> None:
    analyzer = OfflineAnalyzer()
    bad = frame(4, 0, 1, b"")
    with pytest.raises(OfflineAnalysisError) as exc:
        analyzer.feed(C2S, PREFACE + bad)
    assert exc.value.category is ErrorCategory.INVALID_FRAME


def test_settings_bad_payload_multiple() -> None:
    analyzer = OfflineAnalyzer()
    bad = frame(4, 0, 0, b"\x00" * 5)
    with pytest.raises(OfflineAnalysisError) as exc:
        analyzer.feed(C2S, PREFACE + bad)
    assert exc.value.category is ErrorCategory.INVALID_FRAME


def test_settings_initial_window_too_large() -> None:
    analyzer = OfflineAnalyzer()
    bad = settings_frame([(4, 2**31)])
    with pytest.raises(OfflineAnalysisError) as exc:
        analyzer.feed(S2C, bad)
    assert exc.value.category is ErrorCategory.INVALID_FRAME


def test_settings_invalid_known_values() -> None:
    analyzer = OfflineAnalyzer()
    with pytest.raises(OfflineAnalysisError):
        analyzer.feed(S2C, settings_frame([(2, 2)]))  # ENABLE_PUSH
    analyzer2 = OfflineAnalyzer()
    with pytest.raises(OfflineAnalysisError):
        analyzer2.feed(S2C, settings_frame([(5, 100)]))  # MAX_FRAME_SIZE
    analyzer3 = OfflineAnalyzer()
    with pytest.raises(OfflineAnalysisError):
        analyzer3.feed(S2C, settings_frame([(5, 2**24)]))  # MAX_FRAME_SIZE


def test_settings_ack_with_payload_invalid() -> None:
    analyzer = OfflineAnalyzer()
    bad = frame(4, 1, 0, b"\x00" * 6)
    with pytest.raises(OfflineAnalysisError) as exc:
        analyzer.feed(C2S, PREFACE + bad)
    assert exc.value.category is ErrorCategory.INVALID_FRAME


def test_rst_stream_wrong_length() -> None:
    analyzer = OfflineAnalyzer()
    bad = frame(3, 0, 1, b"\x00\x00")
    with pytest.raises(OfflineAnalysisError) as exc:
        analyzer.feed(C2S, PREFACE + bad)
    assert exc.value.category is ErrorCategory.INVALID_FRAME


def test_data_on_stream_zero() -> None:
    analyzer = OfflineAnalyzer()
    bad = frame(0, 0, 0, b"abc")
    with pytest.raises(OfflineAnalysisError) as exc:
        analyzer.feed(C2S, PREFACE + bad)
    assert exc.value.category is ErrorCategory.INVALID_FRAME


def test_reserved_bit_set() -> None:
    analyzer = OfflineAnalyzer()
    # Frame header with R bit set: type DATA, stream 1.
    bad = b"\x00\x00\x03\x00\x00\x80\x00\x00\x01abc"
    with pytest.raises(OfflineAnalysisError) as exc:
        analyzer.feed(C2S, PREFACE + bad)
    assert exc.value.category is ErrorCategory.INVALID_FRAME
    assert exc.value.offset == len(PREFACE)


def test_directional_windows_are_independent() -> None:
    """c2s and s2c halves keep separate windows and connection counters."""
    enc = HpackBlocks()
    req = headers_frame(
        1, enc.encode([(b":method", b"POST"), (b":path", b"/")]),
    )
    resp_enc = HpackBlocks()
    resp = headers_frame(1, resp_enc.encode([(b":status", b"200")]))
    analyzer = OfflineAnalyzer()
    analyzer.feed(C2S, PREFACE + req + data_frame(1, b"a" * 100))
    analyzer.feed(S2C, resp + data_frame(1, b"b" * 30))

    c2s_snap = analyzer.get_window(C2S, 1)
    s2c_snap = analyzer.get_window(S2C, 1)
    assert c2s_snap.stream_window == 65535 - 100
    assert s2c_snap.stream_window == 65535 - 30
    assert c2s_snap.connection_window == 65535 - 100
    assert s2c_snap.connection_window == 65535 - 30

    # Each direction's connection WINDOW_UPDATE only touches its own window.
    analyzer.feed(S2C, window_update_frame(0, 1000))
    assert analyzer.get_window(C2S, 1).connection_window == 65535 - 100
    assert analyzer.get_window(S2C, 1).connection_window == 65535 - 30 + 1000
    analyzer.finish()


def test_get_request_half_close_then_response() -> None:
    enc = HpackBlocks()
    req = headers_frame(
        1, enc.encode([(b":method", b"GET"), (b":path", b"/")]), end_stream=True,
    )
    resp_enc = HpackBlocks()
    resp = headers_frame(1, resp_enc.encode([(b":status", b"200")]))
    analyzer = OfflineAnalyzer()
    analyzer.feed(C2S, PREFACE + req)
    # Client half is closed: further c2s DATA on this stream is rejected.
    with pytest.raises(OfflineAnalysisError) as exc:
        analyzer.feed(C2S, data_frame(1, b"x"))
    assert exc.value.category is ErrorCategory.INVALID_FRAME
    # But the server half remains usable with a fresh analyzer.
    analyzer2 = OfflineAnalyzer()
    analyzer2.feed(C2S, PREFACE + req)
    analyzer2.feed(S2C, resp + data_frame(1, b"body", end_stream=True))
    analyzer2.finish()


def test_rst_then_window_update_is_invalid() -> None:
    enc = HpackBlocks()
    head = headers_frame(1, enc.encode([(b":method", b"POST"), (b":path", b"/")]))
    analyzer = OfflineAnalyzer()
    analyzer.feed(C2S, PREFACE + head)
    analyzer.feed(C2S, rst_frame(1, 8))
    with pytest.raises(OfflineAnalysisError) as exc:
        analyzer.feed(C2S, window_update_frame(1, 100))
    assert exc.value.category is ErrorCategory.INVALID_FRAME


def test_even_stream_id_rejected() -> None:
    enc = HpackBlocks()
    bad = headers_frame(2, enc.encode([(b":method", b"GET"), (b":path", b"/")]))
    analyzer = OfflineAnalyzer()
    with pytest.raises(OfflineAnalysisError) as exc:
        analyzer.feed(C2S, PREFACE + bad)
    assert exc.value.category is ErrorCategory.INVALID_FRAME


def test_window_update_bad_length() -> None:
    analyzer = OfflineAnalyzer()
    bad = frame(8, 0, 0, b"\x00\x00\x00")
    with pytest.raises(OfflineAnalysisError) as exc:
        analyzer.feed(C2S, PREFACE + bad)
    assert exc.value.category is ErrorCategory.INVALID_FRAME


def test_frame_header_split_from_payload_across_feeds() -> None:
    """
    A 9-byte header fully buffered in one feed, payload in the next, must
    not double-count the header bytes.
    """
    enc = HpackBlocks()
    block = enc.encode([(b":method", b"POST"), (b":path", b"/")])
    head = headers_frame(1, block)
    data = data_frame(1, b"abcdef")
    blob = PREFACE + head + data
    # Cut exactly at the boundary between the DATA header and its payload.
    cut = len(PREFACE) + len(head) + 9
    analyzer = OfflineAnalyzer()
    first = feed_all(analyzer, [(C2S, blob[:cut])])
    assert not [r for r in first if isinstance(r, DataRecord)]
    second = feed_all(analyzer, [(C2S, blob[cut:])])
    analyzer.finish()
    data_recs = [r for r in second if isinstance(r, DataRecord)]
    assert len(data_recs) == 1
    assert data_recs[0].length == 6
    assert data_recs[0].offset == len(PREFACE) + len(head)
    assert analyzer.get_window(C2S, 1).stream_window == 65535 - 6


def test_frame_header_split_within_its_nine_bytes() -> None:
    enc = HpackBlocks()
    block = enc.encode([(b":method", b"GET"), (b":path", b"/")])
    head = headers_frame(1, block, end_stream=True)
    blob = PREFACE + head
    analyzer = OfflineAnalyzer()
    out: list = []
    for i in range(0, len(blob), 4):
        out.extend(analyzer.feed(C2S, blob[i:i + 4]))
    analyzer.finish()
    req = next(r for r in out if isinstance(r, RequestRecord))
    assert req.offset == len(PREFACE)
    assert dict(req.headers)[b":method"] == b"GET"


def test_two_frames_split_in_one_chunk() -> None:
    enc = HpackBlocks()
    b1 = enc.encode([(b":method", b"GET"), (b":path", b"/a")])
    b2 = enc.encode([(b":method", b"GET"), (b":path", b"/b")])
    f1 = headers_frame(1, b1, end_stream=True)
    f2 = headers_frame(3, b2, end_stream=True)
    blob = PREFACE + f1 + f2
    for cut in range(1, len(blob)):
        analyzer = OfflineAnalyzer()
        out = feed_all(analyzer, [(C2S, blob[:cut]), (C2S, blob[cut:])])
        analyzer.finish()
        reqs = [r for r in out if isinstance(r, RequestRecord)]
        assert len(reqs) == 2
        assert [r.stream_id for r in reqs] == [1, 3]


# ---------------------------------------------------------------------------
# Coverage for remaining structural error branches
# ---------------------------------------------------------------------------


def _expect_error(blob: bytes, direction: Direction = C2S) -> OfflineAnalysisError:
    analyzer = OfflineAnalyzer()
    with pytest.raises(OfflineAnalysisError) as exc:
        analyzer.feed(direction, blob)
    return exc.value


def test_error_string_format() -> None:
    err = _expect_error(b"BAD")
    text = str(err)
    assert "bad_preface" in text and "c2s" in text and "offset 0" in text


def test_padded_headers_empty_and_oversize() -> None:
    # Padded flag set but payload empty.
    empty = frame(1, 0x8, 1, b"")
    err = _expect_error(PREFACE + empty)
    assert err.category is ErrorCategory.INVALID_FRAME
    # Padded flag with pad length covering whole payload.
    oversize = frame(1, 0x8, 1, b"\x05abc")
    err = _expect_error(PREFACE + oversize)
    assert err.category is ErrorCategory.INVALID_FRAME


def test_headers_priority_truncated() -> None:
    # PRIORITY flag, only 3 payload bytes instead of 5.
    bad = frame(1, 0x20, 1, b"\x00\x00\x00")
    err = _expect_error(PREFACE + bad)
    assert err.category is ErrorCategory.INVALID_FRAME


def test_padded_data_empty_payload() -> None:
    bad = frame(0, 0x8, 1, b"")
    err = _expect_error(PREFACE + bad)
    assert err.category is ErrorCategory.INVALID_FRAME


def test_continuation_without_open_block() -> None:
    bad = continuation_frame(1, b"\x00")
    err = _expect_error(PREFACE + bad)
    assert err.category is ErrorCategory.CONTINUATION_MISMATCH


def test_headers_on_stream_zero() -> None:
    err = _expect_error(PREFACE + frame(1, 4, 0, b"\x00"))
    assert err.category is ErrorCategory.INVALID_FRAME


def test_second_end_stream_rejected() -> None:
    enc = HpackBlocks()
    block = enc.encode([(b":method", b"POST"), (b":path", b"/")])
    head = headers_frame(1, block, end_stream=True)
    analyzer = OfflineAnalyzer()
    analyzer.feed(C2S, PREFACE + head)
    # Stream fully terminated; a DATA frame on it must fail.
    with pytest.raises(OfflineAnalysisError) as exc:
        analyzer.feed(C2S, data_frame(1, b"z"))
    assert exc.value.category is ErrorCategory.INVALID_FRAME


def test_rst_stream_on_stream_zero_and_even_id() -> None:
    err = _expect_error(PREFACE + frame(3, 0, 0, b"\x00\x00\x00\x00"))
    assert err.category is ErrorCategory.INVALID_FRAME
    enc = HpackBlocks()
    head = headers_frame(1, enc.encode([(b":method", b"GET"), (b":path", b"/")]))
    err = _expect_error(PREFACE + head + frame(3, 0, 2, b"\x00\x00\x00\x00"))
    assert err.category is ErrorCategory.INVALID_FRAME


def test_rst_stream_unknown_stream() -> None:
    err = _expect_error(PREFACE + rst_frame(9, 8))
    assert err.category is ErrorCategory.INVALID_FRAME


def test_settings_header_table_size_too_large() -> None:
    err = _expect_error(settings_frame([(1, 2**31)]), S2C)
    assert err.category is ErrorCategory.INVALID_FRAME


def test_settings_enable_connect_protocol_invalid() -> None:
    err = _expect_error(settings_frame([(8, 7)]), S2C)
    assert err.category is ErrorCategory.INVALID_FRAME


def test_connection_window_overflow_rejected() -> None:
    # Default window 65535; an increment near 2**31 overflows the cap.
    err = _expect_error(PREFACE + window_update_frame(0, 2**31 - 1), C2S)
    assert err.category is ErrorCategory.INVALID_FRAME


def test_stream_window_overflow_rejected() -> None:
    enc = HpackBlocks()
    head = headers_frame(1, enc.encode([(b":method", b"POST"), (b":path", b"/")]))
    err = _expect_error(
        PREFACE + head + window_update_frame(1, 2**31 - 1), C2S,
    )
    assert err.category is ErrorCategory.INVALID_FRAME


def test_window_update_even_stream_rejected() -> None:
    err = _expect_error(PREFACE + window_update_frame(2, 10))
    assert err.category is ErrorCategory.INVALID_FRAME


def test_data_on_even_stream_rejected() -> None:
    err = _expect_error(PREFACE + frame(0, 0, 2, b"abc"))
    assert err.category is ErrorCategory.INVALID_FRAME


def test_feed_after_finish_is_rejected() -> None:
    enc = HpackBlocks()
    block = enc.encode([(b":method", b"GET"), (b":path", b"/")])
    analyzer = OfflineAnalyzer()
    analyzer.feed(C2S, PREFACE + headers_frame(1, block, end_stream=True))
    analyzer.finish()
    with pytest.raises(OfflineAnalysisError):
        analyzer.feed(C2S, b"")


def test_direction_opposite() -> None:
    assert C2S.opposite is S2C
    assert S2C.opposite is C2S


def test_large_frame_header_buffered_across_chunks_offsets() -> None:
    """Covers the periodic bytearray compaction branch (pos >= 65536)."""
    enc = HpackBlocks()
    block = enc.encode([(b":method", b"GET"), (b":path", b"/")])
    head = headers_frame(1, block, end_stream=True)
    blob = PREFACE + head
    # Pad the recording beyond one compaction threshold with legal ignored
    # PING frames (type 6, stream 0, 8-byte payload).
    blob += frame(6, 0, 0, b"\x00" * 8) * 6000
    analyzer = OfflineAnalyzer()
    out: list = []
    for i in range(0, len(blob), 333):
        out.extend(analyzer.feed(C2S, blob[i:i + 333]))
    analyzer.finish()
    req = next(r for r in out if isinstance(r, RequestRecord))
    assert req.offset == len(PREFACE)


def test_push_promise_rejected() -> None:
    err = _expect_error(PREFACE + frame(5, 4, 1, b"\x00\x00\x00\x01"))
    assert err.category is ErrorCategory.INVALID_FRAME


def test_headers_on_half_closed_direction() -> None:
    enc = HpackBlocks()
    req = headers_frame(
        1, enc.encode([(b":method", b"GET"), (b":path", b"/")]), end_stream=True,
    )
    analyzer = OfflineAnalyzer()
    analyzer.feed(C2S, PREFACE + req)
    # Client half is closed; another c2s HEADERS on the same stream fails.
    again = headers_frame(1, enc.encode([(b"x", b"y")]))
    with pytest.raises(OfflineAnalysisError) as exc:
        analyzer.feed(C2S, again)
    assert exc.value.category is ErrorCategory.INVALID_FRAME


def test_valid_padded_and_priority_headers() -> None:
    enc = HpackBlocks()
    block = enc.encode([(b":method", b"GET"), (b":path", b"/")])
    padded = headers_frame(1, block, end_stream=True, pad=2, priority=True)
    analyzer = OfflineAnalyzer()
    out = analyzer.feed(C2S, PREFACE + padded)
    analyzer.finish()
    req = next(r for r in out if isinstance(r, RequestRecord))
    assert dict(req.headers)[b":method"] == b"GET"


def test_three_fragment_header_block() -> None:
    enc = HpackBlocks()
    block = enc.encode([(b":method", b"POST"), (b":path", b"/")])
    a, b, c = block[:2], block[2:5], block[5:]
    head = headers_frame(1, a, end_headers=False)
    mid = continuation_frame(1, b, end_headers=False)
    tail = continuation_frame(1, c, end_headers=True)
    analyzer = OfflineAnalyzer()
    out = feed_all(analyzer, [(C2S, PREFACE + head + mid + tail)])
    analyzer.finish()
    req = next(r for r in out if isinstance(r, RequestRecord))
    assert dict(req.headers)[b":path"] == b"/"


def test_second_end_stream_while_stream_alive() -> None:
    enc = HpackBlocks()
    req = headers_frame(1, enc.encode([(b":method", b"POST"), (b":path", b"/")]))
    resp_enc = HpackBlocks()
    resp = headers_frame(1, resp_enc.encode([(b":status", b"200")]))
    analyzer = OfflineAnalyzer()
    analyzer.feed(C2S, PREFACE + req)
    analyzer.feed(S2C, resp)
    # First END_STREAM closes the server half; stream stays alive (client open).
    analyzer.feed(S2C, data_frame(1, b"a", end_stream=True))
    # A second server END_STREAM is a protocol error.
    with pytest.raises(OfflineAnalysisError) as exc:
        analyzer.feed(S2C, data_frame(1, b"b", end_stream=True))
    assert exc.value.category is ErrorCategory.INVALID_FRAME


def test_settings_other_known_entries_are_accepted() -> None:
    analyzer = OfflineAnalyzer()
    recs = analyzer.feed(S2C, settings_frame([(2, 0), (5, 16384), (8, 1)]))
    analyzer.finish()
    # No window changes and no error.
    assert not [r for r in recs if isinstance(r, WindowChangeRecord)]


def test_compaction_path_with_large_single_feed() -> None:
    """Exercises the in-place bytearray compaction branch in one big feed."""
    enc = HpackBlocks()
    block = enc.encode([(b":method", b"GET"), (b":path", b"/")])
    blob = PREFACE + headers_frame(1, block, end_stream=True)
    blob += frame(6, 0, 0, b"\x00" * 8) * 6000  # > 65536 buffered bytes
    analyzer = OfflineAnalyzer()
    out = analyzer.feed(C2S, blob)
    analyzer.finish()
    req = next(r for r in out if isinstance(r, RequestRecord))
    assert req.offset == len(PREFACE)


def test_acceptance_two_uploads_one_negative_one_writable() -> None:
    """Mirror the stated acceptance: two interleaved uploads; after shrinking
    INITIAL_WINDOW_SIZE one stream is negative, the other still writable; then
    a stream-level replenishment arrives before a connection-level one."""
    enc = HpackBlocks()
    head1 = headers_frame(1, enc.encode([(b":method", b"POST"), (b":path", b"/a")]))
    head3 = headers_frame(3, enc.encode([(b":method", b"POST"), (b":path", b"/b")]))
    analyzer = OfflineAnalyzer()
    analyzer.feed(C2S, PREFACE + head1)
    analyzer.feed(C2S, data_frame(1, b"a" * 2000))
    analyzer.feed(C2S, head3)
    analyzer.feed(C2S, data_frame(3, b"b" * 50))

    # Server shrinks the c2s initial window to 100.
    analyzer.feed(S2C, settings_frame([(4, 100)]))
    s1 = analyzer.get_window(C2S, 1)
    s3 = analyzer.get_window(C2S, 3)
    assert s1.stream_window == -1900
    assert s1.stream_exhausted is True
    assert s3.stream_window == 50  # strictly positive: still writable
    assert s3.stream_exhausted is False

    # First a stream-level supplement for the negative stream.
    recs = analyzer.feed(C2S, window_update_frame(1, 2000))
    stream_change = [r for r in recs if isinstance(r, WindowChangeRecord)]
    assert len(stream_change) == 1
    assert stream_change[0].stream_id == 1
    assert stream_change[0].affected_direction is C2S
    assert (stream_change[0].old_value, stream_change[0].new_value) == (-1900, 100)
    assert analyzer.get_window(C2S, 1).stream_window == 100
    # Stream 3 is untouched by a stream-1 update.
    assert analyzer.get_window(C2S, 3).stream_window == 50

    # Then a connection-level supplement: distinct target (stream id 0).
    conn_before = analyzer.get_window(C2S, 1).connection_window
    recs = analyzer.feed(C2S, window_update_frame(0, 5000))
    conn_change = [r for r in recs if isinstance(r, WindowChangeRecord)]
    assert len(conn_change) == 1
    assert conn_change[0].stream_id == 0
    assert conn_change[0].affected_direction is C2S
    assert (conn_change[0].old_value, conn_change[0].new_value) == (
        conn_before,
        conn_before + 5000,
    )
    # Stream windows are untouched by the connection update.
    assert analyzer.get_window(C2S, 1).stream_window == 100
    assert analyzer.get_window(C2S, 3).stream_window == 50
    analyzer.finish()
