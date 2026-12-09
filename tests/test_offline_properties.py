"""Property-based checks for h2.offline chunk-boundary invariance."""
from __future__ import annotations

from hypothesis import given, settings, strategies as st

from h2.offline import Direction, OfflineAnalyzer

from ._offline_helpers import (
    PREFACE,
    HpackBlocks,
    data_frame,
    frame,
    headers_frame,
    settings_frame,
    window_update_frame,
)

C2S = Direction.CLIENT_TO_SERVER
S2C = Direction.SERVER_TO_CLIENT


def _recording() -> tuple[list[tuple[Direction, bytes]], int]:
    enc = HpackBlocks()
    c2s = bytearray(PREFACE)
    s2c = bytearray()
    stream_ids = [1, 3, 5]
    for sid in stream_ids:
        block = enc.encode([(b":method", b"POST"), (b":path", f"/{sid}".encode())])
        c2s.extend(headers_frame(sid, block))
    total_data = 0
    for sid in stream_ids:
        size = (sid * 37) % 4096
        c2s.extend(data_frame(sid, bytes((sid,)) * size))
        total_data += size
    s2c.extend(settings_frame([(4, 1000)]))
    c2s.extend(window_update_frame(0, 1234))
    c2s.extend(window_update_frame(1, 567))
    s2c.extend(
        headers_frame(
            1, HpackBlocks().encode([(b":status", b"200")]), end_stream=True,
        )
    )
    # A PING frame (type 6) to exercise ignored frame types.
    s2c.extend(frame(6, 0, 0, b"\x00" * 8))
    # Close the client halves.
    for sid in stream_ids:
        c2s.extend(data_frame(sid, b"", end_stream=True))
    return [(C2S, bytes(c2s)), (S2C, bytes(s2c))], total_data


def _consume(chunks: list[tuple[Direction, bytes]], sizes: dict[Direction, int]) -> list:
    analyzer = OfflineAnalyzer()
    out: list = []
    for direction, blob in chunks:
        size = sizes[direction]
        for i in range(0, len(blob), size):
            out.extend(analyzer.feed(direction, blob[i:i + size]))
    analyzer.finish()
    return out


def _summary(records: list) -> tuple:
    return tuple(
        (
            type(r).__name__,
            r.direction.value,
            r.offset,
            getattr(r, "stream_id", None),
            getattr(r, "length", None),
            getattr(r, "old_value", None),
            getattr(r, "new_value", None),
            getattr(r, "cause", None),
        )
        for r in records
    )


@settings(max_examples=40, deadline=None)
@given(
    c2s_size=st.integers(min_value=1, max_value=77),
    s2c_size=st.integers(min_value=1, max_value=53),
)
def test_arbitrary_chunk_sizes_give_identical_records(
    c2s_size: int, s2c_size: int,
) -> None:
    chunks, _total = _recording()
    reference = _consume(chunks, {C2S: 1 << 20, S2C: 1 << 20})
    got = _consume(chunks, {C2S: c2s_size, S2C: s2c_size})
    assert _summary(got) == _summary(reference)


@settings(max_examples=20, deadline=None)
@given(seed=st.integers(min_value=0, max_value=10_000))
def test_random_cut_positions_are_invariant(seed: int) -> None:
    import random

    rng = random.Random(seed)
    chunks, total_data = _recording()

    def consume_random() -> list:
        analyzer = OfflineAnalyzer()
        out: list = []
        for direction, blob in chunks:
            i = 0
            while i < len(blob):
                step = rng.randint(1, 128)
                out.extend(analyzer.feed(direction, blob[i:i + step]))
                i += step
        analyzer.finish()
        return out

    reference = _consume(chunks, {C2S: 1 << 20, S2C: 1 << 20})
    assert _summary(consume_random()) == _summary(reference)

    # Window totals stay internally consistent: every DATA byte was counted.
    data_records = [r for r in reference if type(r).__name__ == "DataRecord"]
    assert sum(r.length for r in data_records if r.direction is C2S) == total_data
