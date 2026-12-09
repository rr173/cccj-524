"""
Tests for the per-server-connection request header quota.

The quota is configured via
``H2Configuration.request_header_list_size_limit`` (alias
``request_header_quota``). When enabled, an HPACK-valid initial request whose
RFC 7540 header-list size exceeds the quota is rejected with a
``RequestHeaderListSizeExceeded`` event and an automatic RST_STREAM, while
the connection and its other streams keep working and the HPACK compression
context is fully maintained. When disabled (the default) the legacy
connection-wide ``MAX_HEADER_LIST_SIZE`` behaviour is unchanged.
"""
from __future__ import annotations

import random

import pytest
from hpack.hpack import Decoder, Encoder
from hpack.table import table_entry_size
from hyperframe.frame import (
    ContinuationFrame,
    DataFrame,
    Frame,
    GoAwayFrame,
    HeadersFrame,
    RstStreamFrame,
    SettingsFrame,
)

import h2.config
import h2.connection
import h2.errors
import h2.events
import h2.exceptions
from hpack.struct import NeverIndexedHeaderTuple

QUOTA = 8 * 1024


def parse_frames(blob: bytes) -> list[Frame]:
    """Parse a concatenation of serialized HTTP/2 frames."""
    frames: list[Frame] = []
    pos = 0
    while pos < len(blob):
        frame, length = Frame.parse_frame_header(memoryview(blob[pos:pos + 9]))
        frame.parse_body(memoryview(blob[pos + 9:pos + 9 + length]))
        pos += 9 + length
        frames.append(frame)
    return frames


def server_connection(quota: int | None = QUOTA, **config_kwargs) -> h2.connection.H2Connection:
    """Build a server connection that has completed the preamble/settings exchange."""
    config = h2.config.H2Configuration(
        client_side=False,
        request_header_list_size_limit=quota,
        **config_kwargs,
    )
    conn = h2.connection.H2Connection(config=config)
    conn.initiate_connection()
    conn.receive_data(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
    settings = SettingsFrame(0)
    settings.settings = {}
    conn.receive_data(settings.serialize())
    conn.clear_outbound_data_buffer()
    return conn


def encode_literal_entry(name: bytes, value: bytes, encoder: Encoder | None = None) -> bytes:
    """Encode a single literal-with-incremental-indexing field (raw, no Huffman)."""
    enc = encoder or Encoder()
    return enc.encode([(name, value)], huffman=False)


def fragmented_headers(stream_id: int, block: bytes, chunk_sizes: list[int]) -> bytes:
    """
    Split a header block into one HEADERS frame followed by CONTINUATION
    frames using the given per-frame payload sizes (the last frame gets
    END_HEADERS).
    """
    pieces: list[bytes] = []
    pos = 0
    for size in chunk_sizes:
        pieces.append(block[pos:pos + size])
        pos += size
    assert pos == len(block) and all(pieces)

    frames: list[Frame] = []
    first = HeadersFrame(stream_id)
    first.data = pieces[0]
    if len(pieces) == 1:
        first.flags.add("END_HEADERS")
    frames.append(first)
    for index, piece in enumerate(pieces[1:], start=1):
        continuation = ContinuationFrame(stream_id)
        continuation.data = piece
        if index == len(pieces) - 1:
            continuation.flags.add("END_HEADERS")
        frames.append(continuation)
    return b"".join(frame.serialize() for frame in frames)


def whole_headers(stream_id: int, block: bytes, end_stream: bool = False) -> bytes:
    frame = HeadersFrame(stream_id)
    frame.data = block
    frame.flags.add("END_HEADERS")
    if end_stream:
        frame.flags.add("END_STREAM")
    return frame.serialize()


def chunked_feed(conn: h2.connection.H2Connection, blob: bytes, seed: int) -> list[h2.events.Event]:
    """Feed ``blob`` in deterministic random slices of at most 16 KiB."""
    rng = random.Random(seed)
    events: list[h2.events.Event] = []
    pos = 0
    while pos < len(blob):
        size = rng.randint(1, 16384)
        events.extend(conn.receive_data(blob[pos:pos + size]))
        pos += size
    return events


class TestConfiguration:
    def test_quota_disabled_by_default(self) -> None:
        config = h2.config.H2Configuration(client_side=False)
        assert config.request_header_list_size_limit is None
        assert config.request_header_quota is None

        conn = h2.connection.H2Connection(config=config)
        assert conn.request_header_list_size_limit is None
        assert conn.request_header_quota is None

    @pytest.mark.parametrize("value", [0, -1, -8192])
    def test_quota_must_be_positive_int(self, value: int) -> None:
        with pytest.raises(ValueError, match="positive integer"):
            h2.config.H2Configuration(request_header_list_size_limit=value)

    @pytest.mark.parametrize("value", ["8192", 8192.0, True, object()])
    def test_quota_must_be_int_or_none(self, value: object) -> None:
        with pytest.raises(ValueError, match="int or None"):
            h2.config.H2Configuration(request_header_list_size_limit=value)  # type: ignore[arg-type]

    def test_quota_accepts_none_and_reflects(self) -> None:
        config = h2.config.H2Configuration(request_header_list_size_limit=None)
        assert config.request_header_list_size_limit is None
        config.request_header_list_size_limit = 4096
        assert config.request_header_list_size_limit == 4096

    def test_request_header_quota_is_alias_kwarg(self) -> None:
        config = h2.config.H2Configuration(client_side=False, request_header_quota=8192)
        assert config.request_header_list_size_limit == 8192
        assert config.request_header_quota == 8192

    def test_header_list_size_limit_is_alias_kwarg(self) -> None:
        config = h2.config.H2Configuration(
            client_side=False, header_list_size_limit=2048,
        )
        assert config.request_header_list_size_limit == 2048
        assert config.header_list_size_limit == 2048
        conn = h2.connection.H2Connection(config=config)
        assert conn.header_list_size_limit == 2048
        conn.header_list_size_limit = 1024
        assert conn.request_header_list_size_limit == 1024
        assert config.request_header_quota == 1024

    def test_conflicting_alias_values_rejected(self) -> None:
        with pytest.raises(ValueError, match="must be the same value"):
            h2.config.H2Configuration(
                request_header_list_size_limit=8192,
                request_header_quota=4096,
            )

    def test_connection_attribute_setter(self) -> None:
        conn = h2.connection.H2Connection(
            config=h2.config.H2Configuration(client_side=False),
        )
        assert conn.request_header_list_size_limit is None
        conn.request_header_list_size_limit = 1234
        assert conn.request_header_list_size_limit == 1234
        assert conn.config.request_header_quota == 1234
        conn.request_header_quota = None
        assert conn.request_header_list_size_limit is None

    def test_event_aliases(self) -> None:
        assert h2.events.RequestHeaderQuotaExceeded is h2.events.RequestHeaderListSizeExceeded
        assert h2.events.HeaderListSizeExceeded is h2.events.RequestHeaderListSizeExceeded
        assert issubclass(h2.exceptions.HeaderCompressionError, h2.exceptions.ProtocolError)
        assert h2.exceptions.HeaderCompressionError.error_code is h2.errors.ErrorCodes.COMPRESSION_ERROR


class TestQuotaAcceptance:
    BASE_REQUEST = [
        (b":authority", b"example.com"),
        (b":path", b"/"),
        (b":scheme", b"https"),
        (b":method", b"GET"),
    ]

    def test_within_quota_request_delivered_normally(self, frame_factory) -> None:
        conn = server_connection(quota=8192)
        frame = frame_factory.build_headers_frame(
            self.BASE_REQUEST + [(b"x-small", b"hello")],
            stream_id=1,
        )
        events = conn.receive_data(frame.serialize())

        received = [e for e in events if isinstance(e, h2.events.RequestReceived)]
        assert len(received) == 1
        assert received[0].stream_id == 1
        assert dict(received[0].headers)[b"x-small"] == b"hello"
        assert not [e for e in events
                    if isinstance(e, h2.events.RequestHeaderListSizeExceeded)]

        outbound = parse_frames(conn.data_to_send())
        assert not [f for f in outbound if isinstance(f, (RstStreamFrame, GoAwayFrame))]

    def test_quota_boundary_exact_size_accepted(self) -> None:
        block = Encoder().encode(self.BASE_REQUEST + [(b"x-boundary", b"z" * 100)],
                                 huffman=False)
        decoded = Decoder().decode(block, raw=True)
        exact_size = sum(table_entry_size(n, v) for n, v in decoded)

        conn = server_connection(quota=exact_size)
        events = conn.receive_data(whole_headers(1, block, end_stream=True))
        assert [e for e in events if isinstance(e, h2.events.RequestReceived)]
        assert not [e for e in events
                    if isinstance(e, h2.events.RequestHeaderListSizeExceeded)]

        conn_smaller = server_connection(quota=exact_size - 1)
        events = conn_smaller.receive_data(whole_headers(1, block, end_stream=True))
        quota_events = [e for e in events
                        if isinstance(e, h2.events.RequestHeaderListSizeExceeded)]
        assert len(quota_events) == 1
        assert quota_events[0].limit == exact_size - 1
        assert quota_events[0].header_list_size == exact_size

    def test_over_quota_single_frame_resets_stream_with_reason(self) -> None:
        quota = 256
        conn = server_connection(quota=quota)

        # One 133-byte field insertion followed by eight indexed references to
        # dynamic index 62 (the inserted entry).
        prefix = encode_literal_entry(b"x", b"V" * 100)
        block = prefix + b"\xbe" * 8
        expected_size = 133 * 9  # insertion + 8 repeats

        events = conn.receive_data(whole_headers(3, block))
        quota_events = [e for e in events
                        if isinstance(e, h2.events.RequestHeaderListSizeExceeded)]
        assert len(quota_events) == 1
        event = quota_events[0]
        assert event.stream_id == 3
        assert event.limit == quota
        assert event.header_list_size == expected_size
        assert event.error_code is h2.errors.ErrorCodes.ENHANCE_YOUR_CALM
        assert event.remote_reset is False
        assert "quota" in event.reason
        assert "RequestHeaderListSizeExceeded" in repr(event)
        assert "stream_id:3" in repr(event)

        # The request headers were never delivered.
        assert not [e for e in events
                    if isinstance(e, (h2.events.RequestReceived, h2.events.DataReceived))
                    and e.stream_id == 3]

        outbound = parse_frames(conn.data_to_send())
        rsts = [f for f in outbound if isinstance(f, RstStreamFrame) and f.stream_id == 3]
        assert len(rsts) == 1
        assert rsts[0].error_code == h2.errors.ErrorCodes.ENHANCE_YOUR_CALM
        assert not [f for f in outbound if isinstance(f, GoAwayFrame)]
        # The stream is recorded as locally reset, so late frames are handled
        # by the normal closed-stream machinery.
        assert conn._stream_is_closed_by_reset(3)

    def test_rejected_request_body_is_not_delivered(self) -> None:
        conn = server_connection(quota=256)
        block = encode_literal_entry(b"x", b"V" * 100) + b"\xbe" * 8
        conn.receive_data(whole_headers(3, block))
        conn.clear_outbound_data_buffer()

        data = DataFrame(3)
        data.data = b"body"
        data.flags.add("END_STREAM")
        events = conn.receive_data(data.serialize())
        assert not [e for e in events if isinstance(e, h2.events.DataReceived)]
        outbound = parse_frames(conn.data_to_send())
        # A DATA frame on the reset stream triggers the usual STREAM_CLOSED RST.
        assert [f for f in outbound if isinstance(f, RstStreamFrame) and f.stream_id == 3]

    def test_literal_without_indexing_is_decoded(self) -> None:
        # Exercises the literal-no-index HPACK element branch (including the
        # never-indexed representation) through the quota-aware decoder.
        conn = server_connection(quota=8192)
        block = Encoder().encode(
            [
                (b":method", b"GET"),
                (b":path", b"/"),
                (b":scheme", b"http"),
                (b":authority", b"example.com"),
                NeverIndexedHeaderTuple(b"x-secret", b"do-not-index"),
            ],
            huffman=False,
        )
        events = conn.receive_data(whole_headers(1, block, end_stream=True))
        received = [e for e in events if isinstance(e, h2.events.RequestReceived)]
        assert len(received) == 1
        assert dict(received[0].headers)[b"x-secret"] == b"do-not-index"

    def test_fragmented_headers_continuation_arbitrary_splits(self) -> None:
        conn = server_connection(quota=8192)
        block = Encoder().encode(
            self.BASE_REQUEST + [(b"x-frag", b"y" * 300)],
            huffman=False,
        )
        # Deliberately awkward boundaries, including a 1-byte first payload.
        blob = fragmented_headers(1, block, [1, 7, 3, len(block) - 11])
        events = chunked_feed(conn, blob, seed=42)
        assert [e for e in events if isinstance(e, h2.events.RequestReceived)
                and e.stream_id == 1]
        assert not [e for e in events
                    if isinstance(e, h2.events.RequestHeaderListSizeExceeded)]

    def test_exactly_64_header_frames_accepted(self) -> None:
        conn = server_connection(quota=8192)
        block = Encoder().encode(
            self.BASE_REQUEST + [(b"x-long", b"y" * 1000)],
            huffman=False,
        )
        assert len(block) > 128
        # Split into exactly 64 non-empty pieces -> 1 HEADERS + 63 CONTINUATION.
        pieces = [block[i * len(block) // 64:(i + 1) * len(block) // 64]
                  for i in range(64)]
        assert all(pieces)
        blob = fragmented_headers(1, block, [len(p) for p in pieces])
        events = conn.receive_data(blob)
        assert [e for e in events if isinstance(e, h2.events.RequestReceived)]

    def test_more_than_64_header_frames_is_protocol_error(self) -> None:
        conn = server_connection(quota=8192)
        block = b"\x82" * 70  # 70 valid indexed fields
        # 65 frames carrying the 70 block bytes (60 one-byte + 5 two-byte).
        sizes = [1] * 60 + [2] * 5
        blob = fragmented_headers(1, block, sizes)
        with pytest.raises(h2.exceptions.ProtocolError, match="Too many continuation"):
            conn.receive_data(blob)
        goaway = [f for f in parse_frames(conn.data_to_send()) if isinstance(f, GoAwayFrame)]
        assert len(goaway) == 1

    def test_table_entry_added_after_quota_survives_and_is_referenced(self) -> None:
        """
        The rejected block adds a new dynamic-table entry only after the quota
        has been crossed; a later request on the same connection references
        that entry and is delivered.
        """
        quota = 256
        conn = server_connection(quota=quota)
        peer_encoder = Encoder()

        # Stream 1: an unrelated in-flight normal request.
        s1_block = peer_encoder.encode(
            [(b":method", b"POST"), (b":path", b"/upload"),
             (b":scheme", b"http"), (b":authority", b"127.0.0.1"),
             (b"content-length", b"5")],
            huffman=False,
        )
        conn.receive_data(whole_headers(1, s1_block))
        conn.clear_outbound_data_buffer()

        # Rejected stream 3 block: big indexed target first, many repeats to
        # cross the quota, then the trailing entry added after the crossing.
        big_insert = peer_encoder.encode([(b"x-huge", b"A" * 100)], huffman=False)
        repeats = b"\xbe" * 8
        trailing_insert = peer_encoder.encode([(b"late-entry", b"good")], huffman=False)
        rejected_block = big_insert + repeats + trailing_insert

        blob = fragmented_headers(3, rejected_block, [1, 5, len(rejected_block) - 6])
        events = chunked_feed(conn, blob, seed=7)
        quota_events = [e for e in events
                        if isinstance(e, h2.events.RequestHeaderListSizeExceeded)]
        assert len(quota_events) == 1 and quota_events[0].stream_id == 3

        # The shared decoder table must now expose the trailing entry at 62.
        assert conn.decoder.header_table.get_by_index(62) == (b"late-entry", b"good")

        # Stream 5 references the surviving trailing entry via the same encoder
        # state the peer used to build the rejected block.
        s5_block = peer_encoder.encode(
            [(b":method", b"GET"), (b":path", b"/"), (b":scheme", b"http"),
             (b":authority", b"127.0.0.1"), (b"late-entry", b"good")],
            huffman=False,
        )
        events5 = conn.receive_data(whole_headers(5, s5_block, end_stream=True))
        received5 = [e for e in events5 if isinstance(e, h2.events.RequestReceived)]
        assert len(received5) == 1 and received5[0].stream_id == 5
        assert dict(received5[0].headers)[b"late-entry"] == b"good"

        outbound = parse_frames(conn.data_to_send())
        assert not [f for f in outbound if isinstance(f, GoAwayFrame)]
        assert [f for f in outbound if isinstance(f, RstStreamFrame) and f.stream_id == 3]

        # The in-flight stream 1 can still finish its body and the server can
        # answer it.
        body = DataFrame(1)
        body.data = b"hello"
        body.flags.add("END_STREAM")
        body_events = conn.receive_data(body.serialize())
        assert [e for e in body_events if isinstance(e, h2.events.DataReceived)
                and e.data == b"hello"]
        conn.send_headers(1, [(b":status", b"200")])
        conn.send_data(1, b"world", end_stream=True)
        assert not [f for f in parse_frames(conn.data_to_send())
                    if isinstance(f, GoAwayFrame)]

    def test_full_scale_720k_repeated_fields_stays_stream_level(self) -> None:
        """
        Representative acceptance payload: 720000 indexed repetitions of a
        field carrying a 700-byte value (~503 MiB decoded list) plus a
        post-overflow dynamic entry. The implementation must reject with a
        stream reset without materialising the decoded list.
        """
        conn = server_connection(quota=QUOTA)
        peer_encoder = Encoder()
        big_insert = peer_encoder.encode([(b"x-huge", b"A" * 700)], huffman=False)
        trailing_insert = peer_encoder.encode([(b"late-entry", b"good")], huffman=False)
        block = big_insert + b"\xbe" * 720_000 + trailing_insert
        assert len(block) <= 768 * 1024

        blob = fragmented_headers(
            3, block, [16384] * (len(block) // 16384) + [len(block) % 16384],
        )
        events = chunked_feed(conn, blob, seed=20261209)
        quota_events = [e for e in events
                        if isinstance(e, h2.events.RequestHeaderListSizeExceeded)]
        assert len(quota_events) == 1
        event = quota_events[0]
        assert event.stream_id == 3
        assert event.header_list_size == 531_360_784
        assert event.limit == QUOTA
        assert conn.decoder.header_table.get_by_index(62) == (b"late-entry", b"good")

        outbound = parse_frames(conn.data_to_send())
        assert [f for f in outbound if isinstance(f, RstStreamFrame)
                and f.stream_id == 3 and f.error_code == h2.errors.ErrorCodes.ENHANCE_YOUR_CALM]
        assert not [f for f in outbound if isinstance(f, GoAwayFrame)]

        # A follow-up request referencing the post-overflow entry succeeds.
        follow = peer_encoder.encode(
            [(b":method", b"GET"), (b":path", b"/"), (b":scheme", b"http"),
             (b":authority", b"localhost"), (b"late-entry", b"good")],
            huffman=False,
        )
        follow_events = conn.receive_data(whole_headers(5, follow, end_stream=True))
        assert [e for e in follow_events if isinstance(e, h2.events.RequestReceived)]


class TestCompressionErrorsAfterQuota:
    @pytest.mark.parametrize("kind,bad", [
        ("invalid_index", b"\x80"),                       # indexed index 0
        ("truncated_literal", b"\x40\x0aab"),             # name length 10, 2 bytes
        ("bad_huffman", b"\x40\x81\xff"),                 # invalid Huffman symbol
    ])
    def test_malformed_after_quota_is_connection_error(self, kind: str, bad: bytes) -> None:
        conn = server_connection(quota=256)
        prefix = encode_literal_entry(b"x-huge", b"A" * 700)
        block = prefix + b"\xbe" * 20 + bad
        blob = fragmented_headers(7, block, [10, 100, len(block) - 110])

        with pytest.raises(h2.exceptions.HeaderCompressionError) as exc_info:
            chunked_feed(conn, blob, seed=3)
        assert isinstance(exc_info.value, h2.exceptions.ProtocolError)
        assert exc_info.value.error_code is h2.errors.ErrorCodes.COMPRESSION_ERROR

        goaway = [f for f in parse_frames(conn.data_to_send()) if isinstance(f, GoAwayFrame)]
        assert len(goaway) == 1
        assert goaway[0].error_code == h2.errors.ErrorCodes.COMPRESSION_ERROR

    def test_malformed_block_within_quota_also_compression_error(self) -> None:
        conn = server_connection(quota=8192)
        with pytest.raises(h2.exceptions.HeaderCompressionError):
            conn.receive_data(whole_headers(1, b"\x80"))
        goaway = [f for f in parse_frames(conn.data_to_send()) if isinstance(f, GoAwayFrame)]
        assert len(goaway) == 1
        assert goaway[0].error_code == h2.errors.ErrorCodes.COMPRESSION_ERROR

    def test_table_size_update_after_header_is_compression_error(self) -> None:
        conn = server_connection(quota=8192)
        # Valid indexed :method GET followed by a table-size update, which is
        # forbidden outside the start of a header block.
        with pytest.raises(h2.exceptions.HeaderCompressionError,
                           match="Table size update"):
            conn.receive_data(whole_headers(1, b"\x82\x20"))
        goaway = [f for f in parse_frames(conn.data_to_send()) if isinstance(f, GoAwayFrame)]
        assert len(goaway) == 1

    def test_leading_table_size_update_is_accepted(self) -> None:
        conn = server_connection(quota=8192)
        # 0x30 = table-size update to 16 (5-bit prefix value 16, 0x20 marker).
        # Then static-indexed :method/:path/:scheme and a literal :authority.
        # The authority entry (43 bytes) exceeds the shrunk 16-byte table, so
        # hpack simply does not store it; decoding still succeeds.
        block = b"\x30" + b"\x82\x84\x86" + b"\x41\x01x"
        events = conn.receive_data(whole_headers(1, block, end_stream=True))
        assert [e for e in events if isinstance(e, h2.events.RequestReceived)]


class TestScopeAndLegacyBehavior:
    def test_trailers_do_not_use_request_quota(self) -> None:
        """The quota applies only to initial requests, not trailer HEADERS."""
        conn = server_connection(quota=8192)
        request = Encoder().encode(
            [(b":method", b"POST"), (b":path", b"/"), (b":scheme", b"http"),
             (b":authority", b"example.com"), (b"content-length", b"3")],
            huffman=False,
        )
        conn.receive_data(whole_headers(1, request))

        body = DataFrame(1)
        body.data = b"abc"
        conn.receive_data(body.serialize())

        # ~16 KiB of decoded trailer fields: over the 8 KiB quota but under the
        # legacy 64 KiB list limit.
        trailer_headers = [(f"x-trail-{i}".encode(), b"v" * 40) for i in range(200)]
        trailer_block = Encoder().encode(trailer_headers, huffman=False)
        trailer_frame = HeadersFrame(1)
        trailer_frame.data = trailer_block
        trailer_frame.flags.add("END_HEADERS")
        trailer_frame.flags.add("END_STREAM")
        events = conn.receive_data(trailer_frame.serialize())

        trailers = [e for e in events if isinstance(e, h2.events.TrailersReceived)]
        assert len(trailers) == 1 and trailers[0].stream_id == 1
        assert not [e for e in events
                    if isinstance(e, h2.events.RequestHeaderListSizeExceeded)]

    def test_client_connection_quota_does_not_change_legacy_enforcement(self) -> None:
        config = h2.config.H2Configuration(
            client_side=True,
            request_header_list_size_limit=8192,
        )
        conn = h2.connection.H2Connection(config=config)
        conn.initiate_connection()
        conn.send_headers(
            stream_id=1,
            headers=[(b":method", b"GET"), (b":path", b"/"),
                     (b":scheme", b"https"), (b":authority", b"example.com")],
        )
        conn.send_headers(
            stream_id=3,
            headers=[(b":method", b"GET"), (b":path", b"/3"),
                     (b":scheme", b"https"), (b":authority", b"example.com")],
        )
        conn.clear_outbound_data_buffer()

        # Install the 4063-byte dynamic entry via a valid response on stream 1.
        setup = Encoder().encode(
            [(b":status", b"200"), (b"a", b"a" * 4063)],
            huffman=False,
        )
        conn.receive_data(whole_headers(1, setup))
        conn.clear_outbound_data_buffer()

        bomb = HeadersFrame(3)
        bomb.data = b"\xbe" * 2**14
        bomb.flags.add("END_HEADERS")
        with pytest.raises(h2.exceptions.DenialOfServiceError):
            conn.receive_data(bomb.serialize())
        goaway = [f for f in parse_frames(conn.data_to_send()) if isinstance(f, GoAwayFrame)]
        assert len(goaway) == 1
        assert goaway[0].error_code == h2.errors.ErrorCodes.ENHANCE_YOUR_CALM

    def test_quota_disabled_keeps_connection_wide_goaway(self) -> None:
        conn = h2.connection.H2Connection(
            config=h2.config.H2Configuration(client_side=False),
        )
        conn.initiate_connection()
        conn.receive_data(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
        conn.clear_outbound_data_buffer()

        setup = Encoder().encode(
            [(b":authority", b"example.com"), (b":path", b"/"),
             (b":scheme", b"https"), (b":method", b"GET"),
             (b"a", b"a" * 4063)],
            huffman=False,
        )
        conn.receive_data(whole_headers(1, setup))
        conn.clear_outbound_data_buffer()

        bomb = HeadersFrame(3)
        bomb.data = b"\xbe" * 2**14
        bomb.flags.add("END_HEADERS")
        with pytest.raises(h2.exceptions.DenialOfServiceError):
            conn.receive_data(bomb.serialize())
        goaway = [f for f in parse_frames(conn.data_to_send()) if isinstance(f, GoAwayFrame)]
        assert len(goaway) == 1
        assert goaway[0].error_code == h2.errors.ErrorCodes.ENHANCE_YOUR_CALM
