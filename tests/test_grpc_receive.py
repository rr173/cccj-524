"""
Tests for the optional server-side gRPC request body receive mode.

When ``H2Configuration.grpc_receive_mode`` is enabled on a server connection,
inbound requests whose initial headers carry a ``content-type`` of
``application/grpc`` have their request bodies reassembled into individual
gRPC messages (1-byte compression flag, which must be 0, followed by a 4-byte
big-endian length and the payload). The application receives one
``GrpcMessageReceived`` event per complete message, h2 acknowledges the
flow-controlled bytes of those streams itself, malformed or inadmissible
messages are rejected with a ``GrpcMessageError`` event and an automatic
``RST_STREAM``, and an optional connection-wide budget bounds the total
payload bytes of admitted and delivered-but-unreleased messages.
"""
from __future__ import annotations

import random

import pytest
from hpack.hpack import Encoder
from hyperframe.frame import (
    DataFrame,
    Frame,
    GoAwayFrame,
    HeadersFrame,
    RstStreamFrame,
    SettingsFrame,
    WindowUpdateFrame,
)

import h2.config
import h2.connection
import h2.errors
import h2.events
import h2.grpc

DEFAULT_WINDOW = 65535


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


def server_connection(
    *,
    mode: bool = True,
    max_message_size: int = 4 * 1024 * 1024,
    budget: int | None = None,
    **config_kwargs,
) -> h2.connection.H2Connection:
    """Build a server connection that has completed the preamble/settings exchange."""
    config = h2.config.H2Configuration(
        client_side=False,
        grpc_receive_mode=mode,
        grpc_max_message_size=max_message_size,
        grpc_message_budget=budget,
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


def request_headers(content_type: bytes | None = b"application/grpc") -> list[tuple[bytes, bytes]]:
    headers = [
        (b":method", b"POST"),
        (b":scheme", b"http"),
        (b":path", b"/pkg.Service/Method"),
        (b":authority", b"example.com"),
        (b"te", b"trailers"),
    ]
    if content_type is not None:
        headers.append((b"content-type", content_type))
    return headers


def grpc_message(payload: bytes, flag: int = 0, declared_length: int | None = None) -> bytes:
    """Serialize one gRPC message: flag byte, 4-byte big-endian length, payload."""
    length = len(payload) if declared_length is None else declared_length
    return bytes([flag]) + length.to_bytes(4, "big") + payload


def pattern_bytes(size: int, seed: int = 7) -> bytes:
    """A deterministic, easily verified byte pattern."""
    return bytes((seed + i * 31) % 256 for i in range(size))


def headers_bytes(encoder: Encoder, stream_id: int, headers, end_stream: bool = False) -> bytes:
    frame = HeadersFrame(stream_id)
    frame.data = encoder.encode(headers)
    frame.flags.add("END_HEADERS")
    if end_stream:
        frame.flags.add("END_STREAM")
    return frame.serialize()


def data_bytes(stream_id: int, data: bytes, end_stream: bool = False, pad_length: int | None = None) -> bytes:
    frame = DataFrame(stream_id)
    frame.data = data
    if end_stream:
        frame.flags.add("END_STREAM")
    if pad_length is not None:
        frame.flags.add("PADDED")
        frame.pad_length = pad_length
    return frame.serialize()


def trailers_bytes(encoder: Encoder, stream_id: int) -> bytes:
    return headers_bytes(
        encoder, stream_id, [(b"x-trailer", b"done")], end_stream=True,
    )


def grpc_events(events, event_type=h2.events.GrpcMessageReceived) -> list:
    return [e for e in events if isinstance(e, event_type)]


class ClientFlowControl:
    """
    Simulates the outbound flow-control view of a client sending DATA to the
    server: refuses to violate the advertised windows and applies the
    WINDOW_UPDATE frames the server emits.
    """

    def __init__(self) -> None:
        self.conn_window = DEFAULT_WINDOW
        self.stream_windows: dict[int, int] = {}
        self.total_conn_increment = 0
        self.total_stream_increments: dict[int, int] = {}

    def stream_window(self, stream_id: int) -> int:
        return self.stream_windows.setdefault(stream_id, DEFAULT_WINDOW)

    def send_data(
        self,
        conn: h2.connection.H2Connection,
        stream_id: int,
        data: bytes,
        end_stream: bool = False,
        pad_length: int | None = None,
    ) -> tuple[list[h2.events.Event], list[Frame]]:
        frame = DataFrame(stream_id)
        frame.data = data
        if end_stream:
            frame.flags.add("END_STREAM")
        if pad_length is not None:
            frame.flags.add("PADDED")
            frame.pad_length = pad_length
        flow_controlled = frame.flow_controlled_length
        assert flow_controlled <= self.conn_window, "connection window violated"
        assert flow_controlled <= self.stream_window(stream_id), "stream window violated"

        events = conn.receive_data(frame.serialize())
        self.conn_window -= flow_controlled
        self.stream_windows[stream_id] -= flow_controlled

        outbound = parse_frames(conn.data_to_send())
        for out_frame in outbound:
            if isinstance(out_frame, WindowUpdateFrame):
                if out_frame.stream_id == 0:
                    self.conn_window += out_frame.window_increment
                    self.total_conn_increment += out_frame.window_increment
                else:
                    self.stream_windows[out_frame.stream_id] = (
                        self.stream_window(out_frame.stream_id) + out_frame.window_increment
                    )
                    self.total_stream_increments[out_frame.stream_id] = (
                        self.total_stream_increments.get(out_frame.stream_id, 0)
                        + out_frame.window_increment
                    )
        return events, outbound

    def send_blob(
        self,
        conn: h2.connection.H2Connection,
        stream_id: int,
        blob: bytes,
        chunk_size: int = 16384,
        end_stream: bool = True,
    ) -> tuple[list[h2.events.Event], list[Frame]]:
        """Send a byte blob in DATA frames of at most ``chunk_size`` bytes."""
        events: list[h2.events.Event] = []
        outbound: list[Frame] = []
        pos = 0
        while pos < len(blob):
            chunk = blob[pos:pos + chunk_size]
            pos += len(chunk)
            chunk_events, chunk_outbound = self.send_data(
                conn, stream_id, chunk, end_stream=end_stream and pos >= len(blob),
            )
            events.extend(chunk_events)
            outbound.extend(chunk_outbound)
        return events, outbound


def assert_connection_window_exact(conn: h2.connection.H2Connection) -> None:
    """
    Every flow-controlled byte the connection received must be reflected
    exactly once: either already returned via a connection WINDOW_UPDATE or
    still pending in the window manager. No credit may be lost or duplicated.
    """
    manager = conn._inbound_flow_control_window_manager
    assert manager.current_window_size + manager._bytes_processed == DEFAULT_WINDOW


class TestConfiguration:
    def test_disabled_by_default(self) -> None:
        config = h2.config.H2Configuration(client_side=False)
        assert config.grpc_receive_mode is False
        assert config.grpc_max_message_size == 4 * 1024 * 1024
        assert config.grpc_message_budget is None

        conn = h2.connection.H2Connection(config=config)
        assert conn.grpc_receive_mode is False
        assert conn.grpc_max_message_size == 4 * 1024 * 1024
        assert conn.grpc_message_budget is None
        assert conn.grpc_budget_in_use == 0

    def test_mode_must_be_bool(self) -> None:
        with pytest.raises(ValueError, match="grpc_receive_mode must be a bool"):
            h2.config.H2Configuration(grpc_receive_mode="yes")  # type: ignore[arg-type]

    @pytest.mark.parametrize("value", [0, -1, -1024])
    def test_max_message_size_must_be_positive(self, value: int) -> None:
        with pytest.raises(ValueError, match="positive integer"):
            h2.config.H2Configuration(grpc_max_message_size=value)

    @pytest.mark.parametrize("value", ["1024", 1024.0, True, object()])
    def test_max_message_size_must_be_int(self, value: object) -> None:
        with pytest.raises(ValueError, match="must be an int"):
            h2.config.H2Configuration(grpc_max_message_size=value)  # type: ignore[arg-type]

    @pytest.mark.parametrize("value", [0, -1])
    def test_budget_must_be_positive(self, value: int) -> None:
        with pytest.raises(ValueError, match="positive integer"):
            h2.config.H2Configuration(grpc_message_budget=value)

    @pytest.mark.parametrize("value", ["1024", 1024.0, True, object()])
    def test_budget_must_be_int_or_none(self, value: object) -> None:
        with pytest.raises(ValueError, match="int or None"):
            h2.config.H2Configuration(grpc_message_budget=value)  # type: ignore[arg-type]

    def test_connection_properties_reflect_and_update(self) -> None:
        conn = h2.connection.H2Connection(
            config=h2.config.H2Configuration(client_side=False),
        )
        conn.grpc_receive_mode = True
        assert conn.grpc_receive_mode is True
        assert conn.config.grpc_receive_mode is True

        conn.grpc_max_message_size = 1024
        assert conn.grpc_max_message_size == 1024
        assert conn.config.grpc_max_message_size == 1024

        conn.grpc_message_budget = 4096
        assert conn.grpc_message_budget == 4096
        assert conn.config.grpc_message_budget == 4096
        conn.grpc_message_budget = None
        assert conn.grpc_message_budget is None

    def test_runtime_budget_change_applies_to_live_connection(self) -> None:
        conn = server_connection(budget=None)
        encoder = Encoder()
        conn.receive_data(headers_bytes(encoder, 1, request_headers()))
        # Admit a message of 100 bytes on stream 1.
        conn.receive_data(data_bytes(1, grpc_message(b"", declared_length=100)))
        assert conn.grpc_budget_in_use == 100

        # Tightening the budget below the in-use amount is allowed but only
        # takes effect as messages complete or are released.
        conn.grpc_message_budget = 120
        conn.receive_data(headers_bytes(encoder, 3, request_headers()))
        events = conn.receive_data(data_bytes(3, grpc_message(b"x" * 50)))
        errors = grpc_events(events, h2.events.GrpcMessageError)
        assert len(errors) == 1
        assert errors[0].kind is h2.grpc.GrpcErrorKind.BUDGET_EXHAUSTED

        # Loosening the budget again admits the same message on a new stream.
        conn.grpc_message_budget = 200
        conn.receive_data(headers_bytes(encoder, 5, request_headers()))
        events = conn.receive_data(data_bytes(5, grpc_message(b"x" * 50)))
        assert len(grpc_events(events)) == 1

    def test_error_kind_available_from_events_module(self) -> None:
        assert h2.events.GrpcErrorKind is h2.grpc.GrpcErrorKind
        assert issubclass(h2.events.GrpcMessageReceived, h2.events.Event)
        assert issubclass(h2.events.GrpcMessageError, h2.events.Event)


class TestMessageReassembly:
    def test_single_message_single_frame(self, frame_factory) -> None:
        conn = server_connection()
        conn.receive_data(
            frame_factory.build_headers_frame(request_headers(), stream_id=1).serialize(),
        )
        payload = pattern_bytes(100)
        events = conn.receive_data(data_bytes(1, grpc_message(payload), end_stream=True))

        received = grpc_events(events)
        assert len(received) == 1
        event = received[0]
        assert event.stream_id == 1
        assert event.message_id == 0
        assert event.data == payload
        assert event.stream_ended is not None
        assert "GrpcMessageReceived" in repr(event)
        assert "stream_id:1" in repr(event)

        # No raw DATA event leaks for a gRPC stream, and the normal end of the
        # request is still delivered as a StreamEnded event.
        assert not grpc_events(events, h2.events.DataReceived)
        ended = grpc_events(events, h2.events.StreamEnded)
        assert len(ended) == 1 and ended[0].stream_id == 1
        assert ended[0] is event.stream_ended

    def test_message_split_across_frames_and_network_chunks(self, frame_factory) -> None:
        conn = server_connection()
        conn.receive_data(
            frame_factory.build_headers_frame(request_headers(), stream_id=1).serialize(),
        )
        payload = pattern_bytes(1000)
        blob = grpc_message(payload)

        # Split the message across three DATA frames at awkward points,
        # including inside the 5-byte prefix, then feed the wire bytes in
        # small random network chunks.
        splits = [blob[:3], blob[3:500], blob[500:]]
        wire = b"".join(
            data_bytes(1, piece, end_stream=(index == 2))
            for index, piece in enumerate(splits)
        )
        rng = random.Random(1234)
        events: list[h2.events.Event] = []
        pos = 0
        while pos < len(wire):
            size = rng.randint(1, 17)
            events.extend(conn.receive_data(wire[pos:pos + size]))
            pos += size

        received = grpc_events(events)
        assert len(received) == 1
        assert received[0].data == payload
        assert received[0].stream_ended is not None

    def test_multiple_messages_in_one_frame_preserve_order(self, frame_factory) -> None:
        conn = server_connection()
        conn.receive_data(
            frame_factory.build_headers_frame(request_headers(), stream_id=1).serialize(),
        )
        payloads = [pattern_bytes(10, seed=i) for i in range(4)]
        blob = b"".join(grpc_message(p) for p in payloads)
        events = conn.receive_data(data_bytes(1, blob, end_stream=True))

        received = grpc_events(events)
        assert [e.message_id for e in received] == [0, 1, 2, 3]
        assert [e.data for e in received] == payloads
        # Only the final message of the request carries the stream end.
        assert [e.stream_ended for e in received[:-1]] == [None, None, None]
        assert received[-1].stream_ended is not None

    def test_empty_message_delivered(self, frame_factory) -> None:
        conn = server_connection()
        conn.receive_data(
            frame_factory.build_headers_frame(request_headers(), stream_id=1).serialize(),
        )
        events = conn.receive_data(
            data_bytes(1, grpc_message(b"") + grpc_message(b"x"), end_stream=True),
        )
        received = grpc_events(events)
        assert [e.data for e in received] == [b"", b"x"]

    def test_zero_length_end_stream_frame(self, frame_factory) -> None:
        conn = server_connection()
        conn.receive_data(
            frame_factory.build_headers_frame(request_headers(), stream_id=1).serialize(),
        )
        events = conn.receive_data(data_bytes(1, b"", end_stream=True))
        assert not grpc_events(events)
        assert len(grpc_events(events, h2.events.StreamEnded)) == 1

    def test_padded_frames_do_not_change_messages(self, frame_factory) -> None:
        conn = server_connection()
        conn.receive_data(
            frame_factory.build_headers_frame(request_headers(), stream_id=1).serialize(),
        )
        payload = pattern_bytes(50)
        blob = grpc_message(payload)
        # Two padded frames: padding bytes must not leak into the message.
        events = conn.receive_data(
            data_bytes(1, blob[:20], pad_length=13)
            + data_bytes(1, blob[20:], end_stream=True, pad_length=200),
        )
        received = grpc_events(events)
        assert len(received) == 1
        assert received[0].data == payload
        assert_connection_window_exact(conn)

    def test_trailers_end_request_after_complete_messages(self, frame_factory) -> None:
        conn = server_connection()
        encoder = frame_factory.encoder
        conn.receive_data(
            frame_factory.build_headers_frame(request_headers(), stream_id=1).serialize(),
        )
        payload = pattern_bytes(30)
        conn.receive_data(data_bytes(1, grpc_message(payload)))

        events = conn.receive_data(trailers_bytes(encoder, 1))
        trailers = grpc_events(events, h2.events.TrailersReceived)
        assert len(trailers) == 1
        assert trailers[0].stream_ended is not None
        assert dict(trailers[0].headers)[b"x-trailer"] == b"done"
        assert not grpc_events(events, h2.events.GrpcMessageError)

    def test_headers_end_stream_grpc_request_needs_no_body(self, frame_factory) -> None:
        conn = server_connection()
        events = conn.receive_data(
            frame_factory.build_headers_frame(
                request_headers(), flags=["END_STREAM"], stream_id=1,
            ).serialize(),
        )
        received = grpc_events(events, h2.events.RequestReceived)
        assert len(received) == 1
        assert received[0].stream_ended is not None
        assert not grpc_events(events, h2.events.GrpcMessageError)

    def test_interleaved_streams_keep_independent_order(self, frame_factory) -> None:
        conn = server_connection()
        for stream_id in (1, 3):
            conn.receive_data(
                frame_factory.build_headers_frame(request_headers(), stream_id=stream_id).serialize(),
            )
        payloads = {
            1: [pattern_bytes(10, seed=1), pattern_bytes(20, seed=2)],
            3: [pattern_bytes(30, seed=3), pattern_bytes(40, seed=4)],
        }
        blobs = {
            stream_id: b"".join(grpc_message(p) for p in payloads[stream_id])
            for stream_id in (1, 3)
        }
        # Interleave fragments of the two streams arbitrarily: each first
        # fragment carries exactly one complete message (5-byte prefix plus
        # payload), the remainder completes the second message.
        events: list[h2.events.Event] = []
        events += conn.receive_data(data_bytes(1, blobs[1][:15]))
        events += conn.receive_data(data_bytes(3, blobs[3][:35]))
        events += conn.receive_data(data_bytes(1, blobs[1][15:], end_stream=True))
        events += conn.receive_data(data_bytes(3, blobs[3][35:], end_stream=True))

        received = grpc_events(events)
        assert [(e.stream_id, e.message_id) for e in received] == [
            (1, 0), (3, 0), (1, 1), (3, 1),
        ]
        assert [e.data for e in received] == [
            payloads[1][0], payloads[3][0], payloads[1][1], payloads[3][1],
        ]

    def test_message_ids_restart_per_stream(self, frame_factory) -> None:
        conn = server_connection()
        for stream_id in (1, 3):
            conn.receive_data(
                frame_factory.build_headers_frame(request_headers(), stream_id=stream_id).serialize(),
            )
            events = conn.receive_data(
                data_bytes(stream_id, grpc_message(b"a") + grpc_message(b"b"), end_stream=True),
            )
            received = grpc_events(events)
            assert [(e.stream_id, e.message_id) for e in received] == [
                (stream_id, 0), (stream_id, 1),
            ]

    def test_header_encoding_does_not_affect_detection(self) -> None:
        conn = server_connection(header_encoding="utf-8")
        encoder = Encoder()
        events = conn.receive_data(headers_bytes(encoder, 1, request_headers()))
        received = grpc_events(events, h2.events.RequestReceived)
        assert dict(received[0].headers)["content-type"] == "application/grpc"

        events = conn.receive_data(data_bytes(1, grpc_message(b"hi"), end_stream=True))
        assert len(grpc_events(events)) == 1
        assert not grpc_events(events, h2.events.DataReceived)


class TestContentTypeMatching:
    @pytest.mark.parametrize("content_type", [
        b"application/grpc",
        b"application/grpc+proto",
        b"application/grpc+json",
        b"application/grpc;charset=utf-8",
        b"application/grpc; charset=utf-8",
        b"Application/GRPC",
    ])
    def test_grpc_content_types_enter_receive_mode(self, frame_factory, content_type: bytes) -> None:
        conn = server_connection()
        conn.receive_data(
            frame_factory.build_headers_frame(
                request_headers(content_type), stream_id=1,
            ).serialize(),
        )
        events = conn.receive_data(data_bytes(1, grpc_message(b"m"), end_stream=True))
        assert len(grpc_events(events)) == 1
        assert not grpc_events(events, h2.events.DataReceived)

    @pytest.mark.parametrize("headers", [
        request_headers(b"application/grpc-web"),
        request_headers(b"application/grpc-web+proto"),
        request_headers(b"application/grpcish"),
        request_headers(b"text/plain"),
        request_headers(None),
    ])
    def test_non_grpc_requests_keep_raw_data_events(self, frame_factory, headers) -> None:
        conn = server_connection()
        conn.receive_data(
            frame_factory.build_headers_frame(headers, stream_id=1).serialize(),
        )
        events = conn.receive_data(data_bytes(1, grpc_message(b"m"), end_stream=True))
        data = grpc_events(events, h2.events.DataReceived)
        assert len(data) == 1
        assert data[0].data == grpc_message(b"m")
        assert not grpc_events(events)

    def test_mode_disabled_keeps_raw_data_events(self, frame_factory) -> None:
        conn = server_connection(mode=False)
        conn.receive_data(
            frame_factory.build_headers_frame(request_headers(), stream_id=1).serialize(),
        )
        events = conn.receive_data(data_bytes(1, grpc_message(b"m"), end_stream=True))
        data = grpc_events(events, h2.events.DataReceived)
        assert len(data) == 1
        assert not grpc_events(events)

    def test_client_side_connection_never_enters_receive_mode(self) -> None:
        config = h2.config.H2Configuration(client_side=True, grpc_receive_mode=True)
        conn = h2.connection.H2Connection(config=config)
        conn.initiate_connection()
        conn.send_headers(
            stream_id=1,
            headers=[(b":method", b"POST"), (b":path", b"/"),
                     (b":scheme", b"https"), (b":authority", b"example.com")],
        )
        conn.clear_outbound_data_buffer()

        encoder = Encoder()
        response = headers_bytes(
            encoder, 1,
            [(b":status", b"200"), (b"content-type", b"application/grpc")],
        )
        conn.receive_data(response)
        events = conn.receive_data(data_bytes(1, grpc_message(b"m"), end_stream=True))
        data = grpc_events(events, h2.events.DataReceived)
        assert len(data) == 1
        assert not grpc_events(events)


class TestMessageFailures:
    def test_unsupported_compression_flag_resets_stream(self, frame_factory) -> None:
        conn = server_connection()
        conn.receive_data(
            frame_factory.build_headers_frame(request_headers(), stream_id=1).serialize(),
        )
        events = conn.receive_data(data_bytes(1, grpc_message(b"payload", flag=1)))

        errors = grpc_events(events, h2.events.GrpcMessageError)
        assert len(errors) == 1
        error = errors[0]
        assert error.stream_id == 1
        assert error.kind is h2.events.GrpcErrorKind.UNSUPPORTED_COMPRESSION
        assert error.error_code is h2.errors.ErrorCodes.PROTOCOL_ERROR
        assert error.remote_reset is False
        assert "compression" in error.reason
        assert "GrpcMessageError" in repr(error)
        assert "stream_id:1" in repr(error)

        outbound = parse_frames(conn.data_to_send())
        rsts = [f for f in outbound if isinstance(f, RstStreamFrame) and f.stream_id == 1]
        assert len(rsts) == 1
        assert rsts[0].error_code == h2.errors.ErrorCodes.PROTOCOL_ERROR
        assert not [f for f in outbound if isinstance(f, GoAwayFrame)]
        # The failed request is not reported as ended.
        assert not grpc_events(events, h2.events.StreamEnded)
        assert_connection_window_exact(conn)

    def test_complete_messages_before_error_still_delivered(self, frame_factory) -> None:
        conn = server_connection()
        conn.receive_data(
            frame_factory.build_headers_frame(request_headers(), stream_id=1).serialize(),
        )
        first = grpc_message(b"good")
        blob = first + grpc_message(b"bad", flag=1)
        events = conn.receive_data(data_bytes(1, blob))

        received = grpc_events(events)
        assert len(received) == 1
        assert received[0].data == b"good"
        errors = grpc_events(events, h2.events.GrpcMessageError)
        assert len(errors) == 1
        assert errors[0].kind is h2.events.GrpcErrorKind.UNSUPPORTED_COMPRESSION

    def test_declared_length_over_limit_resets_stream(self, frame_factory) -> None:
        conn = server_connection(max_message_size=100)
        conn.receive_data(
            frame_factory.build_headers_frame(request_headers(), stream_id=1).serialize(),
        )
        events = conn.receive_data(
            data_bytes(1, grpc_message(b"x" * 50, declared_length=101)),
        )
        errors = grpc_events(events, h2.events.GrpcMessageError)
        assert len(errors) == 1
        assert errors[0].kind is h2.events.GrpcErrorKind.MESSAGE_TOO_LARGE
        assert errors[0].error_code is h2.errors.ErrorCodes.ENHANCE_YOUR_CALM
        assert "101" in errors[0].reason
        assert "100" in errors[0].reason

        outbound = parse_frames(conn.data_to_send())
        rsts = [f for f in outbound if isinstance(f, RstStreamFrame) and f.stream_id == 1]
        assert len(rsts) == 1
        assert rsts[0].error_code == h2.errors.ErrorCodes.ENHANCE_YOUR_CALM

        # The limit is inclusive: exactly 100 bytes is fine on the next stream.
        conn.receive_data(
            frame_factory.build_headers_frame(request_headers(), stream_id=3).serialize(),
        )
        events = conn.receive_data(
            data_bytes(3, grpc_message(b"y" * 100), end_stream=True),
        )
        assert len(grpc_events(events)) == 1

    def test_incomplete_message_at_data_end_resets_stream(self, frame_factory) -> None:
        conn = server_connection()
        conn.receive_data(
            frame_factory.build_headers_frame(request_headers(), stream_id=1).serialize(),
        )
        # Declares 100 bytes but only 60 arrive before END_STREAM.
        events = conn.receive_data(
            data_bytes(1, grpc_message(b"x" * 60, declared_length=100), end_stream=True),
        )
        errors = grpc_events(events, h2.events.GrpcMessageError)
        assert len(errors) == 1
        assert errors[0].kind is h2.events.GrpcErrorKind.INCOMPLETE_MESSAGE
        assert errors[0].error_code is h2.errors.ErrorCodes.PROTOCOL_ERROR
        assert "100" in errors[0].reason
        assert not grpc_events(events, h2.events.StreamEnded)

        outbound = parse_frames(conn.data_to_send())
        rsts = [f for f in outbound if isinstance(f, RstStreamFrame) and f.stream_id == 1]
        assert len(rsts) == 1
        # The incomplete message's budget reservation was returned.
        assert conn.grpc_budget_in_use == 0
        assert_connection_window_exact(conn)

    def test_partial_prefix_at_end_is_incomplete(self, frame_factory) -> None:
        conn = server_connection()
        conn.receive_data(
            frame_factory.build_headers_frame(request_headers(), stream_id=1).serialize(),
        )
        events = conn.receive_data(
            data_bytes(1, grpc_message(b"ok") + b"\x00\x00\x00", end_stream=True),
        )
        received = grpc_events(events)
        assert len(received) == 1 and received[0].data == b"ok"
        errors = grpc_events(events, h2.events.GrpcMessageError)
        assert len(errors) == 1
        assert errors[0].kind is h2.events.GrpcErrorKind.INCOMPLETE_MESSAGE
        assert "prefix" in errors[0].reason

    def test_incomplete_message_at_trailers_resets_stream(self, frame_factory) -> None:
        conn = server_connection()
        encoder = frame_factory.encoder
        conn.receive_data(
            frame_factory.build_headers_frame(request_headers(), stream_id=1).serialize(),
        )
        conn.receive_data(data_bytes(1, grpc_message(b"x" * 10, declared_length=50)))

        events = conn.receive_data(trailers_bytes(encoder, 1))
        errors = grpc_events(events, h2.events.GrpcMessageError)
        assert len(errors) == 1
        assert errors[0].kind is h2.events.GrpcErrorKind.INCOMPLETE_MESSAGE
        # The failed request is not reported as normally ended: no trailers
        # and no StreamEnded are delivered.
        assert not grpc_events(events, h2.events.TrailersReceived)
        assert not grpc_events(events, h2.events.StreamEnded)

        outbound = parse_frames(conn.data_to_send())
        rsts = [f for f in outbound if isinstance(f, RstStreamFrame) and f.stream_id == 1]
        assert len(rsts) == 1
        assert conn.grpc_budget_in_use == 0

    def test_failed_stream_does_not_affect_others(self, frame_factory) -> None:
        conn = server_connection()
        for stream_id in (1, 3):
            conn.receive_data(
                frame_factory.build_headers_frame(request_headers(), stream_id=stream_id).serialize(),
            )
        # Stream 1 fails; stream 3 keeps going in the same connection.
        conn.receive_data(data_bytes(1, grpc_message(b"bad", flag=7)))
        events = conn.receive_data(data_bytes(3, grpc_message(b"fine"), end_stream=True))
        assert len(grpc_events(events)) == 1
        assert not grpc_events(events, h2.events.GrpcMessageError)

        # Late DATA on the failed stream triggers the closed-stream
        # machinery: another RST_STREAM, no events, exact window accounting.
        events = conn.receive_data(data_bytes(1, b"late data"))
        assert not grpc_events(events)
        assert not grpc_events(events, h2.events.DataReceived)
        outbound = parse_frames(conn.data_to_send())
        assert [f for f in outbound if isinstance(f, RstStreamFrame) and f.stream_id == 1]
        assert_connection_window_exact(conn)

        # The server can still respond on the healthy stream.
        conn.send_headers(3, [(b":status", b"200"), (b"content-type", b"application/grpc")])
        conn.send_data(3, grpc_message(b"response"), end_stream=True)
        outbound = parse_frames(conn.data_to_send())
        assert not [f for f in outbound if isinstance(f, GoAwayFrame)]


class TestBudget:
    def test_admission_charges_declared_length_immediately(self, frame_factory) -> None:
        conn = server_connection(budget=1000)
        conn.receive_data(
            frame_factory.build_headers_frame(request_headers(), stream_id=1).serialize(),
        )
        # Only the 5-byte prefix has arrived: the declared 800 bytes are
        # already charged even though no payload was received.
        conn.receive_data(data_bytes(1, grpc_message(b"", declared_length=800)))
        assert conn.grpc_budget_in_use == 800

        events = conn.receive_data(data_bytes(1, b"x" * 800, end_stream=True))
        assert len(grpc_events(events)) == 1
        # Delivered but unreleased: still charged.
        assert conn.grpc_budget_in_use == 800

        conn.release_grpc_message(1, 0)
        assert conn.grpc_budget_in_use == 0

    def test_budget_exhaustion_rejects_and_resets(self, frame_factory) -> None:
        conn = server_connection(budget=100)
        conn.receive_data(
            frame_factory.build_headers_frame(request_headers(), stream_id=1).serialize(),
        )
        conn.receive_data(data_bytes(1, grpc_message(b"x" * 60)))

        conn.receive_data(
            frame_factory.build_headers_frame(request_headers(), stream_id=3).serialize(),
        )
        events = conn.receive_data(data_bytes(3, grpc_message(b"y" * 41)))
        errors = grpc_events(events, h2.events.GrpcMessageError)
        assert len(errors) == 1
        assert errors[0].stream_id == 3
        assert errors[0].kind is h2.events.GrpcErrorKind.BUDGET_EXHAUSTED
        assert errors[0].error_code is h2.errors.ErrorCodes.ENHANCE_YOUR_CALM
        assert "budget" in errors[0].reason

        outbound = parse_frames(conn.data_to_send())
        rsts = [f for f in outbound if isinstance(f, RstStreamFrame) and f.stream_id == 3]
        assert len(rsts) == 1
        assert rsts[0].error_code == h2.errors.ErrorCodes.ENHANCE_YOUR_CALM

        # Exactly fitting is admissible: 60 in use, 40 free.
        conn.receive_data(
            frame_factory.build_headers_frame(request_headers(), stream_id=5).serialize(),
        )
        events = conn.receive_data(data_bytes(5, grpc_message(b"z" * 40), end_stream=True))
        assert len(grpc_events(events)) == 1
        assert conn.grpc_budget_in_use == 100

    def test_release_in_any_order_and_double_release(self, frame_factory) -> None:
        conn = server_connection(budget=100)
        conn.receive_data(
            frame_factory.build_headers_frame(request_headers(), stream_id=1).serialize(),
        )
        events = conn.receive_data(
            data_bytes(1, grpc_message(b"a" * 30) + grpc_message(b"b" * 20), end_stream=True),
        )
        received = grpc_events(events)
        assert [e.message_id for e in received] == [0, 1]
        assert conn.grpc_budget_in_use == 50

        conn.release_grpc_message(1, 1)
        assert conn.grpc_budget_in_use == 30
        # Releasing the same message twice does not return extra budget.
        conn.release_grpc_message(1, 1)
        assert conn.grpc_budget_in_use == 30
        # Unknown messages are a no-op.
        conn.release_grpc_message(1, 99)
        conn.release_grpc_message(7, 0)
        assert conn.grpc_budget_in_use == 30

        conn.release_grpc_message(1, 0)
        assert conn.grpc_budget_in_use == 0

    def test_stream_end_keeps_delivered_messages_charged(self, frame_factory) -> None:
        conn = server_connection(budget=100)
        conn.receive_data(
            frame_factory.build_headers_frame(request_headers(), stream_id=1).serialize(),
        )
        events = conn.receive_data(data_bytes(1, grpc_message(b"x" * 70), end_stream=True))
        assert len(grpc_events(events)) == 1
        assert conn.grpc_budget_in_use == 70

        # A 40-byte message on a new stream does not fit while the delivered
        # message is unreleased.
        conn.receive_data(
            frame_factory.build_headers_frame(request_headers(), stream_id=3).serialize(),
        )
        events = conn.receive_data(data_bytes(3, grpc_message(b"y" * 40)))
        assert len(grpc_events(events, h2.events.GrpcMessageError)) == 1

        conn.release_grpc_message(1, 0)
        assert conn.grpc_budget_in_use == 0

        conn.receive_data(
            frame_factory.build_headers_frame(request_headers(), stream_id=5).serialize(),
        )
        events = conn.receive_data(data_bytes(5, grpc_message(b"y" * 40), end_stream=True))
        assert len(grpc_events(events)) == 1

    def test_peer_reset_frees_pending_but_not_delivered(self, frame_factory) -> None:
        conn = server_connection(budget=1000)
        conn.receive_data(
            frame_factory.build_headers_frame(request_headers(), stream_id=1).serialize(),
        )
        # One complete message (delivered, 100 bytes) and one incomplete
        # message (pending, declared 500 bytes, 200 received).
        blob = grpc_message(b"a" * 100) + grpc_message(b"b" * 200, declared_length=500)
        conn.receive_data(data_bytes(1, blob))
        assert conn.grpc_budget_in_use == 600

        rst = RstStreamFrame(1)
        rst.error_code = h2.errors.ErrorCodes.CANCEL
        events = conn.receive_data(rst.serialize())
        assert len(grpc_events(events, h2.events.StreamReset)) == 1
        # The pending reservation is freed; the delivered message stays
        # charged until the application releases it.
        assert conn.grpc_budget_in_use == 100

        conn.release_grpc_message(1, 0)
        assert conn.grpc_budget_in_use == 0

    def test_local_reset_frees_pending(self, frame_factory) -> None:
        conn = server_connection(budget=1000)
        conn.receive_data(
            frame_factory.build_headers_frame(request_headers(), stream_id=1).serialize(),
        )
        conn.receive_data(data_bytes(1, grpc_message(b"b" * 200, declared_length=500)))
        assert conn.grpc_budget_in_use == 500

        conn.reset_stream(1)
        assert conn.grpc_budget_in_use == 0
        outbound = parse_frames(conn.data_to_send())
        assert [f for f in outbound if isinstance(f, RstStreamFrame) and f.stream_id == 1]

    def test_empty_message_fits_full_budget(self, frame_factory) -> None:
        conn = server_connection(budget=50)
        conn.receive_data(
            frame_factory.build_headers_frame(request_headers(), stream_id=1).serialize(),
        )
        conn.receive_data(data_bytes(1, grpc_message(b"x" * 50)))
        assert conn.grpc_budget_in_use == 50

        # A zero-length message charges nothing, so it is admitted even with
        # the budget exactly full.
        conn.receive_data(
            frame_factory.build_headers_frame(request_headers(), stream_id=3).serialize(),
        )
        events = conn.receive_data(data_bytes(3, grpc_message(b""), end_stream=True))
        received = grpc_events(events)
        assert len(received) == 1
        assert received[0].data == b""
        assert conn.grpc_budget_in_use == 50

    def test_no_budget_allows_unlimited_messages(self, frame_factory) -> None:
        conn = server_connection(budget=None)
        conn.receive_data(
            frame_factory.build_headers_frame(request_headers(), stream_id=1).serialize(),
        )
        payload = pattern_bytes(300_000)
        flow = ClientFlowControl()
        events, _ = flow.send_blob(conn, 1, grpc_message(payload), end_stream=True)
        assert len(grpc_events(events)) == 1
        assert conn.grpc_budget_in_use == 300_000
        conn.release_grpc_message(1, 0)
        assert conn.grpc_budget_in_use == 0

    def test_release_without_mode_is_noop(self) -> None:
        conn = server_connection(mode=False)
        conn.release_grpc_message(1, 0)
        assert conn.grpc_budget_in_use == 0


class TestFlowControl:
    def test_grpc_streams_are_auto_acknowledged(self, frame_factory) -> None:
        conn = server_connection()
        conn.receive_data(
            frame_factory.build_headers_frame(request_headers(), stream_id=1).serialize(),
        )
        flow = ClientFlowControl()
        payload = pattern_bytes(40_000)
        events, _ = flow.send_blob(conn, 1, grpc_message(payload))
        assert len(grpc_events(events)) == 1
        # The application did not acknowledge anything: h2 returned the
        # consumed window itself once the threshold was crossed.
        assert flow.total_conn_increment > 0
        assert flow.total_stream_increments.get(1, 0) > 0
        assert_connection_window_exact(conn)

    def test_normal_streams_are_not_auto_acknowledged(self, frame_factory) -> None:
        conn = server_connection()
        conn.receive_data(
            frame_factory.build_headers_frame(
                request_headers(content_type=None), stream_id=1,
            ).serialize(),
        )
        events = conn.receive_data(data_bytes(1, b"x" * 10_000))
        assert len(grpc_events(events, h2.events.DataReceived)) == 1
        # No WINDOW_UPDATE is emitted until the application acknowledges.
        outbound = parse_frames(conn.data_to_send())
        assert not [f for f in outbound if isinstance(f, WindowUpdateFrame)]
        manager = conn._inbound_flow_control_window_manager
        assert manager._bytes_processed == 0

        conn.acknowledge_received_data(10_000, 1)
        assert manager._bytes_processed == 10_000

    def test_rejected_streams_keep_connection_window_exact(self, frame_factory) -> None:
        conn = server_connection(budget=10)
        conn.receive_data(
            frame_factory.build_headers_frame(request_headers(), stream_id=1).serialize(),
        )
        flow = ClientFlowControl()
        # The message does not fit the tiny budget: rejected at the prefix,
        # but the client keeps sending the in-flight payload afterwards.
        blob = grpc_message(b"z" * 1000)
        events, _ = flow.send_data(conn, 1, blob[:500])
        errors = grpc_events(events, h2.events.GrpcMessageError)
        assert len(errors) == 1
        assert errors[0].kind is h2.events.GrpcErrorKind.BUDGET_EXHAUSTED

        events, _ = flow.send_data(conn, 1, blob[500:], end_stream=True)
        assert not grpc_events(events)
        assert_connection_window_exact(conn)

    def test_padded_frames_are_fully_acknowledged(self, frame_factory) -> None:
        conn = server_connection()
        conn.receive_data(
            frame_factory.build_headers_frame(request_headers(), stream_id=1).serialize(),
        )
        flow = ClientFlowControl()
        blob = grpc_message(pattern_bytes(100))
        flow.send_data(conn, 1, blob, end_stream=True, pad_length=255)
        # The padding counted against the connection window and was returned
        # by h2's own acknowledgement.
        assert_connection_window_exact(conn)


class TestAcceptanceScenario:
    def test_large_message_budget_lifecycle(self, frame_factory) -> None:
        """
        The headline scenario: with default HTTP/2 windows, a 128 KiB
        connection budget and a 112 KiB per-message limit, a 96 KiB message
        is received while normal requests proceed; a 48 KiB message on
        another stream is rejected while the first is incomplete and while it
        is delivered-but-unreleased, and accepted on a fresh stream after the
        first message is released. Reset streams never corrupt the connection
        window.
        """
        budget = 128 * 1024
        conn = server_connection(
            max_message_size=112 * 1024,
            budget=budget,
        )
        encoder = frame_factory.encoder
        flow = ClientFlowControl()

        # Stream 1: the gRPC request that will carry the 96 KiB message.
        conn.receive_data(headers_bytes(encoder, 1, request_headers()))

        # Stream 3: an ordinary non-gRPC request on the same connection.
        conn.receive_data(
            headers_bytes(encoder, 3, request_headers(content_type=None)),
        )
        normal_events = conn.receive_data(data_bytes(3, b"hello world"))
        normal_data = grpc_events(normal_events, h2.events.DataReceived)
        assert len(normal_data) == 1
        # Normal streams are acknowledged by the application as usual.
        conn.acknowledge_received_data(11, 3)
        conn.clear_outbound_data_buffer()

        # The 96 KiB message starts: only part of it fits the default window
        # before h2's own WINDOW_UPDATEs let the client continue.
        big_payload = pattern_bytes(96 * 1024)
        big_blob = grpc_message(big_payload)
        first_part = big_blob[:40_000]
        events, _ = flow.send_blob(conn, 1, first_part, end_stream=False)
        assert not grpc_events(events)
        # Admitted but incomplete: charged at the declared length.
        assert conn.grpc_budget_in_use == 96 * 1024 + 0  # prefix not charged
        assert conn.grpc_budget_in_use == len(big_payload)

        # While it is incomplete, a 48 KiB message on stream 5 is rejected.
        small_payload = pattern_bytes(48 * 1024, seed=3)
        small_blob = grpc_message(small_payload)
        conn.receive_data(headers_bytes(encoder, 5, request_headers()))
        events, outbound = flow.send_data(conn, 5, small_blob[:100])
        errors = grpc_events(events, h2.events.GrpcMessageError)
        assert len(errors) == 1
        assert errors[0].stream_id == 5
        assert errors[0].kind is h2.events.GrpcErrorKind.BUDGET_EXHAUSTED
        assert [f for f in outbound if isinstance(f, RstStreamFrame) and f.stream_id == 5]
        # The rest of the rejected message was already in flight: it is
        # absorbed by the closed-stream machinery without corrupting windows.
        events, _ = flow.send_blob(conn, 5, small_blob[100:30_000], end_stream=False)
        assert not grpc_events(events)
        assert_connection_window_exact(conn)

        # Finish the 96 KiB message; h2's auto-acknowledgement kept the
        # default-window client unblocked throughout.
        events, _ = flow.send_blob(conn, 1, big_blob[40_000:], end_stream=True)
        received = grpc_events(events)
        assert len(received) == 1
        assert received[0].data == big_payload
        assert received[0].stream_ended is not None
        assert flow.total_conn_increment > 0
        assert flow.total_stream_increments.get(1, 0) > 0
        # Delivered but not yet released: still charged.
        assert conn.grpc_budget_in_use == len(big_payload)

        # While delivered-but-unreleased, the 48 KiB message is still
        # rejected, now on stream 7.
        conn.receive_data(headers_bytes(encoder, 7, request_headers()))
        events, outbound = flow.send_data(conn, 7, small_blob[:100])
        errors = grpc_events(events, h2.events.GrpcMessageError)
        assert len(errors) == 1
        assert errors[0].kind is h2.events.GrpcErrorKind.BUDGET_EXHAUSTED
        assert [f for f in outbound if isinstance(f, RstStreamFrame) and f.stream_id == 7]

        # Releasing the first message admits the same message on a new stream.
        conn.release_grpc_message(1, 0)
        assert conn.grpc_budget_in_use == 0
        conn.receive_data(headers_bytes(encoder, 9, request_headers()))
        events, _ = flow.send_blob(conn, 9, small_blob, end_stream=True)
        received = grpc_events(events)
        assert len(received) == 1
        assert received[0].data == small_payload
        assert received[0].stream_ended is not None

        # The ordinary request can still be answered, and the connection
        # window was returned exactly once for every byte ever received,
        # including the bytes of the rejected streams.
        conn.send_headers(3, [(b":status", b"200")])
        conn.send_data(3, b"response", end_stream=True)
        outbound = parse_frames(conn.data_to_send())
        assert not [f for f in outbound if isinstance(f, GoAwayFrame)]
        assert_connection_window_exact(conn)


class TestEndToEnd:
    def test_two_h2_stacks_exchange_grpc_messages(self) -> None:
        """
        A hyper-h2 client and a hyper-h2 server in gRPC receive mode exchange
        a 96 KiB request message and a response over the real flow control
        machinery.
        """
        client = h2.connection.H2Connection(
            config=h2.config.H2Configuration(client_side=True),
        )
        server = h2.connection.H2Connection(
            config=h2.config.H2Configuration(
                client_side=False,
                grpc_receive_mode=True,
                grpc_max_message_size=112 * 1024,
                grpc_message_budget=128 * 1024,
            ),
        )
        client.initiate_connection()
        server.initiate_connection()
        server.receive_data(client.data_to_send())
        client.receive_data(server.data_to_send())

        client.send_headers(
            stream_id=1,
            headers=[
                (b":method", b"POST"),
                (b":scheme", b"http"),
                (b":path", b"/pkg.Service/Method"),
                (b":authority", b"example.com"),
                (b"content-type", b"application/grpc"),
                (b"te", b"trailers"),
            ],
        )
        payload = pattern_bytes(96 * 1024)
        blob = grpc_message(payload)

        server_events: list[h2.events.Event] = []
        sent = 0
        while sent < len(blob):
            window = client.local_flow_control_window(1)
            if window:
                chunk = blob[sent:sent + min(window, 16384)]
                sent += len(chunk)
                client.send_data(1, chunk, end_stream=sent >= len(blob))
            server_events.extend(server.receive_data(client.data_to_send()))
            client.receive_data(server.data_to_send())

        received = grpc_events(server_events)
        assert len(received) == 1
        message = received[0]
        assert message.data == payload
        assert message.stream_ended is not None
        assert grpc_events(server_events, h2.events.StreamEnded)

        # The server answers on the same stream; the client (not in gRPC
        # mode) sees ordinary events.
        server.release_grpc_message(message.stream_id, message.message_id)
        server.send_headers(
            1, [(b":status", b"200"), (b"content-type", b"application/grpc")],
        )
        server.send_data(1, grpc_message(b"response"), end_stream=True)
        client_events = client.receive_data(server.data_to_send())
        assert grpc_events(client_events, h2.events.ResponseReceived)
        data = grpc_events(client_events, h2.events.DataReceived)
        assert len(data) == 1
        assert data[0].data == grpc_message(b"response")
