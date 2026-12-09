"""
In-process acceptance check for the server-side gRPC receive mode.

Builds the exact representative scenario from the task:
  * server H2Connection with grpc_receive_mode, a 112 KiB per-message limit
    and a 128 KiB connection message budget, on default HTTP/2 windows;
  * a normal non-gRPC request proceeding on the same connection;
  * a 96 KiB gRPC message received in full (h2 auto-acknowledges the flow
    controlled bytes, so the default 65535-byte windows are not a blocker);
  * a 48 KiB message on another stream rejected for budget exhaustion both
    while the 96 KiB message is incomplete and while it is delivered but
    unreleased, with in-flight bytes of the rejected streams still exact
    for the connection window;
  * the same 48 KiB message accepted on a fresh stream after the first
    message is released;
  * the message-level failure modes (compression flag, over-limit declared
    length, incomplete message at DATA end and at trailers) resetting only
    the offending stream;
  * the connection flow control window accounting exact at every checkpoint.

Run with:  python acceptance/grpc/inproc_check.py
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

import h2.config
import h2.connection
import h2.errors
import h2.events
import h2.grpc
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

DEFAULT_WINDOW = 65535
BUDGET = 128 * 1024
MAX_MESSAGE = 112 * 1024

CHECKS: list[str] = []


def check(name: str, condition: bool) -> None:
    """Record one acceptance check; failures are reported at the end."""
    CHECKS.append(("PASS" if condition else "FAIL") + f" {name}")
    if not condition:
        raise AssertionError(name)


def parse_frames(blob: bytes) -> list[Frame]:
    """Parse a concatenation of serialized HTTP/2 frames."""
    out: list[Frame] = []
    pos = 0
    while pos < len(blob):
        frame, length = Frame.parse_frame_header(memoryview(blob[pos:pos + 9]))
        frame.parse_body(memoryview(blob[pos + 9:pos + 9 + length]))
        pos += 9 + length
        out.append(frame)
    return out


def server_connection() -> h2.connection.H2Connection:
    """Build the gRPC-mode server connection after the settings exchange."""
    config = h2.config.H2Configuration(
        client_side=False,
        grpc_receive_mode=True,
        grpc_max_message_size=MAX_MESSAGE,
        grpc_message_budget=BUDGET,
    )
    conn = h2.connection.H2Connection(config=config)
    conn.initiate_connection()
    conn.receive_data(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
    conn.receive_data(SettingsFrame(0).serialize())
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


def of_type(events, event_type):
    return [e for e in events if isinstance(e, event_type)]


def connection_window_exact(conn: h2.connection.H2Connection) -> bool:
    """Every received flow-controlled byte is either returned or pending."""
    manager = conn._inbound_flow_control_window_manager
    return manager.current_window_size + manager._bytes_processed == DEFAULT_WINDOW


class ClientFlowControl:
    """
    The outbound flow-control view of a client: never violates the server's
    advertised windows and applies the WINDOW_UPDATEs the server emits.
    """

    def __init__(self) -> None:
        self.conn_window = DEFAULT_WINDOW
        self.stream_windows: dict[int, int] = {}
        self.total_conn_increment = 0

    def stream_window(self, stream_id: int) -> int:
        return self.stream_windows.setdefault(stream_id, DEFAULT_WINDOW)

    def send_data(
        self,
        conn: h2.connection.H2Connection,
        stream_id: int,
        data: bytes,
        end_stream: bool = False,
    ):
        frame = DataFrame(stream_id)
        frame.data = data
        if end_stream:
            frame.flags.add("END_STREAM")
        flow_controlled = frame.flow_controlled_length
        assert flow_controlled <= self.conn_window
        assert flow_controlled <= self.stream_window(stream_id)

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
        return events, outbound

    def send_blob(
        self,
        conn: h2.connection.H2Connection,
        stream_id: int,
        blob: bytes,
        end_stream: bool = True,
        chunk_size: int = 16384,
    ):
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


def main() -> None:
    conn = server_connection()
    encoder = Encoder()
    flow = ClientFlowControl()

    # -- A normal (non-gRPC) request on the same connection is unaffected.
    conn.receive_data(headers_bytes(encoder, 1, request_headers(content_type=None)))
    events = conn.receive_data(data_bytes(1, b"ordinary body"))
    check("normal request delivers raw DataReceived",
          len(of_type(events, h2.events.DataReceived)) == 1)
    check("normal request is not auto-acknowledged",
          not of_type(parse_frames(conn.data_to_send()), WindowUpdateFrame))
    conn.acknowledge_received_data(13, 1)
    conn.clear_outbound_data_buffer()

    # -- The 96 KiB gRPC message on stream 3, under default windows.
    conn.receive_data(headers_bytes(encoder, 3, request_headers()))
    big_payload = pattern_bytes(96 * 1024)
    big_blob = grpc_message(big_payload)
    events, _ = flow.send_blob(conn, 3, big_blob[:40_000], end_stream=False)
    check("no message delivered while the 96 KiB message is incomplete",
          not of_type(events, h2.events.GrpcMessageReceived))
    check("incomplete message charged at its declared length",
          conn.grpc_budget_in_use == 96 * 1024)

    # -- While it is incomplete, a 48 KiB message on stream 5 is rejected.
    small_payload = pattern_bytes(48 * 1024, seed=3)
    small_blob = grpc_message(small_payload)
    conn.receive_data(headers_bytes(encoder, 5, request_headers()))
    events, outbound = flow.send_data(conn, 5, small_blob[:100])
    errors = of_type(events, h2.events.GrpcMessageError)
    check("48 KiB message rejected while 96 KiB incomplete",
          len(errors) == 1
          and errors[0].stream_id == 5
          and errors[0].kind is h2.grpc.GrpcErrorKind.BUDGET_EXHAUSTED
          and "budget" in errors[0].reason)
    check("rejected stream reset with ENHANCE_YOUR_CALM",
          any(isinstance(f, RstStreamFrame) and f.stream_id == 5
              and f.error_code == h2.errors.ErrorCodes.ENHANCE_YOUR_CALM
              for f in outbound))
    # The rest of the rejected message was already in flight.
    events, _ = flow.send_blob(conn, 5, small_blob[100:30_000], end_stream=False)
    check("in-flight bytes of rejected stream produce no events",
          not of_type(events, h2.events.GrpcMessageReceived)
          and not of_type(events, h2.events.DataReceived))
    check("connection window exact after rejected stream",
          connection_window_exact(conn))

    # -- Finish the 96 KiB message; h2's WINDOW_UPDATEs kept the peer going.
    events, _ = flow.send_blob(conn, 3, big_blob[40_000:], end_stream=True)
    received = of_type(events, h2.events.GrpcMessageReceived)
    check("96 KiB message reassembled exactly",
          len(received) == 1 and received[0].data == big_payload)
    check("message carries the stream end",
          received[0].stream_ended is not None
          and len(of_type(events, h2.events.StreamEnded)) == 1)
    check("h2 emitted connection WINDOW_UPDATEs for the gRPC stream",
          flow.total_conn_increment > 0)
    check("delivered message still charged",
          conn.grpc_budget_in_use == 96 * 1024)

    # -- While delivered-but-unreleased, the 48 KiB message is still rejected.
    conn.receive_data(headers_bytes(encoder, 7, request_headers()))
    events, outbound = flow.send_data(conn, 7, small_blob[:100])
    errors = of_type(events, h2.events.GrpcMessageError)
    check("48 KiB message rejected while 96 KiB unreleased",
          len(errors) == 1
          and errors[0].kind is h2.grpc.GrpcErrorKind.BUDGET_EXHAUSTED)
    check("rejected stream reset",
          any(isinstance(f, RstStreamFrame) and f.stream_id == 7 for f in outbound))

    # -- After release, the same message succeeds on a fresh stream.
    conn.release_grpc_message(3, 0)
    check("release returns the budget", conn.grpc_budget_in_use == 0)
    conn.receive_data(headers_bytes(encoder, 9, request_headers()))
    events, _ = flow.send_blob(conn, 9, small_blob, end_stream=True)
    received = of_type(events, h2.events.GrpcMessageReceived)
    check("48 KiB message received after release",
          len(received) == 1 and received[0].data == small_payload)

    # -- The normal request can still be answered; windows stay exact.
    conn.send_headers(1, [(b":status", b"200")])
    conn.send_data(1, b"response", end_stream=True)
    check("no GOAWAY anywhere",
          not of_type(parse_frames(conn.data_to_send()), GoAwayFrame))
    check("connection window exact at the end",
          connection_window_exact(conn))

    # -- Message-level failure modes on a fresh connection.
    conn2 = server_connection()
    encoder2 = Encoder()
    conn2.receive_data(headers_bytes(encoder2, 1, request_headers()))
    events = conn2.receive_data(
        data_bytes(1, grpc_message(b"ok") + grpc_message(b"bad", flag=1)),
    )
    check("complete message before a bad flag is still delivered",
          [e.data for e in of_type(events, h2.events.GrpcMessageReceived)] == [b"ok"])
    errors = of_type(events, h2.events.GrpcMessageError)
    check("unsupported compression flag reported with stream id",
          len(errors) == 1 and errors[0].stream_id == 1
          and errors[0].kind is h2.grpc.GrpcErrorKind.UNSUPPORTED_COMPRESSION)
    check("failed request not reported as ended",
          not of_type(events, h2.events.StreamEnded))

    conn2.receive_data(headers_bytes(encoder2, 3, request_headers()))
    events = conn2.receive_data(
        data_bytes(3, grpc_message(b"x" * 10, declared_length=MAX_MESSAGE + 1)),
    )
    errors = of_type(events, h2.events.GrpcMessageError)
    check("over-limit declared length reported",
          len(errors) == 1
          and errors[0].kind is h2.grpc.GrpcErrorKind.MESSAGE_TOO_LARGE)

    conn2.receive_data(headers_bytes(encoder2, 5, request_headers()))
    events = conn2.receive_data(
        data_bytes(5, grpc_message(b"x" * 10, declared_length=50), end_stream=True),
    )
    errors = of_type(events, h2.events.GrpcMessageError)
    check("incomplete message at DATA end reported",
          len(errors) == 1
          and errors[0].kind is h2.grpc.GrpcErrorKind.INCOMPLETE_MESSAGE
          and not of_type(events, h2.events.StreamEnded))

    conn2.receive_data(headers_bytes(encoder2, 7, request_headers()))
    conn2.receive_data(data_bytes(7, grpc_message(b"x" * 10, declared_length=50)))
    events = conn2.receive_data(
        headers_bytes(encoder2, 7, [(b"x-trailer", b"t")], end_stream=True),
    )
    errors = of_type(events, h2.events.GrpcMessageError)
    check("incomplete message at trailers reported",
          len(errors) == 1
          and errors[0].kind is h2.grpc.GrpcErrorKind.INCOMPLETE_MESSAGE
          and not of_type(events, h2.events.TrailersReceived))
    check("other streams unaffected by failures",
          connection_window_exact(conn2))

    for line in CHECKS:
        print(line)
    print(f"\n{len(CHECKS)} acceptance checks passed")


if __name__ == "__main__":
    main()
