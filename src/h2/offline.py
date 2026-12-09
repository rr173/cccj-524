"""
h2/offline
~~~~~~~~~~

Offline analysis of recorded HTTP/2 cleartext (h2c) connections.

Unlike :class:`h2.connection.H2Connection`, this module does not implement a
protocol endpoint.  It replays *both* directions of a recorded connection
(preface bytes included) and produces an ordered stream of diagnostic
records describing frames, stream lifecycle and flow-control window
movements.  The original request/response bodies are never retained.

The analyzer is a pure streaming parser: input is fed in as directional
byte chunks of arbitrary size and diagnostic records are delivered in the
same order in which the complete frames were received.  Changing chunk
boundaries never changes the output, only where frames are split across
:meth:`OfflineAnalyzer.feed` calls.

Only client-initiated streams are supported (server push is out of scope).
One analyzer instance analyzes exactly one recording; after a fatal error
the recording is marked as failed and a fresh analyzer is required.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

from hpack import Decoder
from hpack.exceptions import HPACKError

__all__ = [
    "DataRecord",
    "Direction",
    "ErrorCategory",
    "OfflineAnalysisError",
    "OfflineAnalyzer",
    "Record",
    "RecordingFailedError",
    "RequestRecord",
    "ResponseRecord",
    "StreamEndRecord",
    "StreamResetRecord",
    "WindowChangeRecord",
    "WindowSnapshot",
]

#: Accepted byte chunk types for :meth:`OfflineAnalyzer.feed`.
ByteChunk = bytes | bytearray | memoryview

#: HTTP/2 connection preface sent by the client (RFC 9113 §3.4).
CONNECTION_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

#: Initial flow-control window for every connection/stream (RFC 9113 §6.9.2).
DEFAULT_INITIAL_WINDOW = 65535

#: Largest legal flow-control window / increment (2**31 - 1).
LARGEST_FLOW_CONTROL_WINDOW = 2**31 - 1

#: Largest legal frame payload (RFC 9113 §4.2), also the SETTINGS bound.
LARGEST_FRAME_PAYLOAD = 2**24 - 1

# Frame type octets (RFC 9113 §11.2).
_FRAME_DATA = 0x0
_FRAME_HEADERS = 0x1
_FRAME_RST_STREAM = 0x3
_FRAME_SETTINGS = 0x4
_FRAME_WINDOW_UPDATE = 0x8
_FRAME_CONTINUATION = 0x9
_FRAME_PUSH_PROMISE = 0x5

# Frame flag octets.
_FLAG_END_STREAM = 0x1
_FLAG_ACK = 0x1
_FLAG_END_HEADERS = 0x4
_FLAG_PADDED = 0x8
_FLAG_PRIORITY = 0x20

# SETTINGS identifiers we need.
_SETTINGS_HEADER_TABLE_SIZE = 0x1
_SETTINGS_ENABLE_PUSH = 0x2
_SETTINGS_INITIAL_WINDOW_SIZE = 0x4
_SETTINGS_MAX_FRAME_SIZE = 0x5
_SETTINGS_ENABLE_CONNECT_PROTOCOL = 0x8

#: Default and smallest legal MAX_FRAME_SIZE (RFC 9113 §6.5.2).
_MIN_MAX_FRAME_SIZE = 16384


class Direction(Enum):
    """Direction in which recorded bytes were travelling."""

    #: Bytes sent by the client and received by the server.
    CLIENT_TO_SERVER = "c2s"
    #: Bytes sent by the server and received by the client.
    SERVER_TO_CLIENT = "s2c"

    @property
    def opposite(self) -> Direction:
        if self is Direction.CLIENT_TO_SERVER:
            return Direction.SERVER_TO_CLIENT
        return Direction.CLIENT_TO_SERVER


class ErrorCategory(Enum):
    """Coarse category of a fatal recording error."""

    #: The client connection preface does not match the required bytes.
    BAD_PREFACE = "bad_preface"
    #: A frame header or payload is truncated at end of recording.
    TRUNCATED_FRAME = "truncated_frame"
    #: A frame's payload violates an HTTP/2 structural rule (bad length,
    #: reserved bits, stream id placement, settings value, ...).
    INVALID_FRAME = "invalid_frame"
    #: A frame other than CONTINUATION (or a CONTINUATION with a mismatched
    #: stream id) appeared inside a header block.
    CONTINUATION_MISMATCH = "continuation_mismatch"
    #: A header block could not be decoded by HPACK.
    HPACK_ERROR = "hpack_error"


class _RecordBase:
    __slots__ = ("direction", "offset")


@dataclass(slots=True)
class RequestRecord(_RecordBase):
    """
    A request header block (``HEADERS`` [+ ``CONTINUATION``]).

    ``direction`` is the byte direction and ``offset`` the zero-based frame
    start offset within that direction (the client preface counts).
    """

    direction: Direction
    offset: int
    stream_id: int
    #: Decoded header fields, in wire order, as ``(name, value)`` bytes.
    headers: list[tuple[bytes, bytes]]
    #: True when this block carried END_STREAM.
    end_stream: bool


@dataclass(slots=True)
class ResponseRecord(_RecordBase):
    """A response header block, including trailers."""

    direction: Direction
    offset: int
    stream_id: int
    headers: list[tuple[bytes, bytes]]
    #: True for trailing headers rather than the response head.
    is_trailer: bool
    end_stream: bool


@dataclass(slots=True)
class DataRecord(_RecordBase):
    """A DATA frame. Bodies are not retained, only flow-controlled length."""

    direction: Direction
    offset: int
    stream_id: int
    #: Number of flow-controlled octets: full DATA payload, padding included.
    length: int
    end_stream: bool


@dataclass(slots=True)
class StreamEndRecord(_RecordBase):
    """A stream direction saw END_STREAM (from HEADERS or DATA)."""

    direction: Direction
    offset: int
    stream_id: int


@dataclass(slots=True)
class StreamResetRecord(_RecordBase):
    """A RST_STREAM frame."""

    direction: Direction
    offset: int
    stream_id: int
    error_code: int


@dataclass(slots=True)
class WindowChangeRecord(_RecordBase):
    """
    A flow-control window value changed.

    Only changes to *sending* windows of the recorded peers are reported:

    * a WINDOW_UPDATE received on stream 0 changes the connection window of
      the sender of that direction;
    * a WINDOW_UPDATE on a positive stream id changes that stream window;
    * a non-ACK SETTINGS carrying INITIAL_WINDOW_SIZE changes every stream
      window of the affected direction (the receiving side's subsequent
      sending windows), and may make windows negative.
    """

    #: Direction of the frame that caused the change.
    direction: Direction
    #: Offset of that frame within its direction.
    offset: int
    #: Sending direction whose window changed.
    affected_direction: Direction
    #: Stream id, or 0 for the connection-level window.
    stream_id: int
    old_value: int
    new_value: int
    #: What caused the change: ``"data"``, ``"window_update"`` or
    #: ``"settings"``.
    cause: str


# Public alias typing the record union returned by the analyzer.
Record = (
    RequestRecord
    | ResponseRecord
    | DataRecord
    | StreamEndRecord
    | StreamResetRecord
    | WindowChangeRecord
)


@dataclass(slots=True)
class WindowSnapshot:
    """Window state for one stream direction while it may still send."""

    direction: Direction
    stream_id: int
    connection_window: int
    stream_window: int
    #: True when the connection-level window is exhausted (<= 0).
    connection_exhausted: bool
    #: True when the stream-level window is exhausted (<= 0).
    stream_exhausted: bool


@dataclass(slots=True)
class OfflineAnalysisError(Exception):
    """Fatal error discovered while analyzing a recording."""

    category: ErrorCategory
    direction: Direction
    #: Zero-based offset within the direction where the error is located.
    offset: int
    message: str

    def __str__(self) -> str:
        return (
            f"{self.category.value} on {self.direction.value} at offset "
            f"{self.offset}: {self.message}"
        )


class RecordingFailedError(OfflineAnalysisError):
    """Raised when feeding a recording that already failed fatally."""


@dataclass(slots=True)
class _StreamState:
    stream_id: int
    # Sending windows keyed by sending direction. Both halves of a stream
    # have independent windows.
    windows: dict[Direction, int]
    # Which directions have finished sending (END_STREAM or RST_STREAM).
    finished: dict[Direction, bool] = field(
        default_factory=lambda: {
            Direction.CLIENT_TO_SERVER: False,
            Direction.SERVER_TO_CLIENT: False,
        },
    )
    # Whether a head has already been seen per direction (second head is a
    # trailer block).
    head_seen: dict[Direction, bool] = field(
        default_factory=lambda: {
            Direction.CLIENT_TO_SERVER: False,
            Direction.SERVER_TO_CLIENT: False,
        },
    )


class _DirectionParser:
    """Streaming frame parser and window bookkeeping for one direction."""

    def __init__(self, direction: Direction, analyzer: OfflineAnalyzer) -> None:
        self.direction = direction
        self.analyzer = analyzer
        # Total number of bytes ever received in this direction; the frame
        # start offset for any frame currently in the buffer.
        self.total_seen = 0
        self.buf = bytearray()
        # Header block assembly state.
        self.in_header_block = False
        self.header_block_stream_id = 0
        self.header_block_offset = 0
        # END_STREAM lives on the HEADERS frame that opens the block, even
        # when the block continues over CONTINUATION frames.
        self.header_block_end_stream = False
        self.header_fragments: list[bytes] = []
        # Pending 9-byte frame header once fully buffered.
        self.frame_type: int | None = None
        self.frame_flags: int = 0
        self.frame_stream_id: int = 0
        self.frame_payload_len: int = 0
        self.frame_start_offset: int = 0
        # Connection-level sending window of the peer sending in this
        # direction, as advertised from the other side.
        self.connection_window = DEFAULT_INITIAL_WINDOW
        # Current INITIAL_WINDOW_SIZE in force for streams sent in this
        # direction, i.e. the value most recently received from the peer.
        self.initial_window = DEFAULT_INITIAL_WINDOW
        # HPACK decoder for header blocks travelling in this direction.
        self.decoder = Decoder()

    # ------------------------------------------------------------------
    # Error helpers
    # ------------------------------------------------------------------
    def fail(
        self,
        category: ErrorCategory,
        offset: int,
        message: str,
    ) -> OfflineAnalysisError:
        return OfflineAnalysisError(category, self.direction, offset, message)

    # ------------------------------------------------------------------
    # Feeding
    # ------------------------------------------------------------------
    def feed(self, chunk: ByteChunk) -> list[Record]:
        records: list[Record] = []
        self.total_seen += len(chunk)
        self.buf.extend(chunk)
        # Frames are at most ~16 MiB plus a 9 byte header; compacting when
        # the buffered prefix grows keeps bytearray front-deletion cheap and
        # the steady-state buffer small.
        pos = 0
        buf_len = len(self.buf)
        while True:
            if self.frame_type is None:
                if buf_len - pos < 9:
                    break
                self._parse_frame_header(pos)
            need = 9 + self.frame_payload_len
            if buf_len - pos < need:
                break
            self._parse_frame(pos, need, records)
            pos += need
            # Periodic in-place compaction so the bytearray never carries a
            # large consumed prefix.
            if pos >= 65536:
                del self.buf[:pos]
                buf_len -= pos
                pos = 0
        if pos:
            del self.buf[:pos]
        return records

    def _parse_frame_header(self, pos: int) -> None:
        b = self.buf
        length = (b[pos] << 16) | (b[pos + 1] << 8) | b[pos + 2]
        ftype = b[pos + 3]
        flags = b[pos + 4]
        if b[pos + 5] & 0x80:
            raise self.fail(
                ErrorCategory.INVALID_FRAME,
                self.total_seen - len(self.buf) + pos,
                "reserved bit (R) of frame header is set",
            )
        stream_id = int.from_bytes(b[pos + 5:pos + 9], "big") & 0x7FFFFFFF
        self.frame_type = ftype
        self.frame_flags = flags
        self.frame_stream_id = stream_id
        self.frame_payload_len = length
        self.frame_start_offset = self.total_seen - len(self.buf) + pos

    def _parse_frame(
        self, pos: int, total_len: int, records: list[Record],
    ) -> None:
        start = self.frame_start_offset
        ftype = self.frame_type
        assert ftype is not None
        payload = memoryview(self.buf)[pos + 9:pos + total_len]
        stream_id = self.frame_stream_id
        flags = self.frame_flags

        # A header block is open: only CONTINUATION on the same stream is
        # legal here. The check happens against the frame as received, so
        # violations are located at the offending frame's start.
        if self.in_header_block and (
            ftype != _FRAME_CONTINUATION
            or stream_id != self.header_block_stream_id
        ):
            raise self.fail(
                ErrorCategory.CONTINUATION_MISMATCH,
                start,
                "expected CONTINUATION frame for stream "
                f"{self.header_block_stream_id} inside header block, "
                f"got frame type {ftype} on stream {stream_id}",
            )

        try:
            if ftype == _FRAME_DATA:
                self._handle_data(payload, flags, stream_id, start, records)
            elif ftype == _FRAME_HEADERS:
                self._handle_headers(payload, flags, stream_id, start, records)
            elif ftype == _FRAME_CONTINUATION:
                self._handle_continuation(payload, flags, stream_id, start, records)
            elif ftype == _FRAME_RST_STREAM:
                self._handle_rst_stream(payload, stream_id, start, records)
            elif ftype == _FRAME_SETTINGS:
                self._handle_settings(payload, flags, stream_id, start, records)
            elif ftype == _FRAME_WINDOW_UPDATE:
                self._handle_window_update(payload, stream_id, start, records)
            elif ftype == _FRAME_PUSH_PROMISE:
                # Server push is explicitly out of scope.
                raise self.fail(
                    ErrorCategory.INVALID_FRAME,
                    start,
                    "PUSH_PROMISE frames are not supported by the offline "
                    "analyzer (client-initiated streams only)",
                )
            # PING, GOAWAY, PRIORITY and extension frames carry no
            # information required for this analysis and are skipped.
        finally:
            self.frame_type = None
            self.frame_payload_len = 0
            self.frame_flags = 0

    # ------------------------------------------------------------------
    # Frame handlers
    # ------------------------------------------------------------------
    def _flow_control_length(self, payload: memoryview, flags: int, start: int) -> int:
        """Return the flow-controlled length of a DATA payload."""
        if not flags & _FLAG_PADDED:
            return len(payload)
        if len(payload) < 1:
            raise self.fail(
                ErrorCategory.INVALID_FRAME,
                start,
                "padded DATA frame with empty payload",
            )
        pad_length = payload[0]
        if pad_length >= len(payload):
            raise self.fail(
                ErrorCategory.INVALID_FRAME,
                start,
                "DATA padding length exceeds payload length",
            )
        # The full payload, padding included, counts against flow control.
        return len(payload)

    def _handle_data(
        self,
        payload: memoryview,
        flags: int,
        stream_id: int,
        start: int,
        records: list[Record],
    ) -> None:
        if stream_id == 0:
            raise self.fail(
                ErrorCategory.INVALID_FRAME,
                start,
                "DATA frame on stream 0",
            )
        if self.in_header_block:  # pragma: no cover - guarded earlier
            raise self.fail(
                ErrorCategory.CONTINUATION_MISMATCH,
                start,
                "DATA frame inside header block",
            )
        cost = self._flow_control_length(payload, flags, start)
        stream = self.analyzer.require_open_stream(
            self.direction, stream_id, start,
        )
        old_stream = stream.windows[self.direction]
        old_conn = self.connection_window
        stream.windows[self.direction] = old_stream - cost
        self.connection_window = old_conn - cost

        records.append(
            DataRecord(
                direction=self.direction,
                offset=start,
                stream_id=stream_id,
                length=cost,
                end_stream=bool(flags & _FLAG_END_STREAM),
            ),
        )
        # The window consumption itself is observable too.
        records.append(
            WindowChangeRecord(
                direction=self.direction,
                offset=start,
                affected_direction=self.direction,
                stream_id=0,
                old_value=old_conn,
                new_value=self.connection_window,
                cause="data",
            ),
        )
        records.append(
            WindowChangeRecord(
                direction=self.direction,
                offset=start,
                affected_direction=self.direction,
                stream_id=stream_id,
                old_value=old_stream,
                new_value=stream.windows[self.direction],
                cause="data",
            ),
        )
        if flags & _FLAG_END_STREAM:
            self._mark_end_stream(stream, start, records)

    def _handle_headers(
        self,
        payload: memoryview,
        flags: int,
        stream_id: int,
        start: int,
        records: list[Record],
    ) -> None:
        if stream_id == 0:
            raise self.fail(
                ErrorCategory.INVALID_FRAME,
                start,
                "HEADERS frame on stream 0",
            )
        if self.in_header_block:  # pragma: no cover - guarded earlier
            raise self.fail(
                ErrorCategory.CONTINUATION_MISMATCH,
                start,
                "HEADERS frame inside another header block",
            )
        if stream_id % 2 != 1:
            raise self.fail(
                ErrorCategory.INVALID_FRAME,
                start,
                f"stream id {stream_id} has the wrong parity for a "
                "client-initiated stream",
            )
        existing = self.analyzer._streams.get(stream_id)
        if existing is not None and existing.finished[self.direction]:
            raise self.fail(
                ErrorCategory.INVALID_FRAME,
                start,
                f"HEADERS on stream {stream_id} whose {self.direction.value} "
                "sending half already ended",
            )
        fragment, _priority = self._split_headers_payload(payload, flags, start)
        self.in_header_block = True
        self.header_block_stream_id = stream_id
        self.header_block_offset = start
        self.header_block_end_stream = bool(flags & _FLAG_END_STREAM)
        self.header_fragments = [fragment]
        if flags & _FLAG_END_HEADERS:
            self._finish_header_block(start, records)

    def _split_headers_payload(
        self, payload: memoryview, flags: int, start: int,
    ) -> tuple[bytes, bytes | None]:
        data = payload
        priority = None
        if flags & _FLAG_PADDED:
            if len(data) < 1:
                raise self.fail(
                    ErrorCategory.INVALID_FRAME,
                    start,
                    "padded HEADERS frame with empty payload",
                )
            pad_length = data[0]
            if pad_length >= len(data):
                raise self.fail(
                    ErrorCategory.INVALID_FRAME,
                    start,
                    "HEADERS padding length exceeds payload length",
                )
            data = data[1:len(data) - pad_length]
        if flags & _FLAG_PRIORITY:
            if len(data) < 5:
                raise self.fail(
                    ErrorCategory.INVALID_FRAME,
                    start,
                    "HEADERS priority information is truncated",
                )
            priority = bytes(data[:5])
            data = data[5:]
        return bytes(data), priority

    def _handle_continuation(
        self,
        payload: memoryview,
        flags: int,
        stream_id: int,
        start: int,
        records: list[Record],
    ) -> None:
        if not self.in_header_block:
            raise self.fail(
                ErrorCategory.CONTINUATION_MISMATCH,
                start,
                "CONTINUATION frame received without an open header block",
            )
        self.header_fragments.append(bytes(payload))
        if flags & _FLAG_END_HEADERS:
            self._finish_header_block(start, records)

    def _finish_header_block(
        self,
        _frame_start: int,
        records: list[Record],
    ) -> None:
        stream_id = self.header_block_stream_id
        block_start = self.header_block_offset
        block = b"".join(self.header_fragments)
        self.in_header_block = False
        self.header_fragments = []
        try:
            decoded = list(self.decoder.decode(block, raw=True))
        except HPACKError as err:
            raise self.fail(
                ErrorCategory.HPACK_ERROR,
                block_start,
                f"invalid HPACK header block: {err}",
            ) from err
        headers = [(name, value) for name, value in decoded]
        if stream_id in self.analyzer._terminated:
            raise self.fail(
                ErrorCategory.INVALID_FRAME,
                block_start,
                f"HEADERS block on terminated stream {stream_id}",
            )
        stream = self.analyzer.get_or_create_stream(stream_id)
        end_stream = self.header_block_end_stream
        self.header_block_end_stream = False
        is_request = self.direction is Direction.CLIENT_TO_SERVER
        if is_request:
            records.append(
                RequestRecord(
                    direction=self.direction,
                    offset=block_start,
                    stream_id=stream_id,
                    headers=headers,
                    end_stream=end_stream,
                ),
            )
        else:
            is_trailer = stream.head_seen[self.direction]
            records.append(
                ResponseRecord(
                    direction=self.direction,
                    offset=block_start,
                    stream_id=stream_id,
                    headers=headers,
                    is_trailer=is_trailer,
                    end_stream=end_stream,
                ),
            )
        stream.head_seen[self.direction] = True
        if end_stream:
            self._mark_end_stream(stream, block_start, records)

    def _mark_end_stream(
        self,
        stream: _StreamState,
        start: int,
        records: list[Record],
    ) -> None:
        stream.finished[self.direction] = True
        records.append(
            StreamEndRecord(
                direction=self.direction,
                offset=start,
                stream_id=stream.stream_id,
            ),
        )
        self.analyzer.maybe_drop_stream(stream)

    def _handle_rst_stream(
        self,
        payload: memoryview,
        stream_id: int,
        start: int,
        records: list[Record],
    ) -> None:
        if stream_id == 0:
            raise self.fail(
                ErrorCategory.INVALID_FRAME,
                start,
                "RST_STREAM frame on stream 0",
            )
        if len(payload) != 4:
            raise self.fail(
                ErrorCategory.INVALID_FRAME,
                start,
                f"RST_STREAM payload must be 4 bytes, got {len(payload)}",
            )
        error_code = int.from_bytes(payload[:4], "big") & 0x7FFFFFFF
        stream = self.analyzer.require_known_stream(
            self.direction, stream_id, start,
        )
        records.append(
            StreamResetRecord(
                direction=self.direction,
                offset=start,
                stream_id=stream_id,
                error_code=error_code,
            ),
        )
        # A reset terminates both directions; it does NOT refund any window.
        stream.finished[Direction.CLIENT_TO_SERVER] = True
        stream.finished[Direction.SERVER_TO_CLIENT] = True
        self.analyzer.maybe_drop_stream(stream)

    def _handle_settings(
        self,
        payload: memoryview,
        flags: int,
        stream_id: int,
        start: int,
        records: list[Record],
    ) -> None:
        if stream_id != 0:
            raise self.fail(
                ErrorCategory.INVALID_FRAME,
                start,
                "SETTINGS frame must be on stream 0",
            )
        if flags & _FLAG_ACK:
            if len(payload) != 0:
                raise self.fail(
                    ErrorCategory.INVALID_FRAME,
                    start,
                    "SETTINGS ACK must have an empty payload",
                )
            return
        if len(payload) % 6 != 0:
            raise self.fail(
                ErrorCategory.INVALID_FRAME,
                start,
                f"SETTINGS payload length {len(payload)} is not a multiple of 6",
            )
        new_table_size: int | None = None
        initial_window_delta = 0
        new_initial_window = self.initial_window
        for i in range(0, len(payload), 6):
            identifier = int.from_bytes(payload[i:i + 2], "big")
            value = int.from_bytes(payload[i + 2:i + 6], "big")
            self._validate_setting(identifier, value, start)
            if identifier == _SETTINGS_INITIAL_WINDOW_SIZE:
                initial_window_delta = value - new_initial_window
                new_initial_window = value
            elif identifier == _SETTINGS_HEADER_TABLE_SIZE:
                new_table_size = value
        self._apply_settings(
            start,
            records,
            new_initial_window,
            initial_window_delta,
            new_table_size,
        )

    def _apply_settings(
        self,
        start: int,
        records: list[Record],
        new_initial_window: int,
        initial_window_delta: int,
        new_table_size: int | None,
    ) -> None:
        # A fully received non-ACK SETTINGS is applied by its receiver and
        # governs the receiver's subsequent sending windows. That is the
        # opposite direction to the bytes we are parsing.
        if initial_window_delta:
            self.initial_window = new_initial_window
            affected = self.direction.opposite
            for stream in self.analyzer.active_streams():
                old = stream.windows[affected]
                new = old + initial_window_delta
                stream.windows[affected] = new
                records.append(
                    WindowChangeRecord(
                        direction=self.direction,
                        offset=start,
                        affected_direction=affected,
                        stream_id=stream.stream_id,
                        old_value=old,
                        new_value=new,
                        cause="settings",
                    ),
                )
        if new_table_size is not None:
            # The decoder used for the opposite sender's header blocks must
            # honour the table size advertised by the side receiving them.
            self.analyzer.parser(self.direction.opposite).decoder.max_allowed_table_size = (
                new_table_size
            )

    def _validate_setting(self, identifier: int, value: int, start: int) -> None:
        """Validate one SETTINGS entry against RFC 9113 §6.5.2 ranges."""
        if identifier == _SETTINGS_INITIAL_WINDOW_SIZE:
            if value > LARGEST_FLOW_CONTROL_WINDOW:
                raise self.fail(
                    ErrorCategory.INVALID_FRAME,
                    start,
                    f"INITIAL_WINDOW_SIZE {value} exceeds 2**31-1",
                )
        elif identifier == _SETTINGS_HEADER_TABLE_SIZE:
            if value > LARGEST_FLOW_CONTROL_WINDOW:
                raise self.fail(
                    ErrorCategory.INVALID_FRAME,
                    start,
                    f"HEADER_TABLE_SIZE {value} is too large",
                )
        elif identifier in (_SETTINGS_ENABLE_PUSH, _SETTINGS_ENABLE_CONNECT_PROTOCOL):
            if value not in (0, 1):
                raise self.fail(
                    ErrorCategory.INVALID_FRAME,
                    start,
                    f"SETTINGS {identifier} must be 0 or 1, got {value}",
                )
        elif identifier == _SETTINGS_MAX_FRAME_SIZE and not (
            _MIN_MAX_FRAME_SIZE <= value <= LARGEST_FRAME_PAYLOAD
        ):
            raise self.fail(
                ErrorCategory.INVALID_FRAME,
                start,
                f"MAX_FRAME_SIZE {value} outside 16384..16777215",
            )

    def _handle_window_update(
        self,
        payload: memoryview,
        stream_id: int,
        start: int,
        records: list[Record],
    ) -> None:
        if len(payload) != 4:
            raise self.fail(
                ErrorCategory.INVALID_FRAME,
                start,
                f"WINDOW_UPDATE payload must be 4 bytes, got {len(payload)}",
            )
        increment = int.from_bytes(payload[:4], "big") & 0x7FFFFFFF
        if increment == 0:
            raise self.fail(
                ErrorCategory.INVALID_FRAME,
                start,
                "WINDOW_UPDATE increment must be non-zero",
            )
        affected = self.direction  # the sender gains credit
        if stream_id == 0:
            old = self.connection_window
            new = old + increment
            if new > LARGEST_FLOW_CONTROL_WINDOW:
                raise self.fail(
                    ErrorCategory.INVALID_FRAME,
                    start,
                    "connection flow-control window would exceed 2**31-1",
                )
            self.connection_window = new
            records.append(
                WindowChangeRecord(
                    direction=self.direction,
                    offset=start,
                    affected_direction=affected,
                    stream_id=0,
                    old_value=old,
                    new_value=new,
                    cause="window_update",
                ),
            )
        else:
            if stream_id % 2 != 1:
                raise self.fail(
                    ErrorCategory.INVALID_FRAME,
                    start,
                    f"WINDOW_UPDATE on even stream id {stream_id}",
                )
            if stream_id in self.analyzer._terminated:
                raise self.fail(
                    ErrorCategory.INVALID_FRAME,
                    start,
                    f"WINDOW_UPDATE on terminated stream {stream_id}",
                )
            stream = self.analyzer.get_or_create_stream(stream_id)
            old = stream.windows[affected]
            new = old + increment
            if new > LARGEST_FLOW_CONTROL_WINDOW:
                raise self.fail(
                    ErrorCategory.INVALID_FRAME,
                    start,
                    f"stream {stream_id} flow-control window would exceed "
                    "2**31-1",
                )
            stream.windows[affected] = new
            records.append(
                WindowChangeRecord(
                    direction=self.direction,
                    offset=start,
                    affected_direction=affected,
                    stream_id=stream_id,
                    old_value=old,
                    new_value=new,
                    cause="window_update",
                ),
            )

    # ------------------------------------------------------------------
    # End of recording
    # ------------------------------------------------------------------
    def finish(self) -> None:
        """Raise if complete frames were expected but bytes remain."""
        if self.in_header_block:
            raise self.fail(
                ErrorCategory.TRUNCATED_FRAME,
                self.header_block_offset,
                "unterminated header block at end of recording "
                f"(stream {self.header_block_stream_id})",
            )
        if self.buf or self.frame_type is not None:
            # Any buffered bytes belong to a frame whose start offset is
            # either parsed (frame_type set) or equals the first buffered
            # byte's absolute offset.
            start = (
                self.frame_start_offset
                if self.frame_type is not None
                else self.total_seen - len(self.buf)
            )
            raise self.fail(
                ErrorCategory.TRUNCATED_FRAME,
                start,
                "truncated frame at end of recording",
            )


class OfflineAnalyzer:
    """
    Analyze one recorded h2c connection offline.

    Feed directional chunks with :meth:`feed` and consume the returned
    records immediately.  Call :meth:`finish` once the recording is complete
    to surface dangling frames or header blocks.
    """

    def __init__(self) -> None:
        self._parsers = {
            Direction.CLIENT_TO_SERVER: _DirectionParser(
                Direction.CLIENT_TO_SERVER, self,
            ),
            Direction.SERVER_TO_CLIENT: _DirectionParser(
                Direction.SERVER_TO_CLIENT, self,
            ),
        }
        self._streams: dict[int, _StreamState] = {}
        # Streams removed after both halves terminated; later frames on them
        # are structural errors rather than reasons to revive bookkeeping.
        self._terminated: set[int] = set()
        self._failed = False
        self._preface_remaining = CONNECTION_PREFACE
        self._finished = False

    # ------------------------------------------------------------------
    # Stream / window accessors
    # ------------------------------------------------------------------
    def get_or_create_stream(self, stream_id: int) -> _StreamState:
        stream = self._streams.get(stream_id)
        if stream is None:
            stream = _StreamState(
                stream_id=stream_id,
                windows={
                    Direction.CLIENT_TO_SERVER: self._parsers[
                        Direction.CLIENT_TO_SERVER
                    ].initial_window,
                    Direction.SERVER_TO_CLIENT: self._parsers[
                        Direction.SERVER_TO_CLIENT
                    ].initial_window,
                },
            )
            self._streams[stream_id] = stream
        return stream

    def require_open_stream(
        self, direction: Direction, stream_id: int, offset: int,
    ) -> _StreamState:
        """Look up a stream for a frame that needs an open sending half."""
        if stream_id % 2 != 1:
            raise OfflineAnalysisError(
                ErrorCategory.INVALID_FRAME,
                direction,
                offset,
                f"stream id {stream_id} has the wrong parity for a "
                "client-initiated stream",
            )
        stream = self._streams.get(stream_id)
        if stream is None or stream.finished[direction]:
            raise OfflineAnalysisError(
                ErrorCategory.INVALID_FRAME,
                direction,
                offset,
                f"frame on stream {stream_id} whose {direction.value} "
                "sending half is not open",
            )
        return stream

    def require_known_stream(
        self, direction: Direction, stream_id: int, offset: int,
    ) -> _StreamState:
        """Look up a stream for a frame (e.g. RST_STREAM) that needs one."""
        if stream_id % 2 != 1:
            raise OfflineAnalysisError(
                ErrorCategory.INVALID_FRAME,
                direction,
                offset,
                f"stream id {stream_id} has the wrong parity for a "
                "client-initiated stream",
            )
        stream = self._streams.get(stream_id)
        if stream is None:
            raise OfflineAnalysisError(
                ErrorCategory.INVALID_FRAME,
                direction,
                offset,
                f"frame on unknown or terminated stream {stream_id}",
            )
        return stream

    def active_streams(self) -> list[_StreamState]:
        return list(self._streams.values())

    def parser(self, direction: Direction) -> _DirectionParser:
        return self._parsers[direction]

    def maybe_drop_stream(self, stream: _StreamState) -> None:
        if all(stream.finished.values()):
            # Finished streams can no longer send, so they need no window
            # state; dropping them keeps memory flat for long recordings.
            self._streams.pop(stream.stream_id, None)
            self._terminated.add(stream.stream_id)

    def get_window(
        self, direction: Direction, stream_id: int,
    ) -> WindowSnapshot:
        """
        Return current windows for a stream that may still send.

        :raises KeyError: if the stream is unknown or has finished sending
            in ``direction``.
        """
        stream = self._streams.get(stream_id)
        if stream is None or stream.finished[direction]:
            msg = (
                f"no open sending half: direction={direction.value} "
                f"stream_id={stream_id}"
            )
            raise KeyError(msg)
        conn = self._parsers[direction].connection_window
        stream_window = stream.windows[direction]
        return WindowSnapshot(
            direction=direction,
            stream_id=stream_id,
            connection_window=conn,
            stream_window=stream_window,
            connection_exhausted=conn <= 0,
            stream_exhausted=stream_window <= 0,
        )

    # ------------------------------------------------------------------
    # Input
    # ------------------------------------------------------------------
    def feed(self, direction: Direction, data: ByteChunk) -> list[Record]:
        """
        Deliver one chunk of recorded bytes for a direction.

        The client connection preface must prefix the first
        :data:`Direction.CLIENT_TO_SERVER` chunk(s).  Records for every frame
        completed by this chunk (and earlier buffered chunks) are returned in
        receive order; chunk boundaries do not affect the sequence produced.
        """
        if self._failed:
            raise RecordingFailedError(
                ErrorCategory.INVALID_FRAME,
                direction,
                self._parsers[direction].total_seen,
                "recording has already failed; create a new OfflineAnalyzer "
                "for the next recording",
            )
        if self._finished:
            raise OfflineAnalysisError(
                ErrorCategory.INVALID_FRAME,
                direction,
                self._parsers[direction].total_seen,
                "feed() called after finish()",
            )
        parser = self._parsers[direction]
        try:
            if (
                direction is Direction.CLIENT_TO_SERVER
                and self._preface_remaining
                and data
            ):
                data = self._consume_preface(memoryview(data), parser)
            return parser.feed(data) if data else []
        except OfflineAnalysisError:
            self._failed = True
            raise

    def _consume_preface(
        self, data: memoryview, parser: _DirectionParser,
    ) -> memoryview:
        """
        Validate and strip the (possibly chunked) client preface.

        The preface bytes count towards the c2s offset but are not framed, so
        the parser's offset counter is advanced here and ``parser.feed`` only
        sees whatever follows the preface.
        """
        remaining = self._preface_remaining
        take = min(len(remaining), len(data))
        if data[:take] != remaining[:take]:
            raise OfflineAnalysisError(
                ErrorCategory.BAD_PREFACE,
                Direction.CLIENT_TO_SERVER,
                parser.total_seen,
                "client connection preface does not match "
                "'PRI * HTTP/2.0\\r\\n\\r\\nSM\\r\\n\\r\\n'",
            )
        parser.total_seen += take
        self._preface_remaining = remaining[take:]
        return data[take:]

    def finish(self) -> None:
        """Confirm the recording ended on frame and header-block boundaries."""
        if self._failed:
            raise RecordingFailedError(
                ErrorCategory.INVALID_FRAME,
                Direction.CLIENT_TO_SERVER,
                0,
                "recording has already failed",
            )
        self._finished = True
        try:
            for parser in self._parsers.values():
                parser.finish()
        except OfflineAnalysisError:
            self._failed = True
            raise
