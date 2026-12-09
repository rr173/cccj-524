"""
Shared-upstream HTTP/2 byte relay for embeddable report gateways.

The relay keeps exactly one upstream :class:`~h2.connection.H2Connection` and
one independent downstream :class:`~h2.connection.H2Connection` per client
TCP connection.  Downstream stream IDs are only unique within a client
connection, so every forwarded stream is represented by a
:class:`RelayStream` that pairs a ``(client id, downstream stream id)`` with
the single odd upstream stream id allocated on the shared connection.

The core class is deliberately I/O-free: feed it bytes received from a client
or the upstream and read the bytes it queues for each peer.  The companion
:class:`RelayServer` is a small single-threaded ``selectors``-based socket
driver for deployments that want a runnable gateway.
"""
from __future__ import annotations

import argparse
import logging
import selectors
import signal
import socket
from collections import deque
from dataclasses import dataclass, field
from typing import Any

from .config import H2Configuration
from .connection import ConnectionState, H2Connection
from .errors import ErrorCodes
from .events import (
    ConnectionTerminated,
    DataReceived,
    RequestReceived,
    ResponseReceived,
    StreamEnded,
    StreamReset,
    TrailersReceived,
    WindowUpdated,
)
from .exceptions import FrameTooLargeError, H2Error, ProtocolError

__all__ = [
    "DEFAULT_HEADER_QUOTA",
    "DEFAULT_FRAME_SIZE",
    "HTTP2_PREFACE",
    "FrameAccumulator",
    "Http2ByteRelay",
    "RelayServer",
    "main",
]

HTTP2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
DEFAULT_FRAME_SIZE = 16 * 1024
DEFAULT_HEADER_QUOTA = 1024 * 1024
READ_CHUNK_SIZE = 64 * 1024

logger = logging.getLogger("h2.relay")


def error_code_value(error: BaseException | ErrorCodes | int | None) -> int:
    """Return the RFC 7540 error code carried by an exception or event."""
    if isinstance(error, ErrorCodes):
        return int(error)
    if isinstance(error, int):
        return error
    code = getattr(error, "error_code", ErrorCodes.PROTOCOL_ERROR)
    if isinstance(code, ErrorCodes):
        return int(code)
    if isinstance(code, int):
        return code
    return int(ErrorCodes.PROTOCOL_ERROR)


class FrameAccumulator:
    """
    Split an arbitrary byte stream into complete HTTP/2 frames.

    Partial frame headers and bodies are retained until the rest arrives.
    Frame boundaries are used by the relay so that events from one complete
    frame are dispatched before a later malformed frame in the same socket read
    can abort ``receive_data``.
    """

    def __init__(
        self,
        max_frame_size: int = DEFAULT_FRAME_SIZE,
        *,
        consume_preface: bool = False,
    ) -> None:
        self._buffer = bytearray()
        self._max_frame_size = max_frame_size
        self._preface = bytearray(HTTP2_PREFACE) if consume_preface else None

    def feed(self, data: bytes | bytearray | memoryview) -> list[bytes]:
        """Add input and return all complete frames currently available."""
        view = memoryview(data)
        if self._preface is not None:
            view = self._consume_preface(view)
            if not view:
                return []

        self._buffer.extend(view)
        frames: list[bytes] = []

        while len(self._buffer) >= 9:
            length = int.from_bytes(self._buffer[:3], "big")
            if length > self._max_frame_size:
                msg = (
                    f"HTTP/2 frame length {length} exceeds relay limit "
                    f"{self._max_frame_size}"
                )
                raise FrameTooLargeError(msg)

            frame_length = length + 9
            if len(self._buffer) < frame_length:
                # Wait for more bytes; the header and partial body stay buffered.
                break

            frames.append(bytes(self._buffer[:frame_length]))
            del self._buffer[:frame_length]

        return frames

    def _consume_preface(self, data: memoryview) -> memoryview:
        preface = self._preface
        assert preface is not None
        take = min(len(preface), len(data))
        if bytes(preface[:take]) != bytes(data[:take]):
            msg = "Invalid HTTP/2 client connection preface."
            raise ProtocolError(msg)

        del preface[:take]
        if not preface:
            self._preface = None
        return data[take:]


@dataclass(slots=True)
class QueuedChunk:
    """A received DATA payload and the offset already forwarded downstream."""

    data: bytes
    offset: int = 0
    end_stream: bool = False


@dataclass(slots=True)
class RelayStream:
    """Pair one downstream stream with its unique shared-upstream stream."""

    session: ClientRelaySession
    downstream_id: int
    upstream_id: int
    queue: deque[QueuedChunk] = field(default_factory=deque)
    upstream_finished: bool = False
    downstream_end_queued: bool = False
    canceled: bool = False


class ClientRelaySession:
    """One downstream client TCP connection and its independent HPACK state."""

    def __init__(
        self,
        relay: Http2ByteRelay,
        client_id: int,
        header_quota: int,
    ) -> None:
        self.relay = relay
        self.client_id = client_id
        config = H2Configuration(
            client_side=False,
            header_encoding=None,
            request_header_list_size_limit=header_quota,
        )
        self.connection = H2Connection(config=config)

        # FrameAccumulator removes the actual client preface before h2 sees the
        # frames.  Tell h2's server frame buffer that the expected preface has
        # already been consumed.
        self.connection.receive_data(HTTP2_PREFACE)
        self.connection.initiate_connection()

        self.output = bytearray(self.connection.data_to_send())
        self.frames = FrameAccumulator(consume_preface=True)
        self.streams: dict[int, RelayStream] = {}

        self.terminating = False
        self.closed = False
        self.goaway_code: int | None = None


class Http2ByteRelay:
    """
    I/O-free multiplexing relay core.

    Typical embedding::

        relay = Http2ByteRelay()
        cid = relay.add_client()
        relay.feed_client(cid, client_bytes)
        relay.feed_upstream(upstream_bytes)
        client_bytes = relay.read_client_output(cid)
        upstream_bytes = relay.read_upstream_output()

    All methods are synchronous and must be called from one coordination
    thread (or externally serialized).  The core never retains a complete
    64 MiB response: each stream has at most the bytes allowed by the relevant
    HTTP/2 flow-control windows plus one partially forwarded DATA chunk.
    """

    def __init__(
        self,
        *,
        header_quota: int = DEFAULT_HEADER_QUOTA,
        max_frame_size: int = DEFAULT_FRAME_SIZE,
    ) -> None:
        self.header_quota = header_quota
        self.max_frame_size = max_frame_size

        upstream_config = H2Configuration(client_side=True, header_encoding=None)
        self.upstream = H2Connection(config=upstream_config)
        self.upstream.initiate_connection()
        self.upstream_output = bytearray(self.upstream.data_to_send())
        self.upstream_frames = FrameAccumulator(max_frame_size=max_frame_size)

        self.clients: dict[int, ClientRelaySession] = {}
        self.upstream_streams: dict[int, RelayStream] = {}
        self._next_client_id = 1

        # Credits are coalesced per input batch.  Connection-level credit is
        # always returned for received DATA bytes; stream-level credit is only
        # returned after bytes have been accepted by the downstream h2 stack.
        self._connection_credit = 0
        self._stream_credits: dict[int, int] = {}
        self.upstream_closed = False

    # ------------------------------------------------------------------ I/O

    def add_client(self) -> int:
        """Register a new downstream connection and queue its server SETTINGS."""
        client_id = self._next_client_id
        self._next_client_id += 1
        self.clients[client_id] = ClientRelaySession(
            relay=self,
            client_id=client_id,
            header_quota=self.header_quota,
        )
        return client_id

    def remove_client(self, client_id: int) -> None:
        """Remove a client after its socket closed, cancelling its upstream work."""
        session = self.clients.pop(client_id, None)
        if session is None:
            return
        session.closed = True
        for stream in list(session.streams.values()):
            self._cancel_stream(stream, int(ErrorCodes.CANCEL))
        session.streams.clear()
        self._flush_upstream_credits()
        self._drain_upstream()

    def feed_client(self, client_id: int, data: bytes | bytearray | memoryview) -> None:
        """Process bytes received from one downstream client."""
        session = self.clients.get(client_id)
        if session is None or session.closed:
            return

        try:
            frames = session.frames.feed(data)
        except ProtocolError as exc:
            self._fail_client(session, exc)
            return

        for frame in frames:
            try:
                events = session.connection.receive_data(frame)
            except ProtocolError as exc:
                self._fail_client(session, exc)
                return

            for event in events:
                self._handle_client_event(session, event)

        # A connection-level WINDOW_UPDATE can unblock every stream on this
        # client; stream-specific updates are handled in the event loop.
        for stream in list(session.streams.values()):
            self._flush_stream(stream)

        self._flush_upstream_credits()
        self._drain_client_output(session)
        self._drain_upstream()

    # Backwards-friendly descriptive alias.
    client_received = feed_client

    def feed_upstream(self, data: bytes | bytearray | memoryview) -> None:
        """Process bytes received from the single shared upstream connection."""
        if self.upstream_closed:
            return

        try:
            frames = self.upstream_frames.feed(data)
        except ProtocolError as exc:
            logger.warning("Upstream frame protocol error: %s", exc)
            self.upstream_closed = True
            self._drain_upstream()
            return

        for frame in frames:
            try:
                events = self.upstream.receive_data(frame)
            except ProtocolError as exc:
                logger.warning("Upstream HTTP/2 protocol error: %s", exc)
                self.upstream_closed = True
                self._drain_upstream()
                return

            for event in events:
                self._handle_upstream_event(event)

        self._flush_upstream_credits()
        for session in self.clients.values():
            self._drain_client_output(session)
        self._drain_upstream()

    upstream_received = feed_upstream

    def read_client_output(self, client_id: int, max_bytes: int | None = None) -> bytes:
        """Read and remove queued bytes destined for a client socket."""
        session = self.clients.get(client_id)
        if session is None:
            return b""
        if max_bytes is None:
            data = bytes(session.output)
            session.output.clear()
        else:
            amount = min(max_bytes, len(session.output))
            data = bytes(session.output[:amount])
            del session.output[:amount]
        return data

    def read_upstream_output(self, max_bytes: int | None = None) -> bytes:
        """Read and remove queued bytes destined for the upstream socket."""
        if max_bytes is None:
            data = bytes(self.upstream_output)
            self.upstream_output.clear()
        else:
            amount = min(max_bytes, len(self.upstream_output))
            data = bytes(self.upstream_output[:amount])
            del self.upstream_output[:amount]
        return data

    # ------------------------------------------------------- client events

    def _handle_client_event(self, session: ClientRelaySession, event: Any) -> None:
        if isinstance(event, RequestReceived):
            self._on_client_request(session, event)
        elif isinstance(event, StreamReset):
            if event.remote_reset:
                stream = session.streams.get(event.stream_id)
                if stream is not None:
                    code = error_code_value(event.error_code)
                    self._cancel_stream(stream, code)
        elif isinstance(event, ConnectionTerminated):
            # The client gracefully closed its HTTP/2 connection.  Cancel all
            # requests still using the shared upstream connection.
            session.terminating = True
            session.goaway_code = error_code_value(event.error_code)
            for stream in list(session.streams.values()):
                self._cancel_stream(stream, int(ErrorCodes.CANCEL))
        elif isinstance(event, WindowUpdated):
            if event.stream_id:
                stream = session.streams.get(event.stream_id)
                if stream is not None:
                    self._flush_stream(stream)
            else:
                for stream in list(session.streams.values()):
                    self._flush_stream(stream)
        # SETTINGS/PING/PRIORITY and acknowledged events need no relay action;
        # h2 has already emitted the required ACKs or frames.

    def _on_client_request(self, session: ClientRelaySession, event: RequestReceived) -> None:
        headers = list(event.headers or [])
        method = next((value for name, value in headers if name == b":method"), None)

        # This gateway scope is explicitly ordinary, bodyless GET requests.
        if method != b"GET" or event.stream_ended is None:
            if method == b"GET":
                session.connection.reset_stream(
                    event.stream_id,
                    int(ErrorCodes.PROTOCOL_ERROR),
                )
            else:
                session.connection.send_headers(
                    event.stream_id,
                    [(b":status", b"405"), (b"content-length", b"0")],
                    end_stream=True,
                )
            self._drain_client_output(session)
            return

        try:
            upstream_id = self.upstream.get_next_available_stream_id()
            self.upstream.send_headers(upstream_id, headers, end_stream=True)
        except H2Error as exc:
            logger.warning("Unable to open upstream stream: %s", exc)
            try:
                session.connection.send_headers(
                    event.stream_id,
                    [(b":status", b"502"), (b"content-length", b"0")],
                    end_stream=True,
                )
                self._drain_client_output(session)
            except H2Error:
                pass
            return

        stream = RelayStream(
            session=session,
            downstream_id=event.stream_id,
            upstream_id=upstream_id,
        )
        session.streams[event.stream_id] = stream
        self.upstream_streams[upstream_id] = stream
        self._drain_upstream()

    def _fail_client(self, session: ClientRelaySession, exc: ProtocolError) -> None:
        code = error_code_value(exc)
        session.terminating = True
        session.goaway_code = code
        logger.info(
            "Closing downstream client %d with GOAWAY code %d: %s",
            session.client_id,
            code,
            exc,
        )

        # Exceptions raised by H2Connection.receive_data have already queued
        # the RFC-correct GOAWAY.  FrameAccumulator errors occur before h2 has
        # seen the frame, so queue GOAWAY here.
        if session.connection.state_machine.state is not ConnectionState.CLOSED:
            try:
                session.connection.close_connection(code)
            except H2Error as close_exc:
                logger.debug("Could not queue client GOAWAY: %s", close_exc)

        for stream in list(session.streams.values()):
            self._cancel_stream(stream, int(ErrorCodes.CANCEL))

        self._flush_upstream_credits()
        self._drain_client_output(session)
        self._drain_upstream()

    # ------------------------------------------------------ upstream events

    def _handle_upstream_event(self, event: Any) -> None:
        if isinstance(event, ResponseReceived):
            stream = self.upstream_streams.get(event.stream_id)
            if stream is None or stream.canceled:
                return

            end_stream = event.stream_ended is not None
            try:
                stream.session.connection.send_headers(
                    stream.downstream_id,
                    list(event.headers or []),
                    end_stream=end_stream,
                )
            except H2Error as exc:
                logger.warning("Failed to forward response headers: %s", exc)
                self._cancel_stream(stream, int(ErrorCodes.INTERNAL_ERROR))
                return

            if end_stream:
                stream.upstream_finished = True
                stream.downstream_end_queued = True
            self._drain_client_output(stream.session)
            self._maybe_remove_stream(stream)

        elif isinstance(event, TrailersReceived):
            stream = self.upstream_streams.get(event.stream_id)
            if stream is None or stream.canceled:
                return
            try:
                stream.session.connection.send_headers(
                    stream.downstream_id,
                    list(event.headers or []),
                    end_stream=True,
                )
            except H2Error as exc:
                logger.warning("Failed to forward response trailers: %s", exc)
                self._cancel_stream(stream, int(ErrorCodes.INTERNAL_ERROR))
                return
            stream.upstream_finished = True
            stream.downstream_end_queued = True
            self._drain_client_output(stream.session)
            self._maybe_remove_stream(stream)

        elif isinstance(event, DataReceived):
            # Connection-level flow control is shared by all upstream streams.
            # Return this credit immediately in a batched WINDOW_UPDATE so a
            # blocked slow stream cannot starve unrelated fast streams.
            self._connection_credit += event.flow_controlled_length

            stream = self.upstream_streams.get(event.stream_id)
            if stream is None or stream.canceled:
                return

            stream.queue.append(
                QueuedChunk(
                    data=event.data,
                    end_stream=event.stream_ended is not None,
                )
            )
            if event.stream_ended is not None:
                stream.upstream_finished = True

            # Padding is flow-controlled but is not forwarded; return its
            # stream-level credit as well.  Connection credit was accounted
            # for above via flow_controlled_length.
            padding_length = event.flow_controlled_length - len(event.data)
            if padding_length > 0 and not stream.upstream_finished:
                self._stream_credits[stream.upstream_id] = (
                    self._stream_credits.get(stream.upstream_id, 0) + padding_length
                )

            self._flush_stream(stream)
            self._drain_client_output(stream.session)
            self._maybe_remove_stream(stream)

        elif isinstance(event, StreamEnded):
            stream = self.upstream_streams.get(event.stream_id)
            if stream is not None:
                stream.upstream_finished = True
                self._flush_stream(stream)
                self._drain_client_output(stream.session)
                self._maybe_remove_stream(stream)

        elif isinstance(event, StreamReset):
            stream = self.upstream_streams.get(event.stream_id)
            if stream is None:
                return
            code = error_code_value(event.error_code)
            try:
                stream.session.connection.reset_stream(stream.downstream_id, code)
                self._drain_client_output(stream.session)
            except H2Error as exc:
                logger.debug("Could not reset downstream stream: %s", exc)
            self._remove_stream(stream)

        elif isinstance(event, ConnectionTerminated):
            logger.warning(
                "Upstream connection terminated code=%s last_stream=%s",
                event.error_code,
                event.last_stream_id,
            )
            self.upstream_closed = True
            for stream in list(self.upstream_streams.values()):
                self._remove_stream(stream)

    # -------------------------------------------------------- data pumping

    def _flush_stream(self, stream: RelayStream) -> None:
        """
        Send as much queued upstream data as downstream flow control allows.

        Bytes accepted by the downstream h2 stack become stream-level upstream
        credits.  Bytes still in ``stream.queue`` retain upstream backpressure.
        """
        connection = stream.session.connection
        sent = 0

        while stream.queue:
            chunk = stream.queue[0]
            if chunk.offset >= len(chunk.data):
                stream.queue.popleft()
                continue

            window = connection.local_flow_control_window(stream.downstream_id)
            if window <= 0:
                break

            frame_limit = connection.max_outbound_frame_size
            size = min(window, frame_limit, len(chunk.data) - chunk.offset)
            if size <= 0:
                break

            part = memoryview(chunk.data)[chunk.offset : chunk.offset + size]
            final_part = chunk.end_stream and chunk.offset + size == len(chunk.data)

            connection.send_data(
                stream.downstream_id,
                part,
                end_stream=final_part,
            )

            chunk.offset += size
            sent += size

            if chunk.offset >= len(chunk.data):
                stream.queue.popleft()
            if final_part:
                stream.downstream_end_queued = True

        if sent and not stream.upstream_finished and not stream.canceled:
            self._stream_credits[stream.upstream_id] = (
                self._stream_credits.get(stream.upstream_id, 0) + sent
            )

        self._maybe_remove_stream(stream)

    def _flush_upstream_credits(self) -> None:
        if self._connection_credit:
            amount = self._connection_credit
            self._connection_credit = 0
            try:
                self.upstream.increment_flow_control_window(amount, None)
            except H2Error as exc:
                logger.debug("Could not send connection WINDOW_UPDATE: %s", exc)

        for upstream_id, amount in list(self._stream_credits.items()):
            self._stream_credits.pop(upstream_id, None)
            stream = self.upstream_streams.get(upstream_id)
            if stream is None or stream.upstream_finished or stream.canceled:
                continue
            try:
                self.upstream.increment_flow_control_window(amount, upstream_id)
            except H2Error as exc:
                logger.debug("Could not send stream WINDOW_UPDATE: %s", exc)

        self._drain_upstream()

    def _cancel_stream(self, stream: RelayStream, code: int) -> None:
        if stream.canceled:
            return
        stream.canceled = True
        self._stream_credits.pop(stream.upstream_id, None)
        try:
            self.upstream.reset_stream(stream.upstream_id, code)
        except H2Error as exc:
            logger.debug("Could not cancel upstream stream %d: %s", stream.upstream_id, exc)
        self._remove_stream(stream)

    def _remove_stream(self, stream: RelayStream) -> None:
        stream.session.streams.pop(stream.downstream_id, None)
        self.upstream_streams.pop(stream.upstream_id, None)
        self._stream_credits.pop(stream.upstream_id, None)

    def _maybe_remove_stream(self, stream: RelayStream) -> None:
        if (
            stream.upstream_finished
            and not stream.queue
            and stream.downstream_end_queued
        ):
            self._remove_stream(stream)

    @staticmethod
    def _drain_client_output(session: ClientRelaySession) -> None:
        data = session.connection.data_to_send()
        if data:
            session.output.extend(data)

    def _drain_upstream(self) -> None:
        data = self.upstream.data_to_send()
        if data:
            self.upstream_output.extend(data)


# ---------------------------------------------------------------------------
# Socket driver
# ---------------------------------------------------------------------------


class RelayServer:
    """
    Non-blocking ``selectors`` driver for :class:`Http2ByteRelay`.

    One thread owns all sockets and relay state.  Each ``recv`` is limited to
    64 KiB and writes are flushed as soon as the selector reports writability.
    This keeps per-connection buffering bounded by HTTP/2 flow windows rather
    than by report size.
    """

    def __init__(
        self,
        listen_host: str,
        listen_port: int,
        upstream_host: str,
        upstream_port: int,
        *,
        relay: Http2ByteRelay | None = None,
        chunk_size: int = READ_CHUNK_SIZE,
        listen_backlog: int = 128,
    ) -> None:
        self.relay = relay or Http2ByteRelay()
        self.chunk_size = chunk_size
        self._stop = False

        self.listen_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listen_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listen_socket.bind((listen_host, listen_port))
        self.listen_socket.listen(listen_backlog)
        self.listen_socket.setblocking(False)

        self.upstream_socket = socket.create_connection(
            (upstream_host, upstream_port),
            timeout=10,
        )
        self.upstream_socket.setblocking(False)

        self.selector = selectors.DefaultSelector()
        self.selector.register(
            self.listen_socket,
            selectors.EVENT_READ,
            data=("listen", 0),
        )
        self.selector.register(
            self.upstream_socket,
            selectors.EVENT_READ,
            data=("upstream", 0),
        )

        self.client_sockets: dict[int, socket.socket] = {}
        self.client_write_queues: dict[int, bytearray] = {}
        self.upstream_write_queue = bytearray()

        # Send the shared upstream preface and SETTINGS immediately.
        self._flush_upstream_output()

    @property
    def listen_port(self) -> int:
        return int(self.listen_socket.getsockname()[1])

    def stop(self) -> None:
        self._stop = True

    def serve_forever(self) -> None:
        while not self._stop:
            try:
                key_events = self.selector.select(timeout=0.2)
            except InterruptedError:
                continue
            for key, events in key_events:
                try:
                    self._handle_key(key, events)
                except Exception:  # noqa: BLE001 - keep gateway process alive
                    logger.exception("Relay selector iteration failed")

    def close(self) -> None:
        for client_id in list(self.client_sockets):
            self._close_client(client_id)
        try:
            self.selector.unregister(self.upstream_socket)
        except (KeyError, OSError):
            pass
        try:
            self.upstream_socket.close()
        except OSError:
            pass
        try:
            self.selector.unregister(self.listen_socket)
        except (KeyError, OSError):
            pass
        try:
            self.listen_socket.close()
        except OSError:
            pass
        self.selector.close()

    def _handle_key(self, key: selectors.SelectorKey, events: int) -> None:
        kind, client_id = key.data
        if kind == "listen":
            if events & selectors.EVENT_READ:
                self._accept_clients()
        elif kind == "upstream":
            if events & selectors.EVENT_READ:
                self._read_upstream()
            if events & selectors.EVENT_WRITE:
                self._flush_upstream_writes()
        elif kind == "client":
            if events & selectors.EVENT_READ:
                self._read_client(client_id)
            if client_id in self.client_sockets and events & selectors.EVENT_WRITE:
                self._flush_client_writes(client_id)

    def _accept_clients(self) -> None:
        while True:
            try:
                client_socket, _address = self.listen_socket.accept()
            except BlockingIOError:
                return
            except OSError:
                logger.debug("Accept failed", exc_info=True)
                return

            client_socket.setblocking(False)
            client_id = self.relay.add_client()
            self.client_sockets[client_id] = client_socket
            self.client_write_queues[client_id] = bytearray()
            self.selector.register(
                client_socket,
                selectors.EVENT_READ,
                data=("client", client_id),
            )
            self._collect_client_output(client_id)
            self._flush_client_writes(client_id)

    def _read_client(self, client_id: int) -> None:
        client_socket = self.client_sockets.get(client_id)
        if client_socket is None:
            return

        try:
            chunk = client_socket.recv(self.chunk_size)
        except BlockingIOError:
            return
        except OSError:
            self._close_client(client_id)
            return

        if not chunk:
            self._close_client(client_id)
            return

        try:
            self.relay.feed_client(client_id, chunk)
        except Exception:  # noqa: BLE001 - isolate one bad connection
            logger.exception("Unhandled client relay error for %d", client_id)
            self._close_client(client_id)
            return

        self._collect_client_output(client_id)
        self._flush_client_writes(client_id)
        self._flush_upstream_output()

        session = self.relay.clients.get(client_id)
        queue = self.client_write_queues.get(client_id)
        if (
            session is not None
            and session.terminating
            and queue is not None
            and not queue
        ):
            # The GOAWAY has been fully handed to the kernel; close the hop.
            self._close_client(client_id)

    def _read_upstream(self) -> None:
        try:
            chunk = self.upstream_socket.recv(self.chunk_size)
        except BlockingIOError:
            return
        except OSError:
            logger.warning("Upstream socket read failed", exc_info=True)
            self._stop = True
            return

        if not chunk:
            logger.warning("Upstream connection closed by report service")
            self._stop = True
            return

        try:
            self.relay.feed_upstream(chunk)
        except Exception:  # noqa: BLE001 - keep serving downstream hops
            logger.exception("Unhandled upstream relay error")
            self._stop = True
            return

        for client_id in list(self.relay.clients):
            self._collect_client_output(client_id)
        for client_id in list(self.client_sockets):
            self._flush_client_writes(client_id)
        self._flush_upstream_output()

    def _collect_client_output(self, client_id: int) -> None:
        data = self.relay.read_client_output(client_id)
        if data:
            queue = self.client_write_queues.setdefault(client_id, bytearray())
            queue.extend(data)

    def _flush_client_writes(self, client_id: int) -> None:
        client_socket = self.client_sockets.get(client_id)
        queue = self.client_write_queues.get(client_id)
        if client_socket is None or queue is None:
            return

        while queue:
            try:
                sent = client_socket.send(queue)
            except BlockingIOError:
                break
            except OSError:
                self._close_client(client_id)
                return
            if sent <= 0:
                break
            del queue[:sent]

        self._update_client_interest(client_id)

        session = self.relay.clients.get(client_id)
        if session is not None and session.terminating and not queue:
            self._close_client(client_id)

    def _update_client_interest(self, client_id: int) -> None:
        client_socket = self.client_sockets.get(client_id)
        if client_socket is None:
            return
        queue = self.client_write_queues.get(client_id)
        session = self.relay.clients.get(client_id)

        events = 0
        if session is None or not session.terminating:
            events |= selectors.EVENT_READ
        if queue:
            events |= selectors.EVENT_WRITE

        try:
            self.selector.modify(
                client_socket,
                events,
                data=("client", client_id),
            )
        except (KeyError, OSError):
            pass

    def _flush_upstream_output(self) -> None:
        data = self.relay.read_upstream_output()
        if data:
            self.upstream_write_queue.extend(data)
        self._flush_upstream_writes()

    def _flush_upstream_writes(self) -> None:
        while self.upstream_write_queue:
            try:
                sent = self.upstream_socket.send(self.upstream_write_queue)
            except BlockingIOError:
                break
            except OSError:
                logger.warning("Upstream socket write failed", exc_info=True)
                self._stop = True
                return
            if sent <= 0:
                break
            del self.upstream_write_queue[:sent]

        events = selectors.EVENT_READ
        if self.upstream_write_queue:
            events |= selectors.EVENT_WRITE
        try:
            self.selector.modify(
                self.upstream_socket,
                events,
                data=("upstream", 0),
            )
        except (KeyError, OSError):
            pass

    def _close_client(self, client_id: int) -> None:
        client_socket = self.client_sockets.pop(client_id, None)
        self.client_write_queues.pop(client_id, None)
        if client_socket is not None:
            try:
                self.selector.unregister(client_socket)
            except (KeyError, OSError):
                pass
            try:
                client_socket.close()
            except OSError:
                pass

        # This cancels any upstream requests owned by the closed hop.
        self.relay.remove_client(client_id)
        self._flush_upstream_output()


def _parse_host_port(value: str, default_port: int) -> tuple[str, int]:
    if ":" not in value:
        return value, default_port
    host, port_text = value.rsplit(":", 1)
    return host or "127.0.0.1", int(port_text)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m h2.relay",
        description="Shared-upstream HTTP/2 report download gateway.",
    )
    parser.add_argument(
        "--listen",
        default="127.0.0.1:0",
        help="Downstream listen HOST:PORT (default 127.0.0.1:0).",
    )
    parser.add_argument(
        "--upstream",
        default=None,
        help="Single upstream report service HOST:PORT (alternative to --upstream-host/--upstream-port).",
    )
    parser.add_argument("--listen-host", default=None)
    parser.add_argument("--listen-port", type=int, default=None)
    parser.add_argument("--upstream-host", default=None)
    parser.add_argument("--upstream-port", type=int, default=None)
    parser.add_argument("--portfile", help="Write the actual listen port here.")
    parser.add_argument(
        "--header-quota",
        type=int,
        default=DEFAULT_HEADER_QUOTA,
        help="Per-downstream-connection decoded header-list quota.",
    )
    parser.add_argument("--log-level", default="INFO")
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=getattr(logging, args.log_level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )

    listen_host, listen_port = _parse_host_port(args.listen, 8080)
    if args.listen_host is not None:
        listen_host = args.listen_host
    if args.listen_port is not None:
        listen_port = args.listen_port

    if args.upstream is not None:
        upstream_host, upstream_port = _parse_host_port(args.upstream, 80)
    else:
        upstream_host, upstream_port = "127.0.0.1", 80
    if args.upstream_host is not None:
        upstream_host = args.upstream_host
    if args.upstream_port is not None:
        upstream_port = args.upstream_port
    if args.upstream_port <= 0:
        parser.error("an upstream address is required (--upstream or --upstream-port)")

    server = RelayServer(
        listen_host,
        listen_port,
        upstream_host,
        upstream_port,
        relay=Http2ByteRelay(header_quota=args.header_quota),
    )

    if args.portfile:
        with open(args.portfile, "w", encoding="ascii") as handle:
            handle.write(str(server.listen_port))
            handle.flush()
            import os

            os.fsync(handle.fileno())

    def _request_stop(_signum: int, _frame: Any) -> None:
        server.stop()

    signal.signal(signal.SIGTERM, _request_stop)
    signal.signal(signal.SIGINT, _request_stop)

    logger.info(
        "HTTP/2 relay listening on %s:%d; upstream %s:%d",
        listen_host,
        server.listen_port,
        upstream_host,
        upstream_port,
    )
    try:
        server.serve_forever()
    finally:
        server.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
