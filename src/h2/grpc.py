"""
h2/grpc
~~~~~~~

Server-side reassembly of gRPC request bodies.

When the opt-in gRPC receive mode is enabled on a server connection (see
:attr:`H2Configuration.grpc_receive_mode <h2.config.H2Configuration>`), the
connection reassembles the request body of every inbound request whose
initial headers carry a ``content-type`` of ``application/grpc`` into
individual gRPC messages. Each message is framed on the wire as a 1-byte
compression flag (which must be ``0``: compressed messages are not accepted
by this mode), a 4-byte big-endian payload length, and the payload itself.

This module contains the two pieces of per-connection state that make that
work:

* :class:`GrpcMessageBudget`, which tracks the optional connection-wide
  limit on message payload bytes that have been admitted but not yet
  released by the application; and
* :class:`GrpcStreamReceiver`, the per-stream parser that turns arbitrary
  DATA frame fragmentations back into whole messages.

Neither class emits frames or events directly: the connection layer in
``h2.connection`` translates their results into
:class:`~h2.events.GrpcMessageReceived` and
:class:`~h2.events.GrpcMessageError` events and ``RST_STREAM`` frames.
"""
from __future__ import annotations

import enum
from dataclasses import dataclass
from typing import TYPE_CHECKING

from .errors import ErrorCodes

if TYPE_CHECKING:  # pragma: no cover
    from collections.abc import Iterable

    from hpack.struct import Header


class GrpcErrorKind(enum.Enum):
    """
    The reason a gRPC request message could not be received when the
    server-side gRPC receive mode is enabled. Carried by
    :attr:`GrpcMessageError.kind <h2.events.GrpcMessageError.kind>`.

    .. versionadded:: 4.5.0
    """

    #: The message prefix carried a compression flag other than ``0``. This
    #: receive mode only accepts uncompressed messages.
    UNSUPPORTED_COMPRESSION = "unsupported_compression"

    #: The declared message length exceeded the per-message limit configured
    #: with :attr:`H2Configuration.grpc_max_message_size
    #: <h2.config.H2Configuration.grpc_max_message_size>`.
    MESSAGE_TOO_LARGE = "message_too_large"

    #: The request ended (via DATA or trailers) in the middle of a message:
    #: either a partial 5-byte message prefix remained, or fewer payload bytes
    #: than the declared length.
    INCOMPLETE_MESSAGE = "incomplete_message"

    #: The message could not be admitted because the connection-wide gRPC
    #: message payload budget configured with
    #: :attr:`H2Configuration.grpc_message_budget
    #: <h2.config.H2Configuration.grpc_message_budget>` is exhausted.
    BUDGET_EXHAUSTED = "budget_exhausted"


#: The size of the gRPC message prefix: a 1-byte compression flag followed by
#: a 4-byte big-endian message length.
GRPC_MESSAGE_PREFIX_LENGTH = 5

#: The HTTP/2 error codes used when resetting a stream whose gRPC message
#: could not be received, keyed by failure kind.
GRPC_FAILURE_ERROR_CODES = {
    GrpcErrorKind.UNSUPPORTED_COMPRESSION: ErrorCodes.PROTOCOL_ERROR,
    GrpcErrorKind.MESSAGE_TOO_LARGE: ErrorCodes.ENHANCE_YOUR_CALM,
    GrpcErrorKind.INCOMPLETE_MESSAGE: ErrorCodes.PROTOCOL_ERROR,
    GrpcErrorKind.BUDGET_EXHAUSTED: ErrorCodes.ENHANCE_YOUR_CALM,
}


@dataclass(frozen=True)
class GrpcMessageFailure:
    """
    The internal result of a failed gRPC message parse or admission check.

    :ivar kind: The classification of the failure.
    :ivar detail: A human-readable description of the failure.
    """

    kind: GrpcErrorKind
    detail: str


class GrpcMessageBudget:
    """
    Tracks the connection-wide budget for gRPC message payload bytes.

    A message starts consuming budget, sized by its *declared* length, as
    soon as its prefix is parsed and it is admitted. The charge is kept when
    the message is delivered to the application, and is only returned when
    the application explicitly releases the message. If a stream ends or is
    reset while a message is still incomplete, that message's charge is
    returned instead. A ``limit`` of ``None`` means accounting still happens
    but admission never fails.
    """

    def __init__(self, limit: int | None) -> None:
        self.limit = limit

        #: The payload bytes currently charged against the budget.
        self.in_use = 0

        # Delivered-but-unreleased messages: (stream_id, message_id) -> size.
        self._delivered: dict[tuple[int, int], int] = {}

    def admit(self, size: int) -> bool:
        """
        Attempt to charge ``size`` payload bytes to the budget.

        :returns: ``True`` if the message may be admitted, ``False`` if the
            configured connection budget would be exceeded.
        """
        if self.limit is not None and self.in_use + size > self.limit:
            return False
        self.in_use += size
        return True

    def cancel_pending(self, size: int) -> None:
        """
        Return the charge of an admitted message that will never complete,
        because its stream ended or was reset while the message was
        incomplete.
        """
        self.in_use -= size
        assert self.in_use >= 0

    def mark_delivered(self, stream_id: int, message_id: int, size: int) -> None:
        """
        Record that an admitted message has been completed and delivered to
        the application. The charge moves from "pending" to "delivered": it
        keeps consuming budget until :meth:`release`.
        """
        self._delivered[(stream_id, message_id)] = size

    def release(self, stream_id: int, message_id: int) -> bool:
        """
        Release the budget held by a delivered message. Releasing a message
        that is not currently held (for example releasing the same message
        twice) is a no-op and never returns extra budget.

        :returns: ``True`` if a held message was released.
        """
        size = self._delivered.pop((stream_id, message_id), None)
        if size is None:
            return False
        self.in_use -= size
        assert self.in_use >= 0
        return True


class GrpcStreamReceiver:
    """
    Reassembles the gRPC messages of a single request body.

    Bytes are appended with :meth:`feed` as DATA frames arrive; complete
    messages are returned in order. The parser is oblivious to HTTP/2
    framing: padding has already been stripped by the frame layer, and
    messages may span frames, share a frame, or arrive byte-by-byte.

    :param stream_id: The stream this receiver belongs to.
    :param max_message_size: The largest acceptable declared message length.
    :param budget: The connection-wide budget tracker.
    """

    __slots__ = (
        "_budget",
        "_buffer",
        "_next_message_id",
        "_pending_length",
        "max_message_size",
        "stream_id",
    )

    def __init__(self,
                 stream_id: int,
                 max_message_size: int,
                 budget: GrpcMessageBudget) -> None:
        self.stream_id = stream_id
        self.max_message_size = max_message_size
        self._budget = budget
        self._buffer = bytearray()
        self._pending_length: int | None = None
        self._next_message_id = 0

    def feed(self, data: bytes) -> tuple[list[tuple[int, bytes]], GrpcMessageFailure | None]:
        """
        Consume a chunk of the request body.

        :returns: A tuple of the completed messages, as ``(message_id,
            payload)`` pairs in arrival order, and an optional failure. When
            a failure is returned the stream must be reset: the messages
            returned alongside it are still valid and must be delivered.
        """
        self._buffer += data
        return self._drain()

    def finish(self) -> GrpcMessageFailure | None:
        """
        Validate the parser state at the end of the request body, whether it
        ended with DATA or with trailers. Any leftover bytes -- a partial
        message prefix or a partially received payload -- mean the peer ended
        the request in the middle of a message.
        """
        if self._pending_length is not None:
            return GrpcMessageFailure(
                kind=GrpcErrorKind.INCOMPLETE_MESSAGE,
                detail=(
                    f"request ended inside a gRPC message: "
                    f"{self._pending_length} payload bytes declared, "
                    f"{len(self._buffer)} received"
                ),
            )
        if self._buffer:
            return GrpcMessageFailure(
                kind=GrpcErrorKind.INCOMPLETE_MESSAGE,
                detail=(
                    f"request ended with {len(self._buffer)} bytes of an "
                    f"incomplete gRPC message prefix"
                ),
            )
        return None

    def abandon(self) -> None:
        """
        Discard the parser state, returning the budget charge of any
        admitted-but-incomplete message. Delivered messages are unaffected:
        they remain charged until the application releases them. Safe to
        call more than once.
        """
        if self._pending_length is not None:
            self._budget.cancel_pending(self._pending_length)
            self._pending_length = None
        del self._buffer[:]

    def _drain(self) -> tuple[list[tuple[int, bytes]], GrpcMessageFailure | None]:
        """
        Parse as many complete messages as the buffered bytes allow.
        """
        messages: list[tuple[int, bytes]] = []

        while True:
            if self._pending_length is None:
                if len(self._buffer) < GRPC_MESSAGE_PREFIX_LENGTH:
                    return messages, None

                compression_flag = self._buffer[0]
                declared_length = int.from_bytes(self._buffer[1:5], "big")
                del self._buffer[:GRPC_MESSAGE_PREFIX_LENGTH]

                if compression_flag != 0:
                    return messages, GrpcMessageFailure(
                        kind=GrpcErrorKind.UNSUPPORTED_COMPRESSION,
                        detail=(
                            f"unsupported gRPC compression flag "
                            f"{compression_flag}: only uncompressed messages "
                            f"(flag 0) are accepted"
                        ),
                    )
                if declared_length > self.max_message_size:
                    return messages, GrpcMessageFailure(
                        kind=GrpcErrorKind.MESSAGE_TOO_LARGE,
                        detail=(
                            f"declared gRPC message length {declared_length} "
                            f"exceeds the per-message limit of "
                            f"{self.max_message_size} bytes"
                        ),
                    )
                if not self._budget.admit(declared_length):
                    # admit() only fails when a budget limit is configured.
                    limit = self._budget.limit
                    assert limit is not None
                    return messages, GrpcMessageFailure(
                        kind=GrpcErrorKind.BUDGET_EXHAUSTED,
                        detail=(
                            f"connection gRPC message budget exhausted: "
                            f"message declares {declared_length} payload "
                            f"bytes but only "
                            f"{limit - self._budget.in_use} of "
                            f"{limit} bytes remain"
                        ),
                    )
                self._pending_length = declared_length

            if len(self._buffer) < self._pending_length:
                # The rest of this message has not arrived yet.
                return messages, None

            payload = bytes(self._buffer[:self._pending_length])
            del self._buffer[:self._pending_length]

            message_id = self._next_message_id
            self._next_message_id += 1
            self._budget.mark_delivered(
                self.stream_id, message_id, self._pending_length,
            )
            messages.append((message_id, payload))
            self._pending_length = None


def is_grpc_request(headers: Iterable[Header]) -> bool:
    """
    Returns ``True`` if the initial request headers carry a ``content-type``
    of ``application/grpc``. Media type parameters (``application/grpc;
    charset=...``) and sub-type suffixes (``application/grpc+proto``) also
    match; unrelated types such as ``application/grpc-web`` do not.
    """
    for name, value in headers:
        name_bytes = name if isinstance(name, bytes) else name.encode("ascii")
        if name_bytes.lower() != b"content-type":
            continue
        value_bytes = (
            value if isinstance(value, bytes) else value.encode("ascii")
        )
        media_type = value_bytes.strip().lower()
        return (
            media_type == b"application/grpc"
            or media_type.startswith((b"application/grpc+", b"application/grpc;"))
        )
    return False
