"""Helpers for offline analyzer tests: raw HTTP/2 frame construction."""
from __future__ import annotations

from hpack import Encoder

PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

FLAG_END_STREAM = 0x1
FLAG_ACK = 0x1
FLAG_END_HEADERS = 0x4
FLAG_PADDED = 0x8
FLAG_PRIORITY = 0x20

FRAME_DATA = 0x0
FRAME_HEADERS = 0x1
FRAME_RST_STREAM = 0x3
FRAME_SETTINGS = 0x4
FRAME_WINDOW_UPDATE = 0x8
FRAME_CONTINUATION = 0x9
FRAME_PING = 0x6
FRAME_GOAWAY = 0x7


def frame(ftype: int, flags: int, stream_id: int, payload: bytes) -> bytes:
    return (
        len(payload).to_bytes(3, "big")
        + bytes((ftype, flags))
        + (stream_id & 0x7FFFFFFF).to_bytes(4, "big")
        + payload
    )


def settings_frame(entries: list[tuple[int, int]], ack: bool = False) -> bytes:
    flags = FLAG_ACK if ack else 0
    payload = b"".join(
        ident.to_bytes(2, "big") + value.to_bytes(4, "big")
        for ident, value in entries
    )
    return frame(FRAME_SETTINGS, flags, 0, payload)


def window_update_frame(stream_id: int, increment: int) -> bytes:
    return frame(
        FRAME_WINDOW_UPDATE, 0, stream_id, (increment & 0x7FFFFFFF).to_bytes(4, "big"),
    )


def rst_frame(stream_id: int, error_code: int) -> bytes:
    return frame(FRAME_RST_STREAM, 0, stream_id, error_code.to_bytes(4, "big"))


def data_frame(
    stream_id: int,
    payload: bytes,
    end_stream: bool = False,
    pad: int | None = None,
) -> bytes:
    flags = FLAG_END_STREAM if end_stream else 0
    if pad is not None:
        flags |= FLAG_PADDED
        payload = bytes((pad,)) + payload + b"\x00" * pad
    return frame(FRAME_DATA, flags, stream_id, payload)


def headers_frame(
    stream_id: int,
    block: bytes,
    end_stream: bool = False,
    end_headers: bool = True,
    pad: int | None = None,
    priority: bool = False,
) -> bytes:
    flags = FLAG_END_HEADERS if end_headers else 0
    if end_stream:
        flags |= FLAG_END_STREAM
    payload = block
    if priority:
        flags |= FLAG_PRIORITY
        payload = b"\x00\x00\x00\x00\x00" + payload
    if pad is not None:
        flags |= FLAG_PADDED
        payload = bytes((pad,)) + payload + b"\x00" * pad
    return frame(FRAME_HEADERS, flags, stream_id, payload)


def continuation_frame(
    stream_id: int, block: bytes, end_headers: bool = True,
) -> bytes:
    flags = FLAG_END_HEADERS if end_headers else 0
    return frame(FRAME_CONTINUATION, flags, stream_id, block)


class HpackBlocks:
    """Encode header blocks while mirroring a per-direction dynamic table."""

    def __init__(self) -> None:
        self.encoder = Encoder()

    def encode(self, headers: list[tuple[bytes, bytes]]) -> bytes:
        return bytes(self.encoder.encode(headers))
