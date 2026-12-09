"""
Public gateway entry point for the shared-upstream HTTP/2 byte relay.

The implementation lives in :mod:`h2.relay`; this module provides the shorter
``h2.gateway`` import name and ``python -m h2.gateway`` command.
"""
from __future__ import annotations

from .relay import (
    DEFAULT_FRAME_SIZE,
    DEFAULT_HEADER_QUOTA,
    HTTP2_PREFACE,
    FrameAccumulator,
    Http2ByteRelay,
    RelayServer,
    main,
)

__all__ = [
    "DEFAULT_FRAME_SIZE",
    "DEFAULT_HEADER_QUOTA",
    "HTTP2_PREFACE",
    "FrameAccumulator",
    "Http2ByteRelay",
    "RelayServer",
    "main",
]

if __name__ == "__main__":
    raise SystemExit(main())
