"""
h2/header_quota
~~~~~~~~~~~~~~~

Quota-aware, memory-bounded decoding of inbound request header blocks.

The regular :meth:`hpack.Decoder.decode` API has two properties that make it
unsuitable for enforcing a small per-request header-list quota against a
possible HPACK bomb:

* it eagerly materialises every decoded header field, so a block that expands
  to hundreds of thousands of fields allocates hundreds of thousands of
  tuples (and their byte strings) before any limit can be enforced; and
* it stops processing the block (by raising ``OversizedHeaderListError``) as
  soon as its configured list size is exceeded, leaving the shared HPACK
  compression context partially updated.

This module provides :func:`decode_request_header_block`, which walks the same
HPACK element stream using the decoder's own element parsers (so wire
validation, Huffman decoding and dynamic-table updates are identical to a full
decode), while:

* counting the HTTP/2 header-list size defined by RFC 7540 Section 6.5.2 --
  the sum of ``32 + len(name) + len(value)`` for every decoded field -- and
  comparing it with the configured quota;
* retaining decoded fields only until the quota is crossed, after which the
  decoded fields are discarded but every remaining byte of the block is still
  processed; and
* always running the decoder's end-of-block table-size validation.

The returned :class:`HeaderBlockQuotaOutcome` tells the connection whether the
request is acceptable (``headers`` is populated) or must be rejected with a
stream reset (``exceeded`` is true).  Structural HPACK errors are reported as
:class:`~h2.exceptions.HeaderCompressionError`, which the connection layer
turns into a connection-wide GOAWAY with ``COMPRESSION_ERROR``.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from hpack.exceptions import HPACKError
from hpack.table import table_entry_size

from .exceptions import HeaderCompressionError

if TYPE_CHECKING:  # pragma: no cover
    from hpack.hpack import Decoder
    from hpack.struct import HeaderTuple


@dataclass(slots=True)
class HeaderBlockQuotaOutcome:
    """
    The result of decoding one complete request header block against a quota.

    :ivar headers: The decoded header fields as raw byte tuples when the block
        is within the quota; ``None`` when the quota was exceeded (the decoded
        fields were deliberately discarded to bound memory use).
    :ivar header_list_size: The full RFC 7540 header-list size of the block,
        counted across *all* fields even after the quota was crossed.
    :ivar quota: The configured quota in bytes.
    :ivar exceeded: Whether ``header_list_size`` is greater than ``quota``.
    """

    headers: list[HeaderTuple] | None
    header_list_size: int
    quota: int
    exceeded: bool


def decode_request_header_block(
    decoder: Decoder,
    encoded_header_block: bytes | memoryview,
    quota: int,
) -> HeaderBlockQuotaOutcome:
    """
    Decode a complete HPACK header block while enforcing a header-list quota.

    The shared ``decoder`` compression context is updated for the entire block
    regardless of whether the quota is crossed, so dynamic-table entries added
    by an over-quota block remain available to later header blocks on the same
    connection.

    :param decoder: The connection's shared HPACK decoder.
    :param encoded_header_block: The complete, reassembled HPACK-encoded header
        block (the concatenation of a HEADERS frame and its CONTINUATION
        frames).
    :param quota: The maximum accepted RFC 7540 header-list size in bytes.
    :returns: A :class:`HeaderBlockQuotaOutcome`.
    :raises HeaderCompressionError: If the block is not a valid HPACK encoding.
    """
    data = memoryview(encoded_header_block)
    data_len = len(data)

    headers: list[HeaderTuple] = []
    header_list_size = 0
    exceeded = False
    seen_header_field = False
    current_index = 0

    try:
        while current_index < data_len:
            # Dispatch on the first byte exactly as hpack's Decoder.decode does.
            current = data[current_index]
            indexed = bool(current & 0x80)
            literal_index = bool(current & 0x40)
            encoding_update = bool(current & 0x20)

            if indexed:
                header, consumed = decoder._decode_indexed(  # noqa: SLF001
                    data[current_index:],
                )
            elif literal_index:
                # Literal header field that may alter the header table.
                header, consumed = decoder._decode_literal_index(  # noqa: SLF001
                    data[current_index:],
                )
            elif encoding_update:
                # A table-size update is only legal at the very start of a
                # header block, before any header field.  Track field presence
                # independently of the retained header list, because that list
                # is dropped once the quota is crossed.
                if seen_header_field:
                    msg = "Table size update not at the start of the block"
                    raise HeaderCompressionError(msg)
                consumed = decoder._update_encoding_context(  # noqa: SLF001
                    data[current_index:],
                )
                header = None
            else:
                # Literal header field that must not alter the header table.
                header, consumed = decoder._decode_literal_no_index(  # noqa: SLF001
                    data[current_index:],
                )

            if header is not None:
                seen_header_field = True
                header_list_size += table_entry_size(header[0], header[1])

                if not exceeded:
                    if header_list_size > quota:
                        # The quota is crossed.  Discard the fields collected so
                        # far so that a huge repeated block cannot retain a
                        # large decoded list; keep walking the block below to
                        # validate it and update the compression context.
                        exceeded = True
                        headers = []
                    else:
                        headers.append(header)

            current_index += consumed

        # Replicate Decoder.decode's end-of-block check that the encoder did
        # not leave the dynamic table larger than our advertised limit.
        decoder._assert_valid_table_size()  # noqa: SLF001
    except HeaderCompressionError:
        raise
    except (HPACKError, IndexError, TypeError, UnicodeDecodeError) as e:
        # Mirror the broad translation used by h2.connection._decode_headers so
        # that every malformed HPACK encoding becomes a connection error.
        msg = f"Error decoding header block: {e}"
        raise HeaderCompressionError(msg) from e

    return HeaderBlockQuotaOutcome(
        headers=None if exceeded else headers,
        header_list_size=header_list_size,
        quota=quota,
        exceeded=exceeded,
    )
