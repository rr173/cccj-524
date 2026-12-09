# Request header quota — acceptance harness

These scripts exercise the per-server-connection request header quota added to
`h2` (`H2Configuration(request_header_list_size_limit=...)`, default `None` =
legacy behavior). They are **not** part of the h2 test suite; the maintained
unit/regression tests live in `tests/test_header_quota.py` and run under
`pytest`.

## In-process checks

```bash
/workspace/.venv/bin/python acceptance/inproc_check.py
```

Drives `H2Connection.receive_data` directly with the representative payload
(720,000 HPACK indexed repetitions of a 700-byte value plus a dynamic-table
entry added after the quota crossing), feeds every input in random slices of
at most 16 KiB at arbitrary byte boundaries, and verifies:

* the over-quota request yields one `RequestHeaderListSizeExceeded` event with
  stream id `3`, the full measured size (`531,360,784` bytes) and limit
  `8192`;
* exactly one `RST_STREAM(3, ENHANCE_YOUR_CALM)` is queued and no GOAWAY;
* the in-flight stream 1 body/response continues and a later stream 5
  references the post-overflow dynamic-table entry;
* invalid HPACK index / truncated literal / bad Huffman *after* the quota
  crossing raise `HeaderCompressionError` and queue `GOAWAY(COMPRESSION_ERROR)`;
* with the quota disabled the legacy `DenialOfServiceError` +
  `GOAWAY(ENHANCE_YOUR_CALM)` behavior is unchanged.

## Multi-process RSS acceptance

```bash
/workspace/.venv/bin/python acceptance/e2e/driver.py
```

`driver.py` is the independent peer process; it spawns `e2e/service.py` (a
threaded gateway using the modified `h2` from `src/`) as a separate service
process, performs a real HTTP/2 handshake over TCP, drives the same scenario,
and samples the RSS of the service process tree every 10 ms via `/proc`.

The budget baseline is the service RSS after the handshake and the in-flight
stream 1 headers are established while waiting for input. The measured window
ends when the rejected stream is reset and both normal streams (1 and 5) have
finished. The run also opens a second legal connection to the same service
process and sends the three malformed-HPACK cases before confirming the process
still serves another legal connection.

Outputs: `acceptance/e2e/result.json` (machine-readable results),
`acceptance/e2e/run/` (port, status JSONL, service log).

Observed on the reference container (Python 3.11, Linux): baseline service-tree
RSS ≈ 15.3 MiB; peak increment over the acceptance window ≈ 2.8 MiB
(well under the 24 MiB budget); the 720k-field block is walked in ≈ 1.4 s.
The peer process RSS is measured separately and is not part of the budget.
