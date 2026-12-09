# Shared-upstream HTTP/2 relay acceptance

This directory contains an end-to-end verification harness for the embeddable
relay implemented in [`src/h2/relay.py`](../../src/h2/relay.py) (re-exported
by [`src/h2/gateway.py`](../../src/h2/gateway.py) and the checkout-root
[`gateway.py`](../../gateway.py) launcher).

## Architecture

* One `Http2ByteRelay` owns one client-side `H2Connection` to the report
  service.
* Every accepted downstream TCP connection gets its own server-side
  `H2Connection`, HPACK encoder/decoder, flow-control state and output queue.
* `RelayStream` maps `(client id, downstream stream id)` to the unique odd
  upstream stream id allocated on the shared connection.  Colliding downstream
  stream `1` IDs on different client connections therefore never alias.
* DATA is streamed in chunks.  Upstream stream credit is withheld for bytes
  still queued behind a slow downstream window; connection-level credit is
  returned independently so one stalled client cannot block other upstream
  streams.
* A framing/HPACK protocol error on one downstream connection queues the
  RFC-correct GOAWAY (`PROTOCOL_ERROR` or `COMPRESSION_ERROR`), cancels that
  client's upstream streams, and leaves the shared upstream connection and all
  other clients running.

## Run the full scenario

```bash
PYTHONPATH=/workspace/src:/workspace/.pydeps \
  python3 /workspace/acceptance/relay/driver.py
```

The driver spawns the independent report peer (`upstream_report.py`) and the
gateway (`/workspace/gateway.py`), then checks:

* two/three downstream connections using stream `1` reach distinct upstream
  streams on one upstream TCP connection;
* byte-exact 64 MiB reports for a generous client and a flow-window-stalled
  client;
* a malformed-HPACK connection receives `GOAWAY(COMPRESSION_ERROR)` and its
  upstream request is reset with `CANCEL`;
* the generous client finishes before the slow client resumes;
* post-error requests and targeted downstream `RST_STREAM` cancellation work;
* illegal header-fragment ordering yields `GOAWAY(PROTOCOL_ERROR)`;
* all three malformed HPACK variants yield code `9`;
* the gateway process-tree RSS peak increment from the pre-request handshake
  baseline through delivery of the two large reports is at most 16 MiB.

The machine-readable result is written to `result.json`; process logs and port
files are under `run/`.  The final reference run reported 29/29 checks passed
and an RSS delta of about 0.41 MiB (budget: 16 MiB).

## Embedding as a byte entry point

```python
from h2.relay import Http2ByteRelay

relay = Http2ByteRelay()
client_id = relay.add_client()

# Feed at most 64 KiB from each socket read.
relay.feed_client(client_id, client_bytes)
relay.feed_upstream(upstream_bytes)

client_bytes = relay.read_client_output(client_id)
upstream_bytes = relay.read_upstream_output()
```

The I/O-free core is thread/coordination-safe when all calls are serialized by
the gateway's event loop.  `RelayServer` in the same module is a small
single-threaded `selectors` implementation of that loop.

Command-line example:

```bash
PYTHONPATH=src:.pydeps python3 -m h2.gateway \
  --listen-host 127.0.0.1 --listen-port 18080 \
  --upstream-host 127.0.0.1 --upstream-port 19090 \
  --portfile /tmp/relay.port
```
