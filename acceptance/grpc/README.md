# gRPC receive mode — acceptance harness

This script exercises the optional server-side gRPC request body receive
mode added to `h2` (`H2Configuration(grpc_receive_mode=True)`, plus
`grpc_max_message_size` and `grpc_message_budget`). It is **not** part of the
h2 test suite; the maintained unit/regression tests live in
`tests/test_grpc_receive.py` and run under `pytest`.

## In-process checks

```bash
python acceptance/grpc/inproc_check.py
```

Drives `H2Connection.receive_data` directly with the representative scenario
from the feature request, under the default HTTP/2 flow control windows
(65535 bytes), with a 128 KiB connection message budget and a 112 KiB
per-message limit, and verifies:

* a normal (non-gRPC) request on the same connection keeps delivering raw
  `DataReceived` events and is acknowledged by the application as usual;
* a 96 KiB gRPC message is reassembled exactly (content and order) while
  h2's own WINDOW_UPDATEs keep the default-window peer unblocked;
* while that message is incomplete, and again while it is delivered but
  unreleased, a 48 KiB message on another stream is rejected with a
  `GrpcMessageError` (`BUDGET_EXHAUSTED`) and `RST_STREAM`, and in-flight
  bytes of the rejected stream do not corrupt the connection window;
* after `release_grpc_message`, the same 48 KiB message succeeds on a new
  stream;
* an unsupported compression flag, an over-limit declared length, and an
  incomplete message at the end of the request (via DATA and via trailers)
  each produce a `GrpcMessageError` with the stream ID and reason plus a
  stream reset, complete earlier messages are still delivered, and the
  failed request is never reported as ended;
* the connection flow control window is returned exactly once for every
  byte ever received (`current + pending == 65535` throughout).
