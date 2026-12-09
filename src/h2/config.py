"""
h2/config
~~~~~~~~~

Objects for controlling the configuration of the HTTP/2 stack.
"""
from __future__ import annotations

import sys
from typing import Any


class _BooleanConfigOption:
    """
    Descriptor for handling a boolean config option.  This will block
    attempts to set boolean config options to non-bools.
    """

    def __init__(self, name: str) -> None:
        self.name = name
        self.attr_name = f"_{self.name}"

    def __get__(self, instance: Any, owner: Any) -> bool:
        return getattr(instance, self.attr_name)  # type: ignore

    def __set__(self, instance: Any, value: bool) -> None:
        if not isinstance(value, bool):
            msg = f"{self.name} must be a bool"
            raise ValueError(msg)  # noqa: TRY004
        setattr(instance, self.attr_name, value)


class DummyLogger:
    """
    A Logger object that does not actual logging, hence a DummyLogger.

    For the class the log operation is merely a no-op. The intent is to avoid
    conditionals being sprinkled throughout the h2 code for calls to
    logging functions when no logger is passed into the corresponding object.
    """

    def __init__(self, *vargs) -> None:  # type: ignore
        pass

    def debug(self, *vargs, **kwargs) -> None:  # type: ignore
        """
        No-op logging. Only level needed for now.
        """

    def trace(self, *vargs, **kwargs) -> None:  # type: ignore
        """
        No-op logging. Only level needed for now.
        """


class OutputLogger:
    """
    A Logger object that prints to stderr or any other file-like object.

    This class is provided for convenience and not part of the stable API.

    :param file: A file-like object passed to the print function.
        Defaults to ``sys.stderr``.
    :param trace: Enables trace-level output. Defaults to ``False``.
    """

    def __init__(self, file=None, trace_level=False) -> None:  # type: ignore
        super().__init__()
        self.file = file or sys.stderr
        self.trace_level = trace_level

    def debug(self, fmtstr, *args) -> None:  # type: ignore
        print(f"h2 (debug): {fmtstr % args}", file=self.file)

    def trace(self, fmtstr, *args) -> None:  # type: ignore
        if self.trace_level:
            print(f"h2 (trace): {fmtstr % args}", file=self.file)


class H2Configuration:
    """
    An object that controls the way a single HTTP/2 connection behaves.

    This object allows the users to customize behaviour. In particular, it
    allows users to enable or disable optional features, or to otherwise handle
    various unusual behaviours.

    This object has very little behaviour of its own: it mostly just ensures
    that configuration is self-consistent.

    :param client_side: Whether this object is to be used on the client side of
        a connection, or on the server side. Affects the logic used by the
        state machine, the default settings values, the allowable stream IDs,
        and several other properties. Defaults to ``True``.
    :type client_side: ``bool``

    :param header_encoding: Controls whether the headers emitted by this object
        in events are transparently decoded to ``unicode`` strings, and what
        encoding is used to do that decoding. This defaults to ``None``,
        meaning that headers will be returned as bytes. To automatically
        decode headers (that is, to return them as unicode strings), this can
        be set to the string name of any encoding, e.g. ``'utf-8'``.

        .. versionchanged:: 3.0.0
           Changed default value from ``'utf-8'`` to ``None``

    :type header_encoding: ``str``, ``False``, or ``None``

    :param validate_outbound_headers: Controls whether the headers emitted
        by this object are validated against the rules in RFC 7540.
        Disabling this setting will cause outbound header validation to
        be skipped, and allow the object to emit headers that may be illegal
        according to RFC 7540. Defaults to ``True``.
    :type validate_outbound_headers: ``bool``

    :param normalize_outbound_headers: Controls whether the headers emitted
        by this object are normalized before sending.  Disabling this setting
        will cause outbound header normalization to be skipped, and allow
        the object to emit headers that may be illegal according to
        RFC 7540. Defaults to ``True``.
    :type normalize_outbound_headers: ``bool``

    :param split_outbound_cookies: Controls whether the outbound cookie
        headers are split before sending or not. According to RFC 7540
        - 8.1.2.5 the outbound header cookie headers may be split to improve
        headers compression. Default is ``False``.
    :type split_outbound_cookies: ``bool``

    :param validate_inbound_headers: Controls whether the headers received
        by this object are validated against the rules in RFC 7540.
        Disabling this setting will cause inbound header validation to
        be skipped, and allow the object to receive headers that may be illegal
        according to RFC 7540. Defaults to ``True``.
    :type validate_inbound_headers: ``bool``

    :param normalize_inbound_headers: Controls whether the headers received by
        this object are normalized according to the rules of RFC 7540.
        Disabling this setting may lead to h2 emitting header blocks that
        some RFCs forbid, e.g. with multiple cookie fields.

        .. versionadded:: 3.0.0

    :type normalize_inbound_headers: ``bool``

    :param request_header_list_size_limit: An optional per-connection quota, in
        bytes, for the decoded header-list size (measured per RFC 7540
        Section 6.5.2 as the sum of ``32 + len(name) + len(value)`` for each
        header field) of the *initial request* of an inbound new stream on a
        server connection (``client_side=False``).

        When set to a positive integer and the quota is exceeded by an
        HPACK-valid header block, h2 does not deliver the request headers or
        body: it returns a
        :class:`RequestHeaderListSizeExceeded <h2.events.RequestHeaderListSizeExceeded>`
        event (carrying the stream ID and the measured size) and automatically
        sends a ``RST_STREAM`` frame for that stream, while the connection and
        all other streams keep running.  The rejected block is still fully
        decoded for HPACK state and validation purposes, so dynamic-table
        entries added by it remain usable by later requests.

        When ``None`` (the default), this feature is disabled and h2 keeps its
        legacy behaviour: header blocks larger than the
        ``SETTINGS_MAX_HEADER_LIST_SIZE`` limit (default 65536 bytes) raise
        :class:`DenialOfServiceError <h2.exceptions.DenialOfServiceError>` and
        tear down the whole connection with a GOAWAY.

        The ``request_header_quota`` keyword is an alias for this parameter.

        .. versionadded:: 4.5.0

    :type request_header_list_size_limit: ``int`` or ``None``

    :param grpc_receive_mode: Enables the optional server-side gRPC request
        body receive mode. When ``True`` on a server connection
        (``client_side=False``), inbound requests whose initial headers carry
        a ``content-type`` of ``application/grpc`` have their request bodies
        reassembled into individual gRPC messages: instead of
        :class:`DataReceived <h2.events.DataReceived>` events, the
        application receives one :class:`GrpcMessageReceived
        <h2.events.GrpcMessageReceived>` event per complete message, and
        h2 acknowledges the flow-controlled bytes of those streams itself.
        Malformed messages are rejected with a :class:`GrpcMessageError
        <h2.events.GrpcMessageError>` event and an automatic ``RST_STREAM``.
        Requests without a gRPC content type, and all traffic when this
        option is ``False`` (the default), keep the legacy raw-DATA
        behaviour. Has no effect on client connections.

        .. versionadded:: 4.5.0

    :type grpc_receive_mode: ``bool``

    :param grpc_max_message_size: The largest acceptable gRPC message payload
        in bytes, enforced against the 4-byte length prefix of each message
        when ``grpc_receive_mode`` is enabled. A message whose declared
        length exceeds this limit is rejected with a stream reset. Defaults
        to 4 MiB.

        .. versionadded:: 4.5.0

    :type grpc_max_message_size: ``int``

    :param grpc_message_budget: An optional connection-wide budget, in bytes,
        for gRPC message payloads when ``grpc_receive_mode`` is enabled.
        An admitted but not yet complete message occupies the budget at its
        declared length; a delivered message keeps occupying the budget until
        the application releases it with :meth:`H2Connection.
        release_grpc_message <h2.connection.H2Connection.release_grpc_message>`.
        A message that does not fit in the remaining budget is rejected with
        a stream reset. ``None`` (the default) disables the budget.

        .. versionadded:: 4.5.0

    :type grpc_message_budget: ``int`` or ``None``

    :param logger: A logger that conforms to the requirements for this module,
        those being no I/O and no context switches, which is needed in order
        to run in asynchronous operation.

        .. versionadded:: 2.6.0

    :type logger: ``logging.Logger``
    """

    client_side = _BooleanConfigOption("client_side")
    validate_outbound_headers = _BooleanConfigOption(
        "validate_outbound_headers",
    )
    normalize_outbound_headers = _BooleanConfigOption(
        "normalize_outbound_headers",
    )
    split_outbound_cookies = _BooleanConfigOption(
        "split_outbound_cookies",
    )
    validate_inbound_headers = _BooleanConfigOption(
        "validate_inbound_headers",
    )
    normalize_inbound_headers = _BooleanConfigOption(
        "normalize_inbound_headers",
    )
    grpc_receive_mode = _BooleanConfigOption("grpc_receive_mode")

    def __init__(self,
                 client_side: bool = True,
                 header_encoding: bool | str | None = None,
                 validate_outbound_headers: bool = True,
                 normalize_outbound_headers: bool = True,
                 split_outbound_cookies: bool = False,
                 validate_inbound_headers: bool = True,
                 normalize_inbound_headers: bool = True,
                 request_header_list_size_limit: int | None = None,
                 request_header_quota: int | None = None,
                 header_list_size_limit: int | None = None,
                 grpc_receive_mode: bool = False,
                 grpc_max_message_size: int = 4 * 1024 * 1024,
                 grpc_message_budget: int | None = None,
                 logger: DummyLogger | OutputLogger | None = None) -> None:
        self.client_side = client_side
        self.header_encoding = header_encoding
        self.validate_outbound_headers = validate_outbound_headers
        self.normalize_outbound_headers = normalize_outbound_headers
        self.split_outbound_cookies = split_outbound_cookies
        self.validate_inbound_headers = validate_inbound_headers
        self.normalize_inbound_headers = normalize_inbound_headers

        # ``request_header_quota`` and ``header_list_size_limit`` are aliases
        # for the canonical ``request_header_list_size_limit``.
        aliases = [
            ("request_header_quota", request_header_quota),
            ("header_list_size_limit", header_list_size_limit),
        ]
        for alias_name, alias_value in aliases:
            if alias_value is None:
                continue
            if (request_header_list_size_limit is not None and
                    alias_value != request_header_list_size_limit):
                msg = (
                    f"request_header_list_size_limit and {alias_name} must be "
                    "the same value"
                )
                raise ValueError(msg)
            request_header_list_size_limit = alias_value
        self.request_header_list_size_limit = request_header_list_size_limit

        self.grpc_receive_mode = grpc_receive_mode
        self.grpc_max_message_size = grpc_max_message_size
        self.grpc_message_budget = grpc_message_budget

        self.logger = logger or DummyLogger(__name__)

    @property
    def request_header_list_size_limit(self) -> int | None:
        """
        The per-connection quota, in bytes, for the decoded header-list size
        of inbound initial requests on a server connection. ``None`` disables
        stream-level quota rejection and preserves the legacy connection-wide
        ``MAX_HEADER_LIST_SIZE`` enforcement.
        """
        return self._request_header_list_size_limit

    @request_header_list_size_limit.setter
    def request_header_list_size_limit(self, value: int | None) -> None:
        if value is not None:
            if isinstance(value, bool) or not isinstance(value, int):
                msg = "request_header_list_size_limit must be an int or None"
                raise ValueError(msg)
            if value < 1:
                msg = "request_header_list_size_limit must be a positive integer"
                raise ValueError(msg)
        self._request_header_list_size_limit = value

    @property
    def request_header_quota(self) -> int | None:
        """
        Alias for :attr:`request_header_list_size_limit`.
        """
        return self._request_header_list_size_limit

    @request_header_quota.setter
    def request_header_quota(self, value: int | None) -> None:
        self.request_header_list_size_limit = value

    @property
    def header_list_size_limit(self) -> int | None:
        """
        Alias for :attr:`request_header_list_size_limit`.
        """
        return self._request_header_list_size_limit

    @header_list_size_limit.setter
    def header_list_size_limit(self, value: int | None) -> None:
        self.request_header_list_size_limit = value

    @property
    def grpc_max_message_size(self) -> int:
        """
        The largest acceptable gRPC message payload in bytes, enforced
        against the declared length of each message received in gRPC receive
        mode.
        """
        return self._grpc_max_message_size

    @grpc_max_message_size.setter
    def grpc_max_message_size(self, value: int) -> None:
        if isinstance(value, bool) or not isinstance(value, int):
            msg = "grpc_max_message_size must be an int"
            raise ValueError(msg)  # noqa: TRY004
        if value < 1:
            msg = "grpc_max_message_size must be a positive integer"
            raise ValueError(msg)
        self._grpc_max_message_size = value

    @property
    def grpc_message_budget(self) -> int | None:
        """
        The connection-wide budget in bytes for gRPC message payloads, or
        ``None`` when no budget is enforced.
        """
        return self._grpc_message_budget

    @grpc_message_budget.setter
    def grpc_message_budget(self, value: int | None) -> None:
        if value is not None:
            if isinstance(value, bool) or not isinstance(value, int):
                msg = "grpc_message_budget must be an int or None"
                raise ValueError(msg)
            if value < 1:
                msg = "grpc_message_budget must be a positive integer"
                raise ValueError(msg)
        self._grpc_message_budget = value

    @property
    def header_encoding(self) -> bool | str | None:
        """
        Controls whether the headers emitted by this object in events are
        transparently decoded to ``unicode`` strings, and what encoding is used
        to do that decoding. This defaults to ``None``, meaning that headers
        will be returned as bytes. To automatically decode headers (that is, to
        return them as unicode strings), this can be set to the string name of
        any encoding, e.g. ``'utf-8'``.
        """
        return self._header_encoding

    @header_encoding.setter
    def header_encoding(self, value: bool | str | None) -> None:
        """
        Enforces constraints on the value of header encoding.
        """
        if not isinstance(value, (bool, str, type(None))):
            msg = "header_encoding must be bool, string, or None"
            raise ValueError(msg)  # noqa: TRY004
        if value is True:
            msg = "header_encoding cannot be True"
            raise ValueError(msg)
        self._header_encoding = value
