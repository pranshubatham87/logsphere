"""Standard library logging integration."""

from __future__ import annotations

import logging
import threading
import traceback
from datetime import datetime, timezone
from typing import Any

from logsphere_sdk.client import LogSphereClient, in_worker_thread

# Logs from the SDK and its transport would feed the queue they are reporting on.
IGNORED_LOGGERS = ("logsphere_sdk", "httpx", "httpcore", "h11", "h2", "hpack")
MAX_EXCEPTION_CHARS = 8_000

_PROMOTED = ("event_id", "service", "trace_id", "span_id", "request_id")
_STANDARD = frozenset(vars(logging.makeLogRecord({}))) | {"message", "asctime", "taskName"}
_local = threading.local()


def _level(levelno: int) -> str:
    for threshold, name in ((50, "FATAL"), (40, "ERROR"), (30, "WARN"), (20, "INFO"), (10, "DEBUG")):
        if levelno >= threshold:
            return name
    return "TRACE"


class LogSphereHandler(logging.Handler):
    """Send log records through a LogSphereClient without blocking.

    Pass a client (which you then close), or the client's constructor arguments
    to let the handler create and close its own. Values passed with extra= become
    attributes; event_id, service, trace_id, span_id and request_id become event
    fields.
    """

    def __init__(
        self,
        client: LogSphereClient | None = None,
        *,
        level: int = logging.NOTSET,
        **client_options: Any,
    ) -> None:
        if client is not None and client_options:
            raise TypeError("pass either a client or client options, not both")
        owns = client is None
        if client is None:
            client = LogSphereClient(**client_options)
        super().__init__(level)
        self.client = client
        self._owns_client = owns

    def filter(self, record: logging.LogRecord) -> Any:
        # Checked here, before the handler lock: the sender thread must never wait
        # for a lock that logging.shutdown() holds while it waits for the sender.
        if in_worker_thread() or getattr(_local, "active", False):
            return False
        if record.name.split(".", 1)[0] in IGNORED_LOGGERS:
            return False
        return super().filter(record)

    def emit(self, record: logging.LogRecord) -> None:
        _local.active = True  # a value's __str__ may log while being serialized
        try:
            self.client.emit(self._event(record))
        except Exception:
            # handleError() would print the record, which may hold sensitive data.
            self.client._refuse("invalid")
        finally:
            _local.active = False

    def _event(self, record: logging.LogRecord) -> dict[str, Any]:
        try:
            message = self.format(record) if self.formatter else record.getMessage()
        except Exception:
            # Bad format arguments: keep the template, which is still useful.
            message = record.msg if isinstance(record.msg, str) else "<unformattable log message>"
        event: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(record.created, timezone.utc).isoformat(),
            "level": _level(record.levelno),
            "message": message,
        }
        attributes: dict[str, Any] = {
            "logger": record.name,
            "module": record.module,
            "function": record.funcName,
            "line": record.lineno,
            "thread": record.threadName,
            "process": record.process,
        }
        for name, value in list(record.__dict__.items()):
            if name in _STANDARD:
                continue
            if name in _PROMOTED:
                event[name] = value
            else:
                attributes[name] = value
        if record.exc_info and record.exc_info[0] is not None:
            attributes["exception_type"] = record.exc_info[0].__name__
            text = "".join(traceback.format_exception(*record.exc_info))
            attributes["exception"] = text[-MAX_EXCEPTION_CHARS:]  # the end names the error
        if record.stack_info:
            attributes["stack"] = record.stack_info[-MAX_EXCEPTION_CHARS:]
        event["attributes"] = attributes
        return event

    def flush(self) -> None:
        self.client.flush()

    def close(self) -> None:
        try:
            if self._owns_client:
                self.client.close()
        finally:
            super().close()
