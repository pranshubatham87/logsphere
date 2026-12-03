"""python -m logsphere {init-db,control-plane,ingestion,query,worker}"""

from __future__ import annotations

import argparse
import asyncio
import signal

import uvicorn
from prometheus_client import start_http_server

from logsphere import runtime
from logsphere.common.config import Settings
from logsphere.common.logging import configure_logging

DEFAULT_PORTS = {"control-plane": 8000, "ingestion": 8001, "query": 8002, "alerting": 8003}


async def serve(service: str, settings: Settings, host: str, port: int) -> None:
    async with runtime.api_application(service, settings) as app:
        config = uvicorn.Config(
            app,
            host=host,
            port=port,
            log_config=None,
            access_log=False,
            lifespan="off",  # runtime.api_application already manages it
            timeout_graceful_shutdown=20,
        )
        server = uvicorn.Server(config)
        _stop_on_signals(server)
        await server.serve()


def _stop_on_signals(server: uvicorn.Server) -> None:
    """After shutting down, uvicorn re-raises the signal into the handler it replaced.

    With the default handler that kills the process before dependencies are closed.
    """

    def handler(_signum: int, _frame: object) -> None:
        server.should_exit = True

    for name in ("SIGINT", "SIGTERM", "SIGBREAK"):
        if hasattr(signal, name):
            signal.signal(getattr(signal, name), handler)


async def work(settings: Settings) -> None:
    stop = asyncio.Event()
    runtime.install_stop_signals(stop)
    await runtime.run_worker(settings, stop)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="logsphere")
    parser.add_argument("service", choices=["init-db", *runtime.API_SERVICES, "worker"])
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int)
    parser.add_argument("--metrics-port", type=int, help="worker only: expose /metrics")
    args = parser.parse_args(argv)

    settings = Settings()
    configure_logging(args.service, settings.log_level)
    if args.service == "init-db":
        asyncio.run(runtime.init_database(settings))
    elif args.service == "worker":
        if args.metrics_port:
            start_http_server(args.metrics_port, addr=args.host)
        asyncio.run(work(settings))
    else:
        port = args.port or DEFAULT_PORTS[args.service]
        asyncio.run(serve(args.service, settings, args.host, port))


if __name__ == "__main__":
    main()
