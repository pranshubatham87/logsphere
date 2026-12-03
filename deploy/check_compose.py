#!/usr/bin/env python3
"""Static policy checks for deploy/compose.yaml. Needs PyYAML. Exit code 1 on any violation.

    python deploy/check_compose.py [path/to/compose.yaml]

These are rules this repository committed to; they do not prove the stack starts (that needs
a container engine: `docker compose config` and `up`).
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

import yaml

SECRET_NAME = re.compile(r"(PASSWORD|SECRET|TOKEN|KEY)", re.I)
# A value is acceptable when it is taken from the environment (${VAR...}) or is plainly not secret.
INTERPOLATED = re.compile(r"\$\{[A-Z_]+(:[?-][^}]*)?\}|\$\$")
PINNED = re.compile(r":(\d+\.\d+(\.\d+)?)([-.][A-Za-z0-9.]+)?$|:v\d+\.\d+(\.\d+)?$")


def _names(networks) -> list[str]:
    return list(networks) if isinstance(networks, (list, dict)) else []


def check(path: Path) -> list[str]:
    spec = yaml.safe_load(path.read_text(encoding="utf-8"))
    problems: list[str] = []
    services: dict = spec["services"]
    networks = spec.get("networks", {})
    if not networks.get("backend", {}).get("internal"):
        problems.append("network 'backend' must be internal: true")
    for name, service in services.items():
        image = service.get("image", "")
        if not image:
            problems.append(f"{name}: no image")
        elif not image.startswith("${") and not PINNED.search(image):
            problems.append(f"{name}: image {image!r} is not pinned to an exact version")
        if "mem_limit" not in service and "deploy" not in service:
            problems.append(f"{name}: no memory limit")
        for port in service.get("ports", []):
            if not str(port).startswith("127.0.0.1:"):
                problems.append(f"{name}: port {port!r} is not bound to 127.0.0.1")
        env = service.get("environment", {})
        if isinstance(env, list):
            env = dict(item.split("=", 1) for item in env)
        for key, value in env.items():
            if SECRET_NAME.search(key) and not INTERPOLATED.search(str(value)):
                problems.append(f"{name}: {key} holds a literal value; take it from .env")
            if "://" in str(value) and "@" in str(value) and not INTERPOLATED.search(str(value)):
                problems.append(f"{name}: {key} holds a URL with literal credentials")
        long_running = service.get("restart", "no") != "no"
        if long_running and "healthcheck" not in service:
            problems.append(f"{name}: long running service without a healthcheck")
        if "healthcheck" in service:
            test = service["healthcheck"].get("test", [])
            if test and test[0] not in ("CMD", "CMD-SHELL"):
                problems.append(f"{name}: healthcheck must start with CMD or CMD-SHELL")
        if "networks" in service and "edge" in service["networks"] and "ports" not in service:
            problems.append(f"{name}: on the edge network but publishes nothing")
        if name not in ("postgres", "kafka", "clickhouse", "grafana", "prometheus", "alertmanager",
                        "node-exporter", "redis", "kafka-topics") and service.get("cap_drop") != ["ALL"]:
            problems.append(f"{name}: should drop all capabilities")
        if "privileged" in service or service.get("network_mode") == "host":
            problems.append(f"{name}: privileged or host networking")
    for required in ("control-plane", "ingestion", "query", "alerting", "worker", "proxy"):
        if required not in services:
            problems.append(f"service {required} is missing")
    internal = {n for n, v in networks.items() if (v or {}).get("internal")}
    for name in ("postgres", "redis", "kafka", "clickhouse"):
        nets = set(_names(services.get(name, {}).get("networks", [])))
        if nets - internal:
            problems.append(f"{name}: data store on a non-internal network {sorted(nets - internal)}")
    worker_nets = set(_names(services.get("worker", {}).get("networks", [])))
    if "worker" in services and not worker_nets - internal:
        problems.append("worker has no network with a route out (webhooks and SMTP cannot be delivered)")
    for name, service in services.items():
        if name != "proxy" and "ports" in service and "edge" not in _names(service.get("networks", [])):
            problems.append(f"{name}: publishes ports from a network that is not 'edge'")
    conf = Path(__file__).with_name("proxy") / "default.conf"
    text = conf.read_text(encoding="utf-8") if conf.exists() else ""
    for needle in ("frame-ancestors 'none'", "X-Content-Type-Options", "Referrer-Policy", "metrics"):
        if needle not in text:
            problems.append(f"proxy/default.conf lacks {needle!r}")
    for volume in spec.get("volumes", {}):
        if not any(volume in str(v) for s in services.values() for v in s.get("volumes", [])):
            problems.append(f"volume {volume} is declared but unused")
    return problems


def main() -> int:
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).with_name("compose.yaml")
    problems = check(path)
    for problem in problems:
        print("FAIL", problem)
    print(f"{path}: {'OK' if not problems else str(len(problems)) + ' problem(s)'}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
