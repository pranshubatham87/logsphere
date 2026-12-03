# syntax=docker/dockerfile:1
# Build from the repository root:  podman build -f deploy/Dockerfile -t logsphere:local .
ARG PYTHON_IMAGE=docker.io/library/python:3.12.11-slim-bookworm

FROM ${PYTHON_IMAGE} AS build
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /src
COPY pyproject.toml ./
COPY logsphere ./logsphere
COPY sdks/python ./sdks/python
RUN python -m venv /opt/venv \
 && /opt/venv/bin/pip install ".[postgres,redis,kafka,clickhouse]"

FROM ${PYTHON_IMAGE}
LABEL org.opencontainers.image.title="logsphere" \
      org.opencontainers.image.description="LogSphere control plane, ingestion, query and worker"
ENV PATH=/opt/venv/bin:$PATH \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONHASHSEED=random
# Fixed numeric ids: no login shell, no home directory contents, nothing writable but /data.
RUN groupadd --system --gid 10001 logsphere \
 && useradd --system --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin logsphere \
 && mkdir /data && chown 10001:10001 /data
COPY --from=build /opt/venv /opt/venv
USER 10001:10001
WORKDIR /data
EXPOSE 8000 8001 8002 9100
# Overridden per service in compose; the default only prints usage.
ENTRYPOINT ["python", "-m", "logsphere"]
CMD ["--help"]
