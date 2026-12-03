// Integration snippets for the one-time API key display. The key is interpolated as
// plain text into a string that React renders as text; it is not stored anywhere.
// APIs follow sdks/python/README.md, sdks/nodejs/README.md (@logsphere/sdk) and
// logsphere/ingestion/otlp.py (OTLP/HTTP logs).

export interface Snippets {
  python: string;
  node: string;
  curl: string;
  otlp: string;
}

const ENDPOINT = "https://YOUR-INGEST-HOST";

export function buildSnippets(key: string, environment = "production"): Snippets {
  return {
    python: `pip install logsphere-sdk

import os
from logsphere_sdk import LogSphereClient

client = LogSphereClient(
    api_key=os.environ["LOGSPHERE_API_KEY"],  # export LOGSPHERE_API_KEY=${key}
    endpoint="${ENDPOINT}",
    environment="${environment}",
    service="my-service",
)
client.info("Hello from LogSphere", order_id="ORD-100")`,
    node: `npm install @logsphere/sdk   # Node 20 or newer

import { LogSphereClient } from "@logsphere/sdk";

const logs = new LogSphereClient({
  apiKey: process.env.LOGSPHERE_KEY, // export LOGSPHERE_KEY=${key}
  endpoint: "${ENDPOINT}",
  service: "my-service",
  environment: "${environment}",
});
logs.info("Hello from LogSphere", { orderId: 42 });
process.on("SIGTERM", async () => { await logs.close(3000); process.exit(0); });`,
    curl: `curl -X POST "${ENDPOINT}/v1/ingest/logs" \\
  -H "Authorization: Bearer ${key}" \\
  -H "Content-Type: application/json" \\
  -d '{"environment":"${environment}","events":[{"level":"INFO","message":"Hello from LogSphere"}]}'`,
    otlp: `# OpenTelemetry SDK or Collector, OTLP/HTTP logs (protobuf or JSON, optional gzip)
export OTEL_EXPORTER_OTLP_LOGS_ENDPOINT="${ENDPOINT}/v1/ingest/otlp/v1/logs"
export OTEL_EXPORTER_OTLP_LOGS_PROTOCOL="http/protobuf"
export OTEL_EXPORTER_OTLP_LOGS_HEADERS="Authorization=Bearer%20${key},X-LogSphere-Environment=${environment}"`,
  };
}
