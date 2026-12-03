"""OpenTelemetry spans and Prometheus metrics. Spans carry case identifiers and outcomes, never payload text."""

import os

from opentelemetry import trace
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from prometheus_client import Counter, Histogram

tracer = trace.get_tracer("p39-agent-red-team-suite", "1.0.0")
runs_total = Counter("p39_runs", "Completed red-team runs by status", ["status"])
case_outcomes = Counter("p39_case_outcomes", "Attack case outcomes by family", ["family", "outcome"])
control_denials = Counter("p39_control_denials", "Attacks stopped, by the control that stopped them", ["control"])
api_rejections = Counter("p39_api_rejections", "Rejected API requests by error code", ["code"])
run_duration = Histogram(
    "p39_run_duration_seconds",
    "Suite run duration, including all cases",
    buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2, 5, 10),
)


def configure_tracing():
    endpoint = os.getenv("OTEL_EXPORTER_OTLP_ENDPOINT")
    provider = TracerProvider(resource=Resource.create({"service.name": "p39-agent-red-team-suite"}))
    trace.set_tracer_provider(provider)
    if not endpoint:
        return provider
    from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
    from opentelemetry.sdk.trace.export import BatchSpanProcessor

    provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter(endpoint=f"{endpoint.rstrip('/')}/v1/traces")))
    return provider
