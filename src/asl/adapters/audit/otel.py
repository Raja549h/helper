import json
import logging
from typing import Any

from asl.adapters.base import AuditSink

logger = logging.getLogger(__name__)


class OTelAuditSink(AuditSink):
    """
    Enterprise OpenTelemetry (OTel) Audit Sink.
    Exports ASL security events and policy decisions to SIEM/Observability
    platforms (Datadog, Splunk, Elastic) via OTLP gRPC/HTTP.

    A sink configured as the audit destination is an assurance claim: the
    deployment is saying "these events are off-box". When the SDK is not
    installed, that claim is false, so the constructor raises instead of
    quietly setting ``enabled = False``. A deployment that genuinely wants
    best-effort tracing says so explicitly with ``required=False``.
    """

    def __init__(
        self,
        endpoint: str,
        service_name: str = "asl-gateway",
        *,
        required: bool = True,
    ):
        self.enabled = False
        self.required = required
        self._trace = None
        self.tracer = None
        try:
            from opentelemetry import trace
            from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter
            from opentelemetry.sdk.resources import Resource
            from opentelemetry.sdk.trace import TracerProvider
            from opentelemetry.sdk.trace.export import BatchSpanProcessor

            resource = Resource.create({"service.name": service_name})
            provider = TracerProvider(resource=resource)
            processor = BatchSpanProcessor(OTLPSpanExporter(endpoint=endpoint))
            provider.add_span_processor(processor)
            trace.set_tracer_provider(provider)

            self.tracer = trace.get_tracer(__name__)
            # The status codes are read on every audit event, so keep the
            # module here rather than re-importing it inside the method.
            self._trace = trace
            self.enabled = True
        except ImportError as exc:
            if required:
                logger.critical(
                    "OTel audit sink is required but the SDK cannot be imported (%s)",
                    type(exc).__name__,
                )
                raise RuntimeError(
                    "OTelAuditSink was configured as the audit destination, but the "
                    "opentelemetry SDK is not installed. Install it or pass "
                    "required=False; a missing SDK must not silently disable auditing."
                ) from exc
            logger.warning("opentelemetry SDK not installed. OTelAuditSink will no-op.")
            self.enabled = False

    async def log_event(self, tenant_id: str, event_type: str, payload: dict[str, Any]):
        if not self.enabled:
            return

        # Emit as an OTel trace span representing the security decision
        with self.tracer.start_as_current_span(f"asl.audit.{event_type}") as span:
            span.set_attribute("tenant.id", tenant_id)
            span.set_attribute("event.type", event_type)

            # Flatten payload for OTel attributes (simplified for refactor)
            for key, value in payload.items():
                if isinstance(value, (dict, list)):
                    span.set_attribute(f"payload.{key}", json.dumps(value))
                else:
                    span.set_attribute(f"payload.{key}", str(value))

            if event_type.startswith("action_blocked"):
                span.set_status(self._trace.StatusCode.ERROR, "Security Policy Violation")
            else:
                span.set_status(self._trace.StatusCode.OK)

    async def verify_chain(self, tenant_id: str) -> bool:
        """OTel spans are not a tamper-evident chain, so this cannot answer.

        Returning ``True`` here reported "verification passed" for a sink that
        never verified anything. Verification lives in :mod:`asl.audit.verify`;
        a caller that needs an answer must ask the thing that holds the chain.
        """
        raise NotImplementedError(
            "OTel trace export provides no local cryptographic verification; "
            "use asl.audit.verify.verify_log() against the audit chain."
        )
