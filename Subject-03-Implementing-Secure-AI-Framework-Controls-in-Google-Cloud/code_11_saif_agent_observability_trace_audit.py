# Topic: SAIF Agent Observability, Step Telemetry & Cloud Trace Audit Guard
# Keywords/Synonyms: gcp, cloud-trace, cloud-logging, cloud-monitoring, agent-observability, saif
# Cloud, Pillar & Subject: GCP | Pillar-05-Google-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-03-Implementing-Secure-AI-Framework-Controls-in-Google-Cloud
# Linked Notes: Subject-03 -> Notes [1]

import os

EXPECTED_PROJECT_ID = os.getenv("EXPECTED_PROJECT_ID", "saif-ai-prod-01")
LEAST_PRIVILEGE_POLICY = {
    "role": "roles/cloudtrace.agent",
    "permissions": [
        "cloudtrace.traces.patch",
        "logging.logEntries.create",
        "monitoring.timeSeries.create",
    ],
}

def verify_project_lock(project_client=None):
    active_project = project_client.get_project_id() if project_client else os.getenv("GOOGLE_CLOUD_PROJECT", EXPECTED_PROJECT_ID)
    if active_project != EXPECTED_PROJECT_ID:
        raise PermissionError(f"Rogue GCP Project detected: {active_project}")
    return active_project

def record_agent_execution_trace(trace_id, agent_id, tool_steps, max_allowed_steps=10):
    if not trace_id or not agent_id:
        raise ValueError("Valid Cloud Trace ID and Agent ID are required for observability")
    if len(tool_steps) > max_allowed_steps:
        raise ValueError("Agent autonomous loop exceeded max_allowed_steps circuit breaker")
    for step in tool_steps:
        if "action" not in step or "actor" not in step:
            raise ValueError("Every agent step must log explicit action and actor identity")
    return {
        "TraceId": trace_id,
        "AgentId": agent_id,
        "RecordedSteps": len(tool_steps),
        "Status": "TRACED",
    }

def cleanup_resources(trace_buffer):
    if isinstance(trace_buffer, list):
        trace_buffer.clear()
    return {"status": "TRACE_BUFFER_FLUSHED"}
