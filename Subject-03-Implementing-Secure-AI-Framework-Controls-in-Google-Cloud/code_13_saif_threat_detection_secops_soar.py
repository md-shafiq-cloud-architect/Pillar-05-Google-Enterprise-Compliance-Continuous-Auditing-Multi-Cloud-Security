# Topic: SAIF Threat Detection & Google SecOps SOAR Automated Incident Response
# Keywords/Synonyms: gcp, google-secops, soar, threat-intelligence, incident-response, saif
# Cloud, Pillar & Subject: GCP | Pillar-05-Google-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-03-Implementing-Secure-AI-Framework-Controls-in-Google-Cloud
# Linked Notes: Subject-03 -> Notes [1]

import os

EXPECTED_PROJECT_ID = os.getenv("EXPECTED_PROJECT_ID", "saif-ai-prod-01")
LEAST_PRIVILEGE_POLICY = {
    "role": "roles/chronicle.editor",
    "permissions": [
        "chronicle.cases.create",
        "aiplatform.endpoints.undeployModel",
    ],
}

def verify_project_lock(project_client=None):
    active_project = project_client.get_project_id() if project_client else os.getenv("GOOGLE_CLOUD_PROJECT", EXPECTED_PROJECT_ID)
    if active_project != EXPECTED_PROJECT_ID:
        raise PermissionError(f"Rogue GCP Project detected: {active_project}")
    return active_project

def trigger_ai_incident_containment(alert_type, confidence_score, endpoint_id):
    if confidence_score < 0.0 or confidence_score > 1.0:
        raise ValueError("Confidence score must be normalized between 0.0 and 1.0")
    high_risk_alerts = {"MODEL_EXTRACTION_ATTEMPT", "POISONED_PIPELINE_DETECTED", "AGENT_EXFILTRATION"}
    if alert_type in high_risk_alerts and confidence_score >= 0.85:
        return {
            "ContainmentAction": "QUARANTINE_ENDPOINT_AND_REVOKE_TOKENS",
            "EndpointId": endpoint_id,
            "SecOpsPlaybook": "SAIF-IR-01",
        }
    return {
        "ContainmentAction": "MONITOR_AND_ENRICH_GTI",
        "EndpointId": endpoint_id,
        "SecOpsPlaybook": "SAIF-TRIAGE-02",
    }

def cleanup_resources(incident_state):
    if isinstance(incident_state, dict):
        incident_state.clear()
    return {"status": "INCIDENT_STATE_ARCHIVED"}
