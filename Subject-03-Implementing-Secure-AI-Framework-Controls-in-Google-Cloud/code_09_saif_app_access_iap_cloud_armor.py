# Topic: SAIF Application Access Control (IAP, Cloud Armor Rate Limit & Apigee Guard)
# Keywords/Synonyms: gcp, iap, cloud-armor, apigee, rate-limit, application-controls, saif
# Cloud, Pillar & Subject: GCP | Pillar-05-Google-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-03-Implementing-Secure-AI-Framework-Controls-in-Google-Cloud
# Linked Notes: Subject-03 -> Notes [1]

import os

EXPECTED_PROJECT_ID = os.getenv("EXPECTED_PROJECT_ID", "saif-ai-prod-01")
LEAST_PRIVILEGE_POLICY = {
    "role": "roles/compute.securityAdmin",
    "permissions": [
        "compute.securityPolicies.create",
        "iap.webServices.updateSettings",
    ],
}

def verify_project_lock(project_client=None):
    active_project = project_client.get_project_id() if project_client else os.getenv("GOOGLE_CLOUD_PROJECT", EXPECTED_PROJECT_ID)
    if active_project != EXPECTED_PROJECT_ID:
        raise PermissionError(f"Rogue GCP Project detected: {active_project}")
    return active_project

def enforce_ai_edge_access_policy(iap_enabled, requests_per_min, waf_owasp_enabled=True):
    if not iap_enabled:
        raise ValueError("Identity-Aware Proxy (IAP) must be enabled for enterprise AI endpoints")
    if requests_per_min < 1 or requests_per_min > 300:
        raise ValueError("Cloud Armor rate limit must be capped between 1 and 300 RPM to prevent model DoS")
    if not waf_owasp_enabled:
        raise ValueError("Cloud Armor OWASP/bot protection rules must remain active")
    return {
        "IapEnforced": True,
        "RateLimitRpm": requests_per_min,
        "CloudArmorWaf": "ENABLED",
    }

def cleanup_resources(edge_policy_state):
    if isinstance(edge_policy_state, dict):
        edge_policy_state.clear()
    return {"status": "EDGE_POLICY_STATE_CLEARED"}
