# Topic: SAIF User Transparency, Model Card Disclosure & Acceptable Use Policy Gate
# Keywords/Synonyms: gcp, model-cards, explainable-ai, acceptable-use-policy, transparency, saif
# Cloud, Pillar & Subject: GCP | Pillar-05-Google-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-03-Implementing-Secure-AI-Framework-Controls-in-Google-Cloud
# Linked Notes: Subject-03 -> Notes [1]

import os

EXPECTED_PROJECT_ID = os.getenv("EXPECTED_PROJECT_ID", "saif-ai-prod-01")
LEAST_PRIVILEGE_POLICY = {
    "role": "roles/aiplatform.viewer",
    "permissions": [
        "aiplatform.models.get",
        "aiplatform.endpoints.get",
    ],
}

def verify_project_lock(project_client=None):
    active_project = project_client.get_project_id() if project_client else os.getenv("GOOGLE_CLOUD_PROJECT", EXPECTED_PROJECT_ID)
    if active_project != EXPECTED_PROJECT_ID:
        raise PermissionError(f"Rogue GCP Project detected: {active_project}")
    return active_project

def validate_responsible_ai_disclosure(model_card_present, ai_disclosure_shown, aup_accepted, steering_signoff):
    if not model_card_present:
        raise ValueError("Model Card documentation is mandatory before production deployment")
    if not ai_disclosure_shown:
        raise ValueError("In-app AI interaction disclosure must be displayed to end users")
    if not aup_accepted:
        raise ValueError("Gen AI Prohibited Use & Acceptable Use Policy acceptance required")
    if not steering_signoff:
        raise ValueError("Internal AI Steering Committee approval is required for release")
    return {
        "ResponsibleInnovationGate": "PASS",
        "ModelCard": True,
        "UserTransparency": True,
    }

def cleanup_resources(disclosure_audit_cache):
    if isinstance(disclosure_audit_cache, dict):
        disclosure_audit_cache.clear()
    return {"status": "DISCLOSURE_CACHE_CLEARED"}
