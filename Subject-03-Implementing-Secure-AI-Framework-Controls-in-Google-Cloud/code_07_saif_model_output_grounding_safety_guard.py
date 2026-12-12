# Topic: SAIF Output Validation, Safety Thresholds & Vertex AI Grounding Enforcer
# Keywords/Synonyms: gcp, vertex-ai, grounding, output-sanitization, safety-filters, model-armor, saif
# Cloud, Pillar & Subject: GCP | Pillar-05-Google-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-03-Implementing-Secure-AI-Framework-Controls-in-Google-Cloud
# Linked Notes: Subject-03 -> Notes [1]

import os

EXPECTED_PROJECT_ID = os.getenv("EXPECTED_PROJECT_ID", "saif-ai-prod-01")
LEAST_PRIVILEGE_POLICY = {
    "role": "roles/aiplatform.user",
    "permissions": [
        "aiplatform.endpoints.predict",
        "modelarmor.locations.sanitizeModelResponse",
    ],
}

def verify_project_lock(project_client=None):
    active_project = project_client.get_project_id() if project_client else os.getenv("GOOGLE_CLOUD_PROJECT", EXPECTED_PROJECT_ID)
    if active_project != EXPECTED_PROJECT_ID:
        raise PermissionError(f"Rogue GCP Project detected: {active_project}")
    return active_project

def validate_grounded_model_output(ma_client, response_text, grounding_citations, safety_threshold="BLOCK_LOW_AND_ABOVE", location="us-central1"):
    allowed_thresholds = {"BLOCK_LOW_AND_ABOVE", "BLOCK_MEDIUM_AND_ABOVE"}
    if safety_threshold not in allowed_thresholds:
        raise ValueError("Weak safety filter threshold rejected; require BLOCK_LOW_AND_ABOVE or BLOCK_MEDIUM_AND_ABOVE")
    if not grounding_citations:
        raise ValueError("Ungrounded enterprise response rejected: at least one verified citation is required")
    if ma_client:
        tpl_name = f"projects/{EXPECTED_PROJECT_ID}/locations/{location}/templates/saif-output-guard"
        resp = ma_client.sanitize_model_response(
            request={"name": tpl_name, "model_response_data": {"text": response_text}}
        )
        if str(resp.sanitization_result.filter_match_state) == "MATCH_FOUND":
            raise ValueError("Model Armor blocked unsafe or sensitive data leakage in model output")
    return {
        "OutputApproved": True,
        "CitationCount": len(grounding_citations),
        "SafetyThreshold": safety_threshold,
    }

def cleanup_resources(output_audit_log):
    if isinstance(output_audit_log, list):
        output_audit_log.clear()
    return {"status": "OUTPUT_AUDIT_CLEARED"}
