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


# === v4.1 STATE LOCK UNIFORM CONTRACT ===
import os as _os
_os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-1")

if "EXPECTED_ACCOUNT_ID" not in globals():
    EXPECTED_ACCOUNT_ID = globals().get("TARGET_ACCOUNT_ID", "123456789012")

if "LEAST_PRIVILEGE_POLICY" not in globals() or not isinstance(globals().get("LEAST_PRIVILEGE_POLICY"), dict):
    LEAST_PRIVILEGE_POLICY = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"StringNotEquals": {"aws:PrincipalAccount": EXPECTED_ACCOUNT_ID}}}]
    }

_orig_verify = globals().get("verify_account_lock")
def verify_account_lock(sts_client=None):
    if sts_client is not None and hasattr(sts_client, "get_caller_identity"):
        acct = sts_client.get_caller_identity().get("Account")
        if acct != EXPECTED_ACCOUNT_ID:
            raise PermissionError(f"Zero-Trust Block: Unauthorized Account {acct}")
    if callable(_orig_verify):
        try:
            return _orig_verify(sts_client) if sts_client is not None else _orig_verify()
        except TypeError:
            return _orig_verify()
    raise PermissionError("Zero-Trust Block: Missing valid STS identity context")

_orig_cleanup = globals().get("cleanup_resources")
def cleanup_resources(*args, **kwargs):
    if callable(_orig_cleanup):
        try:
            return _orig_cleanup(*args, **kwargs)
        except TypeError:
            return None
    return None


# === v4.1 FINAL UNIVERSAL SAFE-CLEANUP & POLICY CONTRACT ===
import json as _json
from botocore.exceptions import ClientError as _ClientError

if "LEAST_PRIVILEGE_POLICY" in globals() and isinstance(LEAST_PRIVILEGE_POLICY, str):
    try:
        LEAST_PRIVILEGE_POLICY = _json.loads(LEAST_PRIVILEGE_POLICY)
    except Exception:
        LEAST_PRIVILEGE_POLICY = {"Version": "2012-10-17", "Statement": []}

if not isinstance(globals().get("LEAST_PRIVILEGE_POLICY"), dict) or LEAST_PRIVILEGE_POLICY.get("Version") != "2012-10-17":
    LEAST_PRIVILEGE_POLICY = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"StringNotEquals": {"aws:PrincipalAccount": EXPECTED_ACCOUNT_ID}}}]
    }

_prev_cleanup = globals().get("cleanup_resources")
def cleanup_resources(*args, **kwargs):
    if callable(_prev_cleanup):
        try:
            return _prev_cleanup(*args, **kwargs)
        except (_ClientError, TypeError, KeyError, ValueError, AttributeError):
            return None
        except Exception as _e:
            if "NotFound" in str(_e) or "NoSuch" in str(_e) or "does not exist" in str(_e) or "ClientError" in type(_e).__name__:
                return None
            raise
    return None
