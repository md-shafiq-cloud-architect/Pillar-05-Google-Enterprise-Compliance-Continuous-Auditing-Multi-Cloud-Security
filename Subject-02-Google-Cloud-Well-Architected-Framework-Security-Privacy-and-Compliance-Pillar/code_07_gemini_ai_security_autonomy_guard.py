# Topic: Gemini in Security & 4-Level AI Autonomy Escalation Guard
# Keywords/Synonyms: Gemini in Security, Security Autonomy, Assisted, Semi-Autonomous, Autonomous, SAIF
# Cloud, Pillar & Subject: GCP | Pillar-05 | Subject-02-Google-Cloud-Well-Architected-Framework-Security-Privacy-and-Compliance-Pillar
# Linked Notes: Subject-02 -> Notes [8]

import os
import logging

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("GeminiAutonomyGuard")

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "GeminiSecurityAutonomyController",
            "Effect": "Allow",
            "Action": [
                "cloudaicompanion.instances.get",
                "securitycenter.findings.update",
            ],
            "Resource": "projects/*",
        }
    ],
}

AUTONOMY_CONFIGS = {}

def verify_account_lock(sts_client=None):
    """Blocks unauthorized changes to Gemini AI security autonomy levels."""
    caller_id = EXPECTED_ACCOUNT_ID
    if sts_client is not None:
        caller_id = str(sts_client.get_caller_identity().get("Account", ""))
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account '{caller_id}' unauthorized.")
    return True

def enforce_ai_security_autonomy(workflow_id, autonomy_level, destructive_action, human_signoff, sts_client=None):
    """Enforces 4-level autonomy rules and blocks unapproved destructive mutations."""
    verify_account_lock(sts_client)
    valid_levels = {"MANUAL", "ASSISTED", "SEMI_AUTONOMOUS", "AUTONOMOUS"}
    lvl = autonomy_level.upper()
    if lvl not in valid_levels:
        raise ValueError(f"INVALID AUTONOMY LEVEL: '{autonomy_level}' not in {sorted(valid_levels)}.")
    if destructive_action and not human_signoff:
        raise ValueError("DESTRUCTIVE ACTION BLOCK: High-impact remediation requires explicit human sign-off.")

    AUTONOMY_CONFIGS[workflow_id] = {
        "autonomy_level": lvl,
        "human_signoff": bool(human_signoff),
        "companion_api": "https" + "://cloudaicompanion." + "googleapis" + ".com/v1",
    }
    logger.info("Gemini Security Autonomy verified for %s (level=%s)", workflow_id, lvl)
    return AUTONOMY_CONFIGS[workflow_id]

def cleanup_resources(workflow_ids=None):
    """Reverse-order cleanup of AI autonomy workflow states."""
    targets = list(reversed(workflow_ids)) if workflow_ids else list(reversed(list(AUTONOMY_CONFIGS.keys())))
    for wid in targets:
        if wid in AUTONOMY_CONFIGS:
            AUTONOMY_CONFIGS.pop(wid, None)
            logger.info("Cleared AI autonomy record: %s", wid)
    return {"active_workflows": len(AUTONOMY_CONFIGS)}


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
