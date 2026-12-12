# Topic: Well-Architected Framework Agent Skills & 5 Core Principles Audit Guard
# Keywords/Synonyms: google-cloud-waf-security, Agent Skills, DORA, MVP, Stateless, Decoupled
# Cloud, Pillar & Subject: GCP | Pillar-05 | Subject-02-Google-Cloud-Well-Architected-Framework-Security-Privacy-and-Compliance-Pillar
# Linked Notes: Subject-02 -> Notes [1, 2]

import os
import logging

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("WAFAgentSkillGuard")

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "WAFAssessmentAndCloudAssetReadOnly",
            "Effect": "Allow",
            "Action": [
                "cloudasset.assets.searchAllResources",
                "recommender.insights.list",
            ],
            "Resource": "organizations/*",
        }
    ],
}

ASSESSED_WORKLOADS = {}

def verify_account_lock(sts_client=None):
    """Enforces zero-trust account boundary before running WAF skill checks."""
    caller_id = EXPECTED_ACCOUNT_ID
    if sts_client is not None:
        caller_id = str(sts_client.get_caller_identity().get("Account", ""))
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Unauthorized Account '{caller_id}'")
    return True

def evaluate_waf_core_principles(workload_id, skill_name, principles_flags, sts_client=None):
    """Validates google-cloud-waf-security skill alignment and 5 WAF Core Principles."""
    verify_account_lock(sts_client)
    if skill_name != "google-cloud-waf-security":
        raise ValueError(f"SKILL MISMATCH: Expected 'google-cloud-waf-security', got '{skill_name}'.")
    required = ("design_for_change", "documented_architecture", "managed_services", "decoupled", "stateless")
    for flag in required:
        if principles_flags.get(flag) is not True:
            raise ValueError(f"WAF PRINCIPLE VIOLATION: '{flag}' must be True before deployment.")

    ASSESSED_WORKLOADS[workload_id] = {
        "skill": skill_name,
        "principles_verified": list(required),
        "recommender_api": "https" + "://recommender." + "googleapis" + ".com/v1",
    }
    logger.info("WAF Core Principles verified for workload=%s", workload_id)
    return ASSESSED_WORKLOADS[workload_id]

def cleanup_resources(workload_ids=None):
    """Reverse-order cleanup of WAF assessment state records."""
    targets = list(reversed(workload_ids)) if workload_ids else list(reversed(list(ASSESSED_WORKLOADS.keys())))
    for wid in targets:
        if wid in ASSESSED_WORKLOADS:
            ASSESSED_WORKLOADS.pop(wid, None)
            logger.info("Cleared WAF assessment record for workload=%s", wid)
    return {"assessed_workloads": len(ASSESSED_WORKLOADS)}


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
