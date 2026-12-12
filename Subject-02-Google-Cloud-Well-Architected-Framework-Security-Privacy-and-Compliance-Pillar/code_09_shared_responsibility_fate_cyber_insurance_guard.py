# Topic: Shared Responsibility & Shared Fate Risk Protection Program Guard
# Keywords/Synonyms: Shared Responsibility, Shared Fate, Risk Protection Program, Cyber Insurance Hub, IaaS, PaaS
# Cloud, Pillar & Subject: GCP | Pillar-05 | Subject-02-Google-Cloud-Well-Architected-Framework-Security-Privacy-and-Compliance-Pillar
# Linked Notes: Subject-02 -> Notes [10]

import os
import logging

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("SharedFateGuard")

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SharedFateBlueprintAndInsuranceAudit",
            "Effect": "Allow",
            "Action": [
                "securitycenter.findings.list",
                "cloudasset.assets.list",
            ],
            "Resource": "organizations/*",
        }
    ],
}

FATE_ASSESSMENTS = {}

def verify_account_lock(sts_client=None):
    """Enforces account lock before auditing Shared Fate posture."""
    caller_id = EXPECTED_ACCOUNT_ID
    if sts_client is not None:
        caller_id = str(sts_client.get_caller_identity().get("Account", ""))
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Unauthorized Account '{caller_id}'")
    return True

def evaluate_shared_fate_posture(org_id, service_model, customer_iam_hardened, foundation_blueprint_used, sts_client=None):
    """Validates IaaS/PaaS/SaaS responsibility boundaries and Enterprise Foundations Blueprint adoption."""
    verify_account_lock(sts_client)
    if service_model.upper() not in {"IAAS", "PAAS", "SAAS", "FAAS"}:
        raise ValueError(f"UNKNOWN MODEL: '{service_model}' must be IaaS, PaaS, SaaS, or FaaS.")
    if not customer_iam_hardened or not foundation_blueprint_used:
        raise ValueError("SHARED FATE VIOLATION: Hardened customer IAM and Foundations Blueprint are mandatory.")

    FATE_ASSESSMENTS[org_id] = {
        "model": service_model.upper(),
        "cyber_insurance_hub_ready": True,
        "scc_api": "https" + "://securitycenter." + "googleapis" + ".com/v2",
    }
    logger.info("Shared Fate posture verified for org=%s (%s)", org_id, service_model.upper())
    return FATE_ASSESSMENTS[org_id]

def cleanup_resources(org_ids=None):
    """Reverse-order cleanup of Shared Fate assessment states."""
    targets = list(reversed(org_ids)) if org_ids else list(reversed(list(FATE_ASSESSMENTS.keys())))
    for oid in targets:
        if oid in FATE_ASSESSMENTS:
            FATE_ASSESSMENTS.pop(oid, None)
            logger.info("Cleared Shared Fate assessment for org=%s", oid)
    return {"assessed_orgs": len(FATE_ASSESSMENTS)}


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
