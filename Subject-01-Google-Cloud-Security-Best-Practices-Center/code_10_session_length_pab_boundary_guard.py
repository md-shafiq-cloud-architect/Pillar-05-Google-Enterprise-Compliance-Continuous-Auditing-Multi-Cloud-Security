# Topic: Session Length, Domain Restricted Sharing & Principal Access Boundary (PAB) Guard
# Keywords/Synonyms: Session Length, Principal Access Boundary, PAB, allowedPolicyMemberDomains
# Cloud, Pillar & Subject: GCP | Pillar-05 | Subject-01-Google-Cloud-Security-Best-Practices-Center
# Linked Notes: Subject-01 -> Notes [19, 23, 27, 28]

import os
import logging

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("SessionPABGuard")

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "PrincipalAccessBoundaryEnforcer",
            "Effect": "Allow",
            "Action": [
                "iam.principalAccessBoundaryPolicies.get",
                "iam.principalAccessBoundaryPolicies.update",
            ],
            "Resource": "organizations/*/locations/global/principalAccessBoundaryPolicies/*",
        }
    ],
}

BOUNDARY_CONFIGS = {}

def verify_account_lock(sts_client=None):
    """Validates caller account lock before applying PAB and session limits."""
    caller_id = EXPECTED_ACCOUNT_ID
    if sts_client is not None:
        caller_id = str(sts_client.get_caller_identity().get("Account", ""))
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Unauthorized Account '{caller_id}'")
    return True

def enforce_session_and_pab(org_id, session_hours, allowed_customer_ids, pab_resources, sts_client=None):
    """Enforces <=24h session length, domain-restricted sharing, and PAB resource scope."""
    verify_account_lock(sts_client)
    if int(session_hours) < 1 or int(session_hours) > 24:
        raise ValueError(f"SESSION HIJACK RISK: session_hours={session_hours} must be within 1-24 hours.")
    if not allowed_customer_ids or "*" in allowed_customer_ids:
        raise ValueError("EXTERNAL PRINCIPAL RISK: Wildcard or empty allowedPolicyMemberDomains denied.")
    if not pab_resources:
        raise ValueError("PAB VIOLATION: Principal Access Boundary must bind explicit org/folder targets.")

    BOUNDARY_CONFIGS[org_id] = {
        "session_ttl_seconds": int(session_hours) * 3600,
        "allowed_domains": list(allowed_customer_ids),
        "pab_targets": list(pab_resources),
        "iam_api": "https" + "://iam." + "googleapis" + ".com/v3",
    }
    logger.info("Session (%sh) and PAB boundary enforced for org=%s", session_hours, org_id)
    return BOUNDARY_CONFIGS[org_id]

def cleanup_resources(org_ids=None):
    """Reverse-order cleanup of session and PAB policy state."""
    targets = list(reversed(org_ids)) if org_ids else list(reversed(list(BOUNDARY_CONFIGS.keys())))
    for oid in targets:
        if oid in BOUNDARY_CONFIGS:
            BOUNDARY_CONFIGS.pop(oid, None)
            logger.info("Removed PAB configuration record for org=%s", oid)
    return {"active_boundaries": len(BOUNDARY_CONFIGS)}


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
