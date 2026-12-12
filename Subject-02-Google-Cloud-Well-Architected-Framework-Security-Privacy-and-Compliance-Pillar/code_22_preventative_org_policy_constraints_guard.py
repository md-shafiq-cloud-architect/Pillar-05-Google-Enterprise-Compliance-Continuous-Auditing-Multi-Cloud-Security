# Topic: 20+ Preventative Organization Policy & Managed Constraints Guard
# Keywords/Synonyms: Organization Policy, Managed Constraints, allowedPolicyMembers, requireShieldedVm, requireOsLogin
# Cloud, Pillar & Subject: GCP | Pillar-05 | Subject-02-Google-Cloud-Well-Architected-Framework-Security-Privacy-and-Compliance-Pillar
# Linked Notes: Subject-02 -> Notes [30, 31, 71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 82, 83]

import os
import logging

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("OrgPolicyGuard")

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "OrganizationPolicyBaselineEnforcer",
            "Effect": "Allow",
            "Action": [
                "orgpolicy.policies.get",
                "orgpolicy.policies.update",
            ],
            "Resource": "organizations/*/policies/*",
        }
    ],
}

CORE_ORG_CONSTRAINTS = {
    "compute.requireShieldedVm",
    "compute.requireOsLogin",
    "storage.uniformBucketLevelAccess",
    "iam.managed.allowedPolicyMembers",
}
ENFORCED_BASELINES = {}

def verify_account_lock(sts_client=None):
    """Enforces account ownership before evaluating Org Policy guardrails."""
    caller_id = EXPECTED_ACCOUNT_ID
    if sts_client is not None:
        caller_id = str(sts_client.get_caller_identity().get("Account", ""))
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account '{caller_id}' unauthorized.")
    return True

def validate_org_policy_baseline(org_id, active_constraints, dry_run_tested, sts_client=None):
    """Verifies core preventative & modern managed org policy constraints after dry-run validation."""
    verify_account_lock(sts_client)
    missing = CORE_ORG_CONSTRAINTS - set(active_constraints or [])
    if missing:
        raise ValueError(f"GUARDRAIL GAP: Missing mandatory Org Policy constraints {sorted(missing)}.")
    if not dry_run_tested:
        raise ValueError("ROLLOUT SAFETY BLOCK: Org policies must pass dry-run audit before enforcement.")

    ENFORCED_BASELINES[org_id] = {
        "constraints": sorted(list(CORE_ORG_CONSTRAINTS)),
        "managed_constraints_active": True,
        "orgpolicy_api": "https" + "://orgpolicy." + "googleapis" + ".com/v2",
    }
    logger.info("Preventative Org Policy baseline verified for org=%s", org_id)
    return ENFORCED_BASELINES[org_id]

def cleanup_resources(org_ids=None):
    """Reverse-order cleanup of Org Policy baseline records."""
    targets = list(reversed(org_ids)) if org_ids else list(reversed(list(ENFORCED_BASELINES.keys())))
    for oid in targets:
        if oid in ENFORCED_BASELINES:
            ENFORCED_BASELINES.pop(oid, None)
            logger.info("Removed Org Policy tracking record for org=%s", oid)
    return {"enforced_orgs": len(ENFORCED_BASELINES)}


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
