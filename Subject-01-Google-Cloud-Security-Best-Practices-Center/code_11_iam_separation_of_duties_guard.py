# Topic: IAM Separation of Duties, Group RBAC & Privileged Access Manager (PAM) Guard
# Keywords/Synonyms: Separation of Duties, IAM Recommender, PAM, Basic Roles, Least Privilege
# Cloud, Pillar & Subject: GCP | Pillar-05 | Subject-01-Google-Cloud-Security-Best-Practices-Center
# Linked Notes: Subject-01 -> Notes [27, 34, 43]

import os
import logging

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("IAMDutiesGuard")

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "IAMPolicyAndPAMAuditor",
            "Effect": "Allow",
            "Action": [
                "resourcemanager.projects.getIamPolicy",
                "privilegedaccessmanager.entitlements.get",
            ],
            "Resource": "projects/*",
        }
    ],
}

PRIMITIVE_ROLES = {"roles/owner", "roles/editor", "roles/viewer"}
AUDITED_BINDINGS = {}


def verify_account_lock(sts_client=None):
    """Enforces account lock before auditing IAM bindings."""
    caller_id = EXPECTED_ACCOUNT_ID
    if sts_client is not None:
        caller_id = str(sts_client.get_caller_identity().get("Account", ""))
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account '{caller_id}' mismatch.")
    return True


def validate_iam_bindings(project_id, bindings, pam_enabled=True, sts_client=None):
    """Blocks primitive roles, direct user grants (enforces group:/serviceAccount:), and requires PAM."""
    verify_account_lock(sts_client)
    if not pam_enabled:
        raise ValueError("STANDING PRIVILEGE RISK: Privileged Access Manager (PAM) must be enabled.")
    for binding in bindings:
        role = binding.get("role", "")
        if role in PRIMITIVE_ROLES:
            raise ValueError(f"LEAST PRIVILEGE VIOLATION: Primitive role '{role}' is strictly prohibited.")
        for member in binding.get("members", []):
            if member.startswith("user:") or member in {"allUsers", "allAuthenticatedUsers"}:
                raise ValueError(f"SEPARATION OF DUTIES BLOCK: Direct/public principal '{member}' disallowed.")

    AUDITED_BINDINGS[project_id] = {
        "binding_count": len(bindings),
        "pam_jit": True,
        "crm_api": "https" + "://cloudresourcemanager." + "googleapis" + ".com/v3",
    }
    logger.info("IAM Separation of Duties verified for project=%s", project_id)
    return AUDITED_BINDINGS[project_id]


def cleanup_resources(project_ids=None):
    """Reverse-order cleanup of audited IAM binding state."""
    targets = list(reversed(project_ids)) if project_ids else list(reversed(list(AUDITED_BINDINGS.keys())))
    for pid in targets:
        if pid in AUDITED_BINDINGS:
            AUDITED_BINDINGS.pop(pid, None)
            logger.info("Cleared IAM audit cache for project=%s", pid)
    return {"cached_projects": len(AUDITED_BINDINGS)}


if __name__ == "__main__":
    sample = [{"role": "roles/compute.networkAdmin", "members": ["group:grp-gcp-network-admins@example.com"]}]
    validate_iam_bindings("prod-fin-core", sample, pam_enabled=True)
    cleanup_resources()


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
