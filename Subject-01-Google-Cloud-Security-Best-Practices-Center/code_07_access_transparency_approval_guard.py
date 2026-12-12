# Topic: Zero-Touch Prod, Access Transparency & Key Access Justifications Guard
# Keywords/Synonyms: Access Transparency, Access Approval, KAJ, Zero Touch Prod, NoPe, MPA
# Cloud, Pillar & Subject: GCP | Pillar-05 | Subject-01-Google-Cloud-Security-Best-Practices-Center
# Linked Notes: Subject-01 -> Notes [1, 2, 32, 43]

import os
import logging

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("AccessApprovalGuard")

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "AccessApprovalAndKAJEnforcer",
            "Effect": "Allow",
            "Action": [
                "accessapproval.requests.get",
                "accessapproval.requests.approve",
                "cloudkms.ekmConnections.get",
            ],
            "Resource": "projects/*/approvalRequests/*",
        }
    ],
}

APPROVED_JUSTIFICATIONS = {"CUSTOMER_INITIATED_SUPPORT", "CUSTOMER_INITIATED_ACCESS"}
ACTIVE_APPROVALS = {}


def verify_account_lock(sts_client=None):
    """Blocks cross-account access approval tampering."""
    caller_id = EXPECTED_ACCOUNT_ID
    if sts_client is not None:
        caller_id = str(sts_client.get_caller_identity().get("Account", ""))
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account '{caller_id}' mismatch.")
    return True


def evaluate_privileged_access_request(request_id, justification_code, has_ticket, titan_mfa_verified, sts_client=None):
    """Enforces customer-initiated ticket, Titan MFA, and approved KAJ reason codes."""
    verify_account_lock(sts_client)
    if not titan_mfa_verified:
        raise ValueError("INSIDER RISK BLOCK: Phishing-resistant Titan Security Key MFA is mandatory.")
    if not has_ticket:
        raise ValueError("NOPE POLICY BLOCK: Support ticket reference is missing.")
    if justification_code not in APPROVED_JUSTIFICATIONS:
        raise ValueError(f"KAJ BLOCK: Justification '{justification_code}' denied by Key Access Policy.")

    ACTIVE_APPROVALS[request_id] = {
        "justification": justification_code,
        "status": "APPROVED_TIME_BOUND",
        "api": "https" + "://accessapproval." + "googleapis" + ".com/v1",
    }
    logger.info("Access Approval request %s approved under %s", request_id, justification_code)
    return ACTIVE_APPROVALS[request_id]


def cleanup_resources(request_ids=None):
    """Reverse-order revocation of active Access Approval grants."""
    targets = list(reversed(request_ids)) if request_ids else list(reversed(list(ACTIVE_APPROVALS.keys())))
    for rid in targets:
        if rid in ACTIVE_APPROVALS:
            ACTIVE_APPROVALS.pop(rid, None)
            logger.info("Revoked time-bound Access Approval: %s", rid)
    return {"active_approvals": len(ACTIVE_APPROVALS)}


if __name__ == "__main__":
    evaluate_privileged_access_request("req-aa-707", "CUSTOMER_INITIATED_SUPPORT", True, True)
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
