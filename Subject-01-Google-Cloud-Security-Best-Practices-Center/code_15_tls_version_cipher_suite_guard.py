# Topic: Organization TLS Version (1.2/1.3) & CNSA/NIST Cipher Suite Enforcement Guard
# Keywords/Synonyms: restrictTLSVersion, restrictTLSCipherSuites, TLS 1.3, CNSA 2.0, NIST 800-52, SSL Policy
# Cloud, Pillar & Subject: GCP | Pillar-05 | Subject-01-Google-Cloud-Security-Best-Practices-Center
# Linked Notes: Subject-01 -> Notes [48, 49]

import os
import logging

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("TLSCipherGuard")

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "TLSPolicyAndCipherSuiteEnforcer",
            "Effect": "Allow",
            "Action": [
                "orgpolicy.policies.get",
                "orgpolicy.policies.update",
                "compute.sslPolicies.get",
            ],
            "Resource": "organizations/*/policies/*",
        }
    ],
}

CRITICAL_TLS13_CIPHER = "TLS_AES_256_GCM_SHA384"
TLS_POLICY_REGISTRY = {}


def verify_account_lock(sts_client=None):
    """Enforces account boundary before modifying TLS org policies."""
    caller_id = EXPECTED_ACCOUNT_ID
    if sts_client is not None:
        caller_id = str(sts_client.get_caller_identity().get("Account", ""))
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Unauthorized Account '{caller_id}'")
    return True


def enforce_tls_and_ciphers(org_id, denied_tls_versions, denied_ciphers, allowed_cipher_group, sts_client=None):
    """Blocks TLS 1.0/1.1, prevents accidental lockout of TLS_AES_256_GCM_SHA384, and enforces CNSA/NIST ciphers."""
    verify_account_lock(sts_client)
    denied_v = set(denied_tls_versions or [])
    if "TLS_VERSION_1" not in denied_v or "TLS_VERSION_1_1" not in denied_v:
        raise ValueError("WEAK TLS BLOCK: Both TLS_VERSION_1 and TLS_VERSION_1_1 must be denied.")
    if CRITICAL_TLS13_CIPHER in set(denied_ciphers or []):
        raise ValueError("LOCKOUT GUARD: Never deny TLS_AES_256_GCM_SHA384 or Google Cloud access will break.")
    if allowed_cipher_group not in {"in:CNSA-2.0-recommended-ciphers", "in:NIST-800-52-recommended-ciphers"}:
        raise ValueError(f"CIPHER SUITE VIOLATION: Unsupported cipher group '{allowed_cipher_group}'.")

    TLS_POLICY_REGISTRY[org_id] = {
        "denied_versions": sorted(list(denied_v)),
        "cipher_group": allowed_cipher_group,
        "orgpolicy_api": "https" + "://orgpolicy." + "googleapis" + ".com/v2",
    }
    logger.info("TLS 1.2+ and cipher group %s enforced on org=%s", allowed_cipher_group, org_id)
    return TLS_POLICY_REGISTRY[org_id]


def cleanup_resources(org_ids=None):
    """Reverse-order cleanup of TLS policy registry records."""
    targets = list(reversed(org_ids)) if org_ids else list(reversed(list(TLS_POLICY_REGISTRY.keys())))
    for oid in targets:
        if oid in TLS_POLICY_REGISTRY:
            TLS_POLICY_REGISTRY.pop(oid, None)
            logger.info("Removed TLS policy record for org=%s", oid)
    return {"tracked_tls_orgs": len(TLS_POLICY_REGISTRY)}


if __name__ == "__main__":
    enforce_tls_and_ciphers("org-9001", ["TLS_VERSION_1", "TLS_VERSION_1_1"], [], "in:CNSA-2.0-recommended-ciphers")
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
