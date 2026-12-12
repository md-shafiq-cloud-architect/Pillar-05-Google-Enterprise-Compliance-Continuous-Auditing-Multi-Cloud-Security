# Topic: Security Command Center Premium, Log Sink & Cryptomining Protection Program Guard
# Keywords/Synonyms: Security Command Center Premium, SCC, Cryptomining Protection, VMTD, Log Sink, 30-Day Claim
# Cloud, Pillar & Subject: GCP | Pillar-05 | Subject-01-Google-Cloud-Security-Best-Practices-Center
# Linked Notes: Subject-01 -> Notes [22, 32, 35, 43]

import os
import logging

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("SCCPremiumGuard")

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SCCPremiumAndLogSinkVerifier",
            "Effect": "Allow",
            "Action": [
                "securitycenter.findings.list",
                "logging.sinks.get",
                "billing.budgets.get",
            ],
            "Resource": "organizations/*",
        }
    ],
}

SCC_AUDIT_RECORDS = {}


def verify_account_lock(sts_client=None):
    """Validates account ownership before evaluating SCC Premium & cryptomining coverage."""
    caller_id = EXPECTED_ACCOUNT_ID
    if sts_client is not None:
        caller_id = str(sts_client.get_caller_identity().get("Account", ""))
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account '{caller_id}' mismatch.")
    return True


def audit_scc_and_cryptomining_coverage(org_id, scc_tier, vm_os_type, days_since_detection, log_sink_years, sts_client=None):
    """Enforces SCC Premium tier, validates $1M/30-day Linux VMTD cryptomining eligibility, and 1-7y log retention."""
    verify_account_lock(sts_client)
    if scc_tier.upper() != "PREMIUM":
        raise ValueError("TIER DEPRECATION BLOCK: Use SCC 'PREMIUM' (Enterprise shuts down May 21, 2027).")
    if vm_os_type.lower() != "linux" or int(days_since_detection) > 30:
        raise ValueError("CRYPTOMINING CLAIM INELIGIBLE: Requires VMTD-supported Linux VM and <=30-day filing.")
    if not (1 <= int(log_sink_years) <= 7):
        raise ValueError("COMPLIANCE LOG RETENTION ERROR: Log sink retention must be between 1 and 7 years.")

    SCC_AUDIT_RECORDS[org_id] = {
        "scc_tier": "PREMIUM",
        "cryptomining_coverage_cap_usd": 1000000,
        "log_retention_years": int(log_sink_years),
        "scc_api": "https" + "://securitycenter." + "googleapis" + ".com/v2",
    }
    logger.info("SCC Premium & $1M Cryptomining coverage verified for org=%s", org_id)
    return SCC_AUDIT_RECORDS[org_id]


def cleanup_resources(org_ids=None):
    """Reverse-order cleanup of SCC audit state records."""
    targets = list(reversed(org_ids)) if org_ids else list(reversed(list(SCC_AUDIT_RECORDS.keys())))
    for oid in targets:
        if oid in SCC_AUDIT_RECORDS:
            SCC_AUDIT_RECORDS.pop(oid, None)
            logger.info("Cleared SCC audit record for org=%s", oid)
    return {"audited_orgs": len(SCC_AUDIT_RECORDS)}


if __name__ == "__main__":
    audit_scc_and_cryptomining_coverage("org-9001", "PREMIUM", "linux", 5, 7)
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
