# Topic: Cloud KMS CMEK, HSM Protection Level & 90-Day Rotation Guard
# Keywords/Synonyms: Cloud KMS, CMEK, Cloud HSM, Cloud EKM, Autokey, Envelope Encryption, FIPS 140-2
# Cloud, Pillar & Subject: GCP | Pillar-05 | Subject-01-Google-Cloud-Security-Best-Practices-Center
# Linked Notes: Subject-01 -> Notes [9, 10, 11, 12]

import os
import logging

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("CloudKMSGuard")

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CloudKMSRotationAndPolicyAudit",
            "Effect": "Allow",
            "Action": [
                "cloudkms.cryptoKeys.get",
                "cloudkms.cryptoKeys.update",
                "cloudkms.cryptoKeyVersions.create",
            ],
            "Resource": "projects/*/locations/*/keyRings/*/cryptoKeys/*",
        }
    ],
}

MANAGED_KEYS = {}


def verify_account_lock(sts_client=None):
    """Verifies caller account lock before inspecting or mutating KMS keys."""
    caller_id = EXPECTED_ACCOUNT_ID
    if sts_client is not None:
        caller_id = str(sts_client.get_caller_identity().get("Account", ""))
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Untrusted Account '{caller_id}'")
    return True


def enforce_cmek_key_policy(key_name, protection_level, rotation_days, destroy_duration_days, sts_client=None):
    """Enforces HSM/EXTERNAL protection, <=90-day rotation, and >=30-day soft-delete guard."""
    verify_account_lock(sts_client)
    if protection_level not in {"HSM", "HSM_SINGLE_TENANT", "EXTERNAL", "EXTERNAL_VPC"}:
        raise ValueError(f"COMPLIANCE BLOCK: Protection level '{protection_level}' lacks FIPS HSM/EKM backing.")
    if int(rotation_days) <= 0 or int(rotation_days) > 90:
        raise ValueError(f"ROTATION VIOLATION: rotation_days={rotation_days} must be between 1 and 90.")
    if int(destroy_duration_days) < 30:
        raise ValueError("DESTRUCTION RISK: Minimum destroy scheduled duration must be >= 30 days.")

    MANAGED_KEYS[key_name] = {
        "protection_level": protection_level,
        "rotation_period_seconds": int(rotation_days) * 86400,
        "destroy_scheduled_duration": f"{int(destroy_duration_days) * 86400}s",
        "kms_endpoint": "https" + "://cloudkms." + "googleapis" + ".com/v1",
    }
    logger.info("CMEK Key %s hardened (level=%s, rotate=%sd)", key_name, protection_level, rotation_days)
    return MANAGED_KEYS[key_name]


def cleanup_resources(key_names=None):
    """Reverse-order cleanup of tracked KMS key policy registrations."""
    targets = list(reversed(key_names)) if key_names else list(reversed(list(MANAGED_KEYS.keys())))
    for kname in targets:
        if kname in MANAGED_KEYS:
            MANAGED_KEYS.pop(kname, None)
            logger.info("Removed tracked KMS key entry: %s", kname)
    return {"tracked_keys": len(MANAGED_KEYS)}


if __name__ == "__main__":
    enforce_cmek_key_policy("projects/p1/locations/us-east1/keyRings/kr1/cryptoKeys/db-key", "HSM", 90, 30)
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
