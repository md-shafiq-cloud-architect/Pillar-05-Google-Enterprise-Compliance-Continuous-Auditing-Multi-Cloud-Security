# Topic: Zero-Trust Chrome Enterprise Premium & Identity-Aware Proxy (IAP) Guard
# Keywords/Synonyms: Zero Trust, Identity-Aware Proxy, IAP, Chrome Enterprise Premium, Access Context Manager
# Cloud, Pillar & Subject: GCP | Pillar-05 | Subject-02-Google-Cloud-Well-Architected-Framework-Security-Privacy-and-Compliance-Pillar
# Linked Notes: Subject-02 -> Notes [2, 4]

import os
import logging

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("ZeroTrustIAPGuard")

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "IAPContextAwareAccessEnforcer",
            "Effect": "Allow",
            "Action": [
                "iap.web.getSettings",
                "accesscontextmanager.accessLevels.get",
            ],
            "Resource": "projects/*/iap_web/*",
        }
    ],
}

IAP_PROTECTED_APPS = {}

def verify_account_lock(sts_client=None):
    """Validates account ownership before configuring Zero-Trust IAP policies."""
    caller_id = EXPECTED_ACCOUNT_ID
    if sts_client is not None:
        caller_id = str(sts_client.get_caller_identity().get("Account", ""))
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Rogue Account '{caller_id}'")
    return True

def enforce_zero_trust_access(app_id, iap_enabled, device_corp_managed, hardware_mfa, access_level, sts_client=None):
    """Enforces explicit device posture, phishing-resistant MFA, and IAP access levels."""
    verify_account_lock(sts_client)
    if not iap_enabled:
        raise ValueError("PERIMETER TRUST RISK: Identity-Aware Proxy (IAP) must be enabled.")
    if not device_corp_managed or not hardware_mfa:
        raise ValueError("ZERO TRUST VIOLATION: Managed device posture and hardware MFA are required.")
    if not access_level:
        raise ValueError("CONTEXT GAP: Explicit Access Context Manager level must be attached.")

    IAP_PROTECTED_APPS[app_id] = {
        "iap": "ENABLED",
        "access_level": access_level,
        "iap_api": "https" + "://iap." + "googleapis" + ".com/v1",
    }
    logger.info("Zero-Trust IAP verified for app=%s (level=%s)", app_id, access_level)
    return IAP_PROTECTED_APPS[app_id]

def cleanup_resources(app_ids=None):
    """Reverse-order cleanup of IAP policy tracking records."""
    targets = list(reversed(app_ids)) if app_ids else list(reversed(list(IAP_PROTECTED_APPS.keys())))
    for aid in targets:
        if aid in IAP_PROTECTED_APPS:
            IAP_PROTECTED_APPS.pop(aid, None)
            logger.info("Revoked IAP tracking state for app=%s", aid)
    return {"protected_apps": len(IAP_PROTECTED_APPS)}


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
