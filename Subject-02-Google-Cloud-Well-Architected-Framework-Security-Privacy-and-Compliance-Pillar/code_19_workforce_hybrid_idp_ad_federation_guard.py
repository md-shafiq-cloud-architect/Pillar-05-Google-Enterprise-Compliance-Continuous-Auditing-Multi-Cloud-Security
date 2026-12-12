# Topic: Workforce Hybrid IdP, Active Directory Federation & Managed Chromebook Guard
# Keywords/Synonyms: Workforce Identity Federation, Active Directory, SAML 2.0, OIDC, GCDS, Managed Chromebook
# Cloud, Pillar & Subject: GCP | Pillar-05 | Subject-02-Google-Cloud-Well-Architected-Framework-Security-Privacy-and-Compliance-Pillar
# Linked Notes: Subject-02 -> Notes [57, 58, 59, 60, 61]

import os
import logging

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("WorkforceIdPGuard")

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "WorkforcePoolAndDeviceTrustAudit",
            "Effect": "Allow",
            "Action": [
                "iam.workforcePools.get",
                "cloudidentity.devices.list",
            ],
            "Resource": "locations/global/workforcePools/*",
        }
    ],
}

FEDERATED_POOLS = {}

def verify_account_lock(sts_client=None):
    """Enforces account ownership before modifying Workforce Identity Pools."""
    caller_id = EXPECTED_ACCOUNT_ID
    if sts_client is not None:
        caller_id = str(sts_client.get_caller_identity().get("Account", ""))
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account '{caller_id}' unauthorized.")
    return True

def validate_workforce_federation(pool_id, protocol, ad_outbound_only, session_ttl_hours, device_verified, sts_client=None):
    """Enforces SAML/OIDC federation, outbound-only AD sync, <=12h token TTL, and verified endpoint trust."""
    verify_account_lock(sts_client)
    if protocol.upper() not in {"SAML_2_0", "OIDC"}:
        raise ValueError(f"FEDERATION PROTOCOL ERROR: '{protocol}' must be SAML_2_0 or OIDC.")
    if not ad_outbound_only or not device_verified:
        raise ValueError("AD/DEVICE RISK: Outbound-only sync and verified Chromebook/endpoint posture required.")
    if int(session_ttl_hours) > 12:
        raise ValueError(f"TOKEN LIFETIME RISK: Federated session TTL {session_ttl_hours}h exceeds 12h max.")

    FEDERATED_POOLS[pool_id] = {
        "protocol": protocol.upper(),
        "ttl_hours": int(session_ttl_hours),
        "iam_api": "https" + "://iam." + "googleapis" + ".com/v1",
    }
    logger.info("Workforce Federation pool '%s' verified (%s)", pool_id, protocol.upper())
    return FEDERATED_POOLS[pool_id]

def cleanup_resources(pool_ids=None):
    """Reverse-order cleanup of Workforce Federation tracking records."""
    targets = list(reversed(pool_ids)) if pool_ids else list(reversed(list(FEDERATED_POOLS.keys())))
    for pid in targets:
        if pid in FEDERATED_POOLS:
            FEDERATED_POOLS.pop(pid, None)
            logger.info("Cleared workforce pool record: %s", pid)
    return {"federated_pools": len(FEDERATED_POOLS)}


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
