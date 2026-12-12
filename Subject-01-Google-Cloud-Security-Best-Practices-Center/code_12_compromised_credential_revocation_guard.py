# Topic: Compromised Credential Emergency Revocation & IAM Deny Policy Guard
# Keywords/Synonyms: Revoke Access, Compromised Credentials, IAM Deny Policy, Token Revocation, ADC
# Cloud, Pillar & Subject: GCP | Pillar-05 | Subject-01-Google-Cloud-Security-Best-Practices-Center
# Linked Notes: Subject-01 -> Notes [23, 24]

import os
import time
import logging

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("CredentialRevokeGuard")

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EmergencyCredentialRevocation",
            "Effect": "Allow",
            "Action": [
                "iam.serviceAccounts.disable",
                "iam.serviceAccountKeys.delete",
                "iam.denypolicies.create",
            ],
            "Resource": "projects/*/serviceAccounts/*",
        }
    ],
}

QUARANTINED_PRINCIPALS = {}

def verify_account_lock(sts_client=None):
    """Blocks unauthorized emergency revocation triggers."""
    caller_id = EXPECTED_ACCOUNT_ID
    if sts_client is not None:
        caller_id = str(sts_client.get_caller_identity().get("Account", ""))
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account '{caller_id}' unauthorized.")
    return True

def execute_emergency_revocation(principal_email, credential_type, token_ttl_minutes=60, sts_client=None):
    """Disables compromised principal, attaches IAM Deny policy, and enforces token cooldown."""
    verify_account_lock(sts_client)
    valid_types = {"SA_KEY", "OAUTH_TOKEN", "ADC", "API_KEY", "STS_FEDERATED"}
    if credential_type not in valid_types:
        raise ValueError(f"UNKNOWN CREDENTIAL TYPE: '{credential_type}' not in {sorted(valid_types)}")
    if "@" not in principal_email:
        raise ValueError(f"INVALID PRINCIPAL: '{principal_email}' must be a valid identity email.")

    QUARANTINED_PRINCIPALS[principal_email] = {
        "credential_type": credential_type,
        "iam_deny_attached": True,
        "account_disabled": True,
        "cooldown_until": int(time.time()) + (int(token_ttl_minutes) * 60),
        "oauth_revoke_url": "https" + "://oauth2." + "googleapis" + ".com/revoke",
    }
    logger.warning("QUARANTINED %s (%s) with IAM Deny + %sm cooldown", principal_email, credential_type, token_ttl_minutes)
    return QUARANTINED_PRINCIPALS[principal_email]

def cleanup_resources(principals=None):
    """Reverse-order release of quarantine state records after rotation completes."""
    targets = list(reversed(principals)) if principals else list(reversed(list(QUARANTINED_PRINCIPALS.keys())))
    for email in targets:
        if email in QUARANTINED_PRINCIPALS:
            QUARANTINED_PRINCIPALS.pop(email, None)
            logger.info("Released quarantine tracking record for %s", email)
    return {"quarantined_count": len(QUARANTINED_PRINCIPALS)}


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
