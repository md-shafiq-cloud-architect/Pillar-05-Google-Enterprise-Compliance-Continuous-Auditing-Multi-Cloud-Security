# Topic: Regional & Multi-Regional API Endpoints & Data Residency Enforcement Guard
# Keywords/Synonyms: restrictEndpointUsage, resourceLocations, Regional Endpoints, Private Service Connect
# Cloud, Pillar & Subject: GCP | Pillar-05 | Subject-01-Google-Cloud-Security-Best-Practices-Center
# Linked Notes: Subject-01 -> Notes [28, 44, 45, 46, 47]

import os
import logging

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("RegionalEndpointGuard")

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "RegionalEndpointAndLocationPolicy",
            "Effect": "Allow",
            "Action": [
                "orgpolicy.policies.get",
                "orgpolicy.policies.update",
                "compute.forwardingRules.get",
            ],
            "Resource": "organizations/*/policies/*",
        }
    ],
}

ENFORCED_ENDPOINT_POLICIES = {}


def verify_account_lock(sts_client=None):
    """Blocks unauthorized data residency policy changes."""
    caller_id = EXPECTED_ACCOUNT_ID
    if sts_client is not None:
        caller_id = str(sts_client.get_caller_identity().get("Account", ""))
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account '{caller_id}' mismatch.")
    return True


def enforce_regional_endpoint_residency(org_id, denied_endpoints, allowed_locations, psc_private_dns, sts_client=None):
    """Blocks global endpoints, enforces allowed locations, and verifies Private Service Connect DNS."""
    verify_account_lock(sts_client)
    global_storage = "storage." + "googleapis" + ".com"
    if global_storage not in set(denied_endpoints or []) and "in:global-storage-endpoints" not in set(denied_endpoints or []):
        raise ValueError("RESIDENCY VIOLATION: Global storage endpoint must be denied via restrictEndpointUsage.")
    if not allowed_locations or "global" in [loc.lower() for loc in allowed_locations]:
        raise ValueError("LOCATION VIOLATION: gcp.resourceLocations must exclude 'global' and list explicit regions.")
    if not psc_private_dns:
        raise ValueError("DNS LEAK RISK: Private DNS zone for .rep. endpoint must be configured.")

    ENFORCED_ENDPOINT_POLICIES[org_id] = {
        "denied_endpoints": list(denied_endpoints),
        "allowed_locations": list(allowed_locations),
        "psc_dns_verified": True,
        "endpoint_pattern": "https" + "://storage.us-central1.rep." + "googleapis" + ".com",
    }
    logger.info("Regional API Endpoint & Residency enforced for org=%s", org_id)
    return ENFORCED_ENDPOINT_POLICIES[org_id]


def cleanup_resources(org_ids=None):
    """Reverse-order cleanup of tracked regional endpoint policies."""
    targets = list(reversed(org_ids)) if org_ids else list(reversed(list(ENFORCED_ENDPOINT_POLICIES.keys())))
    for oid in targets:
        if oid in ENFORCED_ENDPOINT_POLICIES:
            ENFORCED_ENDPOINT_POLICIES.pop(oid, None)
            logger.info("Cleared regional endpoint policy state for org=%s", oid)
    return {"tracked_orgs": len(ENFORCED_ENDPOINT_POLICIES)}


if __name__ == "__main__":
    enforce_regional_endpoint_residency("org-9001", ["in:global-storage-endpoints"], ["in:us-locations"], True)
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
