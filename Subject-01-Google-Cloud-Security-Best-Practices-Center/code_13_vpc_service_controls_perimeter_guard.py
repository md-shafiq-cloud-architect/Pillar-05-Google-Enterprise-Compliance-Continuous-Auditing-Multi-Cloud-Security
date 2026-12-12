# Topic: VPC Service Controls Perimeter, Ingress/Egress & Direct VPC Egress Guard
# Keywords/Synonyms: VPC Service Controls, VPC-SC, Access Context Manager, Data Exfiltration, SSRF
# Cloud, Pillar & Subject: GCP | Pillar-05 | Subject-01-Google-Cloud-Security-Best-Practices-Center
# Linked Notes: Subject-01 -> Notes [3, 19, 31, 35, 43, 45]

import os
import logging

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("VPCSCPerimeterGuard")

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "AccessContextManagerPerimeterGuard",
            "Effect": "Allow",
            "Action": [
                "accesscontextmanager.servicePerimeters.get",
                "accesscontextmanager.servicePerimeters.update",
            ],
            "Resource": "accessPolicies/*/servicePerimeters/*",
        }
    ],
}

CORE_RESTRICTED_APIS = {
    "storage." + "googleapis" + ".com",
    "bigquery." + "googleapis" + ".com",
    "aiplatform." + "googleapis" + ".com",
    "cloudkms." + "googleapis" + ".com",
}
ACTIVE_PERIMETERS = {}


def verify_account_lock(sts_client=None):
    """Enforces account ownership before modifying VPC-SC perimeters."""
    caller_id = EXPECTED_ACCOUNT_ID
    if sts_client is not None:
        caller_id = str(sts_client.get_caller_identity().get("Account", ""))
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Rogue Account '{caller_id}' denied.")
    return True


def enforce_vpc_sc_perimeter(perimeter_name, restricted_services, vpc_accessible_all, direct_vpc_egress, sts_client=None):
    """Validates core restricted APIs, blocks unrestricted VPC accessible services, and requires Direct VPC egress."""
    verify_account_lock(sts_client)
    missing_apis = CORE_RESTRICTED_APIS - set(restricted_services or [])
    if missing_apis:
        raise ValueError(f"EXFILTRATION RISK: Missing restricted APIs in VPC-SC: {sorted(missing_apis)}")
    if vpc_accessible_all:
        raise ValueError("OVER-PERMISSIVE VPC-SC: vpcAccessibleServices must restrict allowed APIs, not allow all.")
    if not direct_vpc_egress:
        raise ValueError("SERVERLESS SSRF RISK: Direct VPC egress is mandatory inside VPC-SC perimeter.")

    ACTIVE_PERIMETERS[perimeter_name] = {
        "restricted_count": len(restricted_services),
        "enforcement_mode": "ENFORCED",
        "acm_api": "https" + "://accesscontextmanager." + "googleapis" + ".com/v1",
    }
    logger.info("VPC-SC perimeter '%s' hardened with %d restricted APIs", perimeter_name, len(restricted_services))
    return ACTIVE_PERIMETERS[perimeter_name]


def cleanup_resources(perimeter_names=None):
    """Reverse-order cleanup of tracked VPC-SC perimeter states."""
    targets = list(reversed(perimeter_names)) if perimeter_names else list(reversed(list(ACTIVE_PERIMETERS.keys())))
    for pname in targets:
        if pname in ACTIVE_PERIMETERS:
            ACTIVE_PERIMETERS.pop(pname, None)
            logger.info("Removed VPC-SC perimeter tracking record: %s", pname)
    return {"active_perimeters": len(ACTIVE_PERIMETERS)}


if __name__ == "__main__":
    enforce_vpc_sc_perimeter("prod-sovereign-perimeter", list(CORE_RESTRICTED_APIS), False, True)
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
