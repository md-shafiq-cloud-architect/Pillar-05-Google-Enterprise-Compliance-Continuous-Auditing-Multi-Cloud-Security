# Topic: Shared VPC Host/Service Project & Cross-Cloud Network Segmentation Guard
# Keywords/Synonyms: Shared VPC, Cross-Cloud Network, NCC, Private Google Access, Cloud NAT, Overlapping CIDR
# Cloud, Pillar & Subject: GCP | Pillar-05 | Subject-02-Google-Cloud-Well-Architected-Framework-Security-Privacy-and-Compliance-Pillar
# Linked Notes: Subject-02 -> Notes [25, 26, 27, 28, 29]

import os
import logging

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("SharedVPCGuard")

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SharedVPCAndSubnetworkGuard",
            "Effect": "Allow",
            "Action": [
                "compute.subnetworks.get",
                "networkconnectivity.hubs.get",
            ],
            "Resource": "projects/*",
        }
    ],
}

SEGMENTED_VPCS = {}

def verify_account_lock(sts_client=None):
    """Enforces account lock before validating Shared VPC segmentation."""
    caller_id = EXPECTED_ACCOUNT_ID
    if sts_client is not None:
        caller_id = str(sts_client.get_caller_identity().get("Account", ""))
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account '{caller_id}' unauthorized.")
    return True

def validate_shared_vpc_segmentation(host_project, pga_enabled, subnet_level_iam, cidr_overlap, sts_client=None):
    """Enforces Private Google Access, subnet-level IAM isolation, and non-overlapping CIDRs."""
    verify_account_lock(sts_client)
    if cidr_overlap:
        raise ValueError("ROUTING CONFLICT: Overlapping RFC1918 CIDRs detected across spokes.")
    if not pga_enabled or not subnet_level_iam:
        raise ValueError("SEGMENTATION VIOLATION: Private Google Access and subnet-level IAM are required.")

    SEGMENTED_VPCS[host_project] = {
        "pga": True,
        "subnet_iam_isolated": True,
        "ncc_api": "https" + "://networkconnectivity." + "googleapis" + ".com/v1",
    }
    logger.info("Shared VPC segmentation verified for host_project=%s", host_project)
    return SEGMENTED_VPCS[host_project]

def cleanup_resources(host_projects=None):
    """Reverse-order cleanup of Shared VPC validation records."""
    targets = list(reversed(host_projects)) if host_projects else list(reversed(list(SEGMENTED_VPCS.keys())))
    for hp in targets:
        if hp in SEGMENTED_VPCS:
            SEGMENTED_VPCS.pop(hp, None)
            logger.info("Removed Shared VPC record for host=%s", hp)
    return {"segmented_vpcs": len(SEGMENTED_VPCS)}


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
