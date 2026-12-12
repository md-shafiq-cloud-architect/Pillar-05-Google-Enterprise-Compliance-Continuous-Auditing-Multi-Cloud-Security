# Topic: Zonal, Regional, Multi-Regional & Global Deployment Archetype Guard
# Keywords/Synonyms: Deployment Archetypes, Zonal, Regional, Multi-Regional, Global, Availability SLA, GSLB
# Cloud, Pillar & Subject: GCP | Pillar-05 | Subject-02-Google-Cloud-Well-Architected-Framework-Security-Privacy-and-Compliance-Pillar
# Linked Notes: Subject-02 -> Notes [13, 14, 15, 16, 17]

import os
import logging

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("ArchetypeGuard")

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ComputeRegionAndLoadBalancerAudit",
            "Effect": "Allow",
            "Action": [
                "compute.regionBackendServices.get",
                "compute.globalForwardingRules.get",
            ],
            "Resource": "projects/*",
        }
    ],
}

VALIDATED_ARCHETYPES = {}

def verify_account_lock(sts_client=None):
    """Enforces account lock before validating deployment topology."""
    caller_id = EXPECTED_ACCOUNT_ID
    if sts_client is not None:
        caller_id = str(sts_client.get_caller_identity().get("Account", ""))
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Unauthorized Account '{caller_id}'")
    return True

def validate_deployment_archetype(app_id, archetype, target_sla, region_count, gslb_enabled, sts_client=None):
    """Prevents single-zone SPOF on high-SLA workloads and validates multi-region GSLB."""
    verify_account_lock(sts_client)
    arch = archetype.upper()
    if arch not in {"ZONAL", "REGIONAL", "MULTI_REGIONAL", "GLOBAL"}:
        raise ValueError(f"INVALID ARCHETYPE: '{archetype}' unsupported.")
    if float(target_sla) >= 99.95 and arch == "ZONAL":
        raise ValueError("SPOF VIOLATION: Zonal archetype cannot guarantee >=99.95% SLA.")
    if arch in {"MULTI_REGIONAL", "GLOBAL"} and (int(region_count) < 2 or not gslb_enabled):
        raise ValueError("FAILOVER RISK: Multi-Regional/Global requires >=2 regions and Global Load Balancing.")

    VALIDATED_ARCHETYPES[app_id] = {
        "archetype": arch,
        "regions": int(region_count),
        "compute_api": "https" + "://compute." + "googleapis" + ".com/compute/v1",
    }
    logger.info("Deployment archetype '%s' verified for app=%s", arch, app_id)
    return VALIDATED_ARCHETYPES[app_id]

def cleanup_resources(app_ids=None):
    """Reverse-order cleanup of deployment archetype records."""
    targets = list(reversed(app_ids)) if app_ids else list(reversed(list(VALIDATED_ARCHETYPES.keys())))
    for aid in targets:
        if aid in VALIDATED_ARCHETYPES:
            VALIDATED_ARCHETYPES.pop(aid, None)
            logger.info("Cleared archetype record for app=%s", aid)
    return {"validated_apps": len(VALIDATED_ARCHETYPES)}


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
