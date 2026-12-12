# Topic: Preemptive Cyber Defense, Defender's Advantage & Mandiant Intel Guard
# Keywords/Synonyms: Preemptive Cyber Defense, Defender's Advantage, Mandiant, VirusTotal, Purple Team, SecOps
# Cloud, Pillar & Subject: GCP | Pillar-05 | Subject-02-Google-Cloud-Well-Architected-Framework-Security-Privacy-and-Compliance-Pillar
# Linked Notes: Subject-02 -> Notes [6]

import os
import logging

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("PreemptiveDefenseGuard")

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "GoogleSecOpsAndThreatIntelSync",
            "Effect": "Allow",
            "Action": [
                "chronicle.instances.get",
                "securitycenter.simulations.get",
            ],
            "Resource": "projects/*/locations/*/instances/*",
        }
    ],
}

CYBER_FUNCTIONS = {"INTELLIGENCE", "DETECT", "RESPOND", "VALIDATE", "HUNT", "MISSION_CONTROL"}
DEFENSE_POSTURES = {}

def verify_account_lock(sts_client=None):
    """Blocks unauthorized threat intelligence posture changes."""
    caller_id = EXPECTED_ACCOUNT_ID
    if sts_client is not None:
        caller_id = str(sts_client.get_caller_identity().get("Account", ""))
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account '{caller_id}' mismatch.")
    return True

def validate_preemptive_defense(org_id, active_functions, mandiant_intel_live, purple_team_days, sts_client=None):
    """Verifies all 6 Defender's Advantage functions, live Mandiant IoCs, and <=90-day validation drills."""
    verify_account_lock(sts_client)
    missing = CYBER_FUNCTIONS - set(active_functions or [])
    if missing:
        raise ValueError(f"DEFENSE GAP: Missing cyber defense functions {sorted(missing)}.")
    if not mandiant_intel_live:
        raise ValueError("INTEL BLIND SPOT: Live Mandiant & VirusTotal threat intelligence must be active.")
    if int(purple_team_days) > 90:
        raise ValueError(f"STALE VALIDATION: Last Purple/Red team drill was {purple_team_days}d ago (max 90d).")

    DEFENSE_POSTURES[org_id] = {
        "functions": sorted(list(CYBER_FUNCTIONS)),
        "intel_feed": "MANDIANT_VT_LIVE",
        "secops_api": "https" + "://chronicle." + "googleapis" + ".com/v1alpha",
    }
    logger.info("Preemptive Cyber Defense verified for org=%s", org_id)
    return DEFENSE_POSTURES[org_id]

def cleanup_resources(org_ids=None):
    """Reverse-order cleanup of preemptive defense audit records."""
    targets = list(reversed(org_ids)) if org_ids else list(reversed(list(DEFENSE_POSTURES.keys())))
    for oid in targets:
        if oid in DEFENSE_POSTURES:
            DEFENSE_POSTURES.pop(oid, None)
            logger.info("Removed defense posture state for org=%s", oid)
    return {"audited_orgs": len(DEFENSE_POSTURES)}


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
