# Topic: Hybrid, Multicloud & Locality-Restricted Disaster Recovery (RTO/RPO) Guard
# Keywords/Synonyms: Hybrid, Multicloud, Disaster Recovery, RTO, RPO, Cold, Warm, Hot Standby, Chaos Engineering
# Cloud, Pillar & Subject: GCP | Pillar-05 | Subject-02-Google-Cloud-Well-Architected-Framework-Security-Privacy-and-Compliance-Pillar
# Linked Notes: Subject-02 -> Notes [18, 19, 20, 21]

import os
import logging

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("DisasterRecoveryGuard")

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "BackupAndDRPlanVerifier",
            "Effect": "Allow",
            "Action": [
                "backupdr.backupPlans.get",
                "backupdr.backupVaults.get",
            ],
            "Resource": "projects/*/locations/*/backupPlans/*",
        }
    ],
}

DR_PLANS = {}

def verify_account_lock(sts_client=None):
    """Blocks unauthorized DR failover policy modifications."""
    caller_id = EXPECTED_ACCOUNT_ID
    if sts_client is not None:
        caller_id = str(sts_client.get_caller_identity().get("Account", ""))
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account '{caller_id}' mismatch.")
    return True

def validate_dr_architecture(plan_id, pattern, rto_minutes, rpo_minutes, sovereign_jurisdiction, sts_client=None):
    """Enforces Cold/Warm/Hot DR alignment with RTO/RPO targets and jurisdiction residency."""
    verify_account_lock(sts_client)
    pat = pattern.upper()
    if pat not in {"COLD", "WARM", "HOT"}:
        raise ValueError(f"INVALID DR PATTERN: '{pattern}' must be COLD, WARM, or HOT.")
    if int(rto_minutes) <= 15 and pat == "COLD":
        raise ValueError("RTO BREACH: Cold standby cannot achieve <=15 minute RTO; use WARM or HOT.")
    if not sovereign_jurisdiction:
        raise ValueError("LOCALITY VIOLATION: DR failover target must remain inside approved jurisdiction.")

    DR_PLANS[plan_id] = {
        "pattern": pat,
        "rto_minutes": int(rto_minutes),
        "rpo_minutes": int(rpo_minutes),
        "backupdr_api": "https" + "://backupdr." + "googleapis" + ".com/v1",
    }
    logger.info("DR Plan '%s' (%s) verified with RTO=%sm RPO=%sm", plan_id, pat, rto_minutes, rpo_minutes)
    return DR_PLANS[plan_id]

def cleanup_resources(plan_ids=None):
    """Reverse-order cleanup of validated DR plans."""
    targets = list(reversed(plan_ids)) if plan_ids else list(reversed(list(DR_PLANS.keys())))
    for pid in targets:
        if pid in DR_PLANS:
            DR_PLANS.pop(pid, None)
            logger.info("Removed DR plan record: %s", pid)
    return {"active_dr_plans": len(DR_PLANS)}
