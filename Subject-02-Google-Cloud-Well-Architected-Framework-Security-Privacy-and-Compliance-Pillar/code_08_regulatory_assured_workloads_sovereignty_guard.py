# Topic: Assured Workloads, Operational & Software Sovereignty Guard
# Keywords/Synonyms: Assured Workloads, Data Sovereignty, Operational Sovereignty, Software Sovereignty, CDPA
# Cloud, Pillar & Subject: GCP | Pillar-05 | Subject-02-Google-Cloud-Well-Architected-Framework-Security-Privacy-and-Compliance-Pillar
# Linked Notes: Subject-02 -> Notes [9, 81]

import os
import logging

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("SovereigntyGuard")

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "AssuredWorkloadsComplianceVerifier",
            "Effect": "Allow",
            "Action": [
                "assuredworkloads.workloads.get",
                "assuredworkloads.violations.list",
            ],
            "Resource": "organizations/*/locations/*/workloads/*",
        }
    ],
}

SOVEREIGN_WORKLOADS = {}

def verify_account_lock(sts_client=None):
    """Enforces account lock before validating Assured Workloads sovereignty."""
    caller_id = EXPECTED_ACCOUNT_ID
    if sts_client is not None:
        caller_id = str(sts_client.get_caller_identity().get("Account", ""))
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account '{caller_id}' mismatch.")
    return True

def validate_sovereign_workload(workload_name, regime, external_ekm, personnel_restricted, gdc_portable, sts_client=None):
    """Enforces FedRAMP/HIPAA/EU regime, external EKM keys, personnel access limits, and GDC portability."""
    verify_account_lock(sts_client)
    if regime not in {"FEDRAMP_HIGH", "HIPAA", "EU_REGIONS_AND_SUPPORT", "ITAR"}:
        raise ValueError(f"COMPLIANCE REGIME ERROR: Unsupported Assured Workloads regime '{regime}'.")
    if not external_ekm or not personnel_restricted:
        raise ValueError("OPERATIONAL SOVEREIGNTY BLOCK: External EKM and personnel access controls required.")
    if not gdc_portable:
        raise ValueError("SOFTWARE SOVEREIGNTY RISK: Workload must support Google Distributed Cloud portability.")

    SOVEREIGN_WORKLOADS[workload_name] = {
        "regime": regime,
        "sovereignty": "FULL_OPERATIONAL_AND_SOFTWARE",
        "aw_api": "https" + "://assuredworkloads." + "googleapis" + ".com/v1",
    }
    logger.info("Sovereign Assured Workload '%s' verified (%s)", workload_name, regime)
    return SOVEREIGN_WORKLOADS[workload_name]

def cleanup_resources(workload_names=None):
    """Reverse-order cleanup of sovereign workload audit entries."""
    targets = list(reversed(workload_names)) if workload_names else list(reversed(list(SOVEREIGN_WORKLOADS.keys())))
    for wname in targets:
        if wname in SOVEREIGN_WORKLOADS:
            SOVEREIGN_WORKLOADS.pop(wname, None)
            logger.info("Removed sovereign workload record: %s", wname)
    return {"sovereign_workloads": len(SOVEREIGN_WORKLOADS)}
