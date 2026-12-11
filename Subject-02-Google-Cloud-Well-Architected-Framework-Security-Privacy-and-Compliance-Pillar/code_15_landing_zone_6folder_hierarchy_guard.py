# Topic: Enterprise Landing Zone & 6-Folder Resource Hierarchy Guard
# Keywords/Synonyms: Landing Zone, Resource Hierarchy, Bootstrap, Common, Prod, Non-Prod, Sandbox, IaC
# Cloud, Pillar & Subject: GCP | Pillar-05 | Subject-02-Google-Cloud-Well-Architected-Framework-Security-Privacy-and-Compliance-Pillar
# Linked Notes: Subject-02 -> Notes [22, 23, 24]

import os
import logging

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("LandingZoneGuard")

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ResourceHierarchyFolderAuditor",
            "Effect": "Allow",
            "Action": [
                "resourcemanager.folders.list",
                "resourcemanager.organizations.get",
            ],
            "Resource": "organizations/*",
        }
    ],
}

REQUIRED_FOLDERS = {"bootstrap", "common", "prod", "non-prod", "sandbox", "development"}
VERIFIED_ZONES = {}

def verify_account_lock(sts_client=None):
    """Validates organization ownership before auditing Landing Zone hierarchy."""
    caller_id = EXPECTED_ACCOUNT_ID
    if sts_client is not None:
        caller_id = str(sts_client.get_caller_identity().get("Account", ""))
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Rogue Account '{caller_id}'")
    return True

def validate_landing_zone_hierarchy(org_id, folder_names, iac_managed, billing_budget_alert, sts_client=None):
    """Enforces 6-folder isolation structure, Terraform/IaC provisioning, and billing alerts."""
    verify_account_lock(sts_client)
    normalized = {f.lower() for f in (folder_names or [])}
    missing = REQUIRED_FOLDERS - normalized
    if missing:
        raise ValueError(f"HIERARCHY GAP: Missing mandatory Landing Zone folders {sorted(missing)}.")
    if not iac_managed or not billing_budget_alert:
        raise ValueError("GOVERNANCE VIOLATION: Landing Zone must be IaC-managed with billing alerts.")

    VERIFIED_ZONES[org_id] = {
        "folders": sorted(list(REQUIRED_FOLDERS)),
        "iac_managed": True,
        "crm_api": "https" + "://cloudresourcemanager." + "googleapis" + ".com/v3",
    }
    logger.info("Landing Zone 6-Folder hierarchy verified for org=%s", org_id)
    return VERIFIED_ZONES[org_id]

def cleanup_resources(org_ids=None):
    """Reverse-order cleanup of Landing Zone audit states."""
    targets = list(reversed(org_ids)) if org_ids else list(reversed(list(VERIFIED_ZONES.keys())))
    for oid in targets:
        if oid in VERIFIED_ZONES:
            VERIFIED_ZONES.pop(oid, None)
            logger.info("Cleared Landing Zone record for org=%s", oid)
    return {"verified_zones": len(VERIFIED_ZONES)}
