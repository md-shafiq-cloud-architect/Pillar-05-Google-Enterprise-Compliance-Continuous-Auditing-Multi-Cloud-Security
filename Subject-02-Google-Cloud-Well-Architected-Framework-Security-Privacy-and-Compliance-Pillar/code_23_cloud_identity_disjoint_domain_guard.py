# Topic: Cloud Identity Domain Governance, Disjoint Domain & Super Admin 2SV Guard
# Keywords/Synonyms: Cloud Identity, Primary Domain, Secondary Domain, Disjoint Domain, Super Admin 2SV, Org Split
# Cloud, Pillar & Subject: GCP | Pillar-05 | Subject-02-Google-Cloud-Well-Architected-Framework-Security-Privacy-and-Compliance-Pillar
# Linked Notes: Subject-02 -> Notes [84, 85, 86]

import os
import logging

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("CloudIdentityDomainGuard")

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CloudIdentityAndAdminSecurityAudit",
            "Effect": "Allow",
            "Action": [
                "admin.directory.domains.list",
                "admin.directory.users.list",
            ],
            "Resource": "organizations/*",
        }
    ],
}

DOMAIN_GOVERNANCE = {}

def verify_account_lock(sts_client=None):
    """Blocks unauthorized Cloud Identity domain changes."""
    caller_id = EXPECTED_ACCOUNT_ID
    if sts_client is not None:
        caller_id = str(sts_client.get_caller_identity().get("Account", ""))
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account '{caller_id}' mismatch.")
    return True

def audit_cloud_identity_governance(org_id, super_admin_count, security_key_2sv, consumer_accounts_migrated, sts_client=None):
    """Enforces 2-3 Super Admins with Hardware Security Key 2SV and consumer account migration."""
    verify_account_lock(sts_client)
    if not (2 <= int(super_admin_count) <= 3):
        raise ValueError(f"SUPER ADMIN RISK: Count {super_admin_count} must be strictly 2 or 3.")
    if not security_key_2sv or not consumer_accounts_migrated:
        raise ValueError("IDENTITY HYGIENE BLOCK: Hardware Security Key 2SV and unmanaged account migration required.")

    DOMAIN_GOVERNANCE[org_id] = {
        "super_admins": int(super_admin_count),
        "hardware_2sv": True,
        "admin_api": "https" + "://admin." + "googleapis" + ".com/admin/directory/v1",
    }
    logger.info("Cloud Identity Domain Governance verified for org=%s", org_id)
    return DOMAIN_GOVERNANCE[org_id]

def cleanup_resources(org_ids=None):
    """Reverse-order cleanup of Cloud Identity governance records."""
    targets = list(reversed(org_ids)) if org_ids else list(reversed(list(DOMAIN_GOVERNANCE.keys())))
    for oid in targets:
        if oid in DOMAIN_GOVERNANCE:
            DOMAIN_GOVERNANCE.pop(oid, None)
            logger.info("Cleared Cloud Identity record for org=%s", oid)
    return {"governed_orgs": len(DOMAIN_GOVERNANCE)}
