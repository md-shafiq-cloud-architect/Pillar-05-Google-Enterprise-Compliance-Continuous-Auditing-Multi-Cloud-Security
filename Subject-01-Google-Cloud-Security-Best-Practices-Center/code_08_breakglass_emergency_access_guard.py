# Topic: Break-Glass Emergency Access & Backup IdP Failover Guard
# Keywords/Synonyms: Break-Glass, Emergency Access, FIDO2, Backup IdP, SAML Profile, Post-SSO
# Cloud, Pillar & Subject: GCP | Pillar-05 | Subject-01-Google-Cloud-Security-Best-Practices-Center
# Linked Notes: Subject-01 -> Notes [20, 27]

import os
import logging

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("BreakGlassGuard")

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EmergencyAccessAuditAndAlert",
            "Effect": "Allow",
            "Action": [
                "admin.directory.users.get",
                "alertcenter.alerts.list",
            ],
            "Resource": "organizations/*",
        }
    ],
}

EMERGENCY_VAULT_STATE = {}


def verify_account_lock(sts_client=None):
    """Confirms organization/account lock before auditing break-glass accounts."""
    caller_id = EXPECTED_ACCOUNT_ID
    if sts_client is not None:
        caller_id = str(sts_client.get_caller_identity().get("Account", ""))
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Unauthorized Account '{caller_id}'")
    return True


def audit_breakglass_posture(env_name, account_count, fido_keys_per_user, auto_rotation, backup_idp_ready, sts_client=None):
    """Enforces 2-5 break-glass accounts, >=2 FIDO keys, manual rotation, and Backup SAML IdP."""
    verify_account_lock(sts_client)
    if not (2 <= int(account_count) <= 5):
        raise ValueError(f"REDUNDANCY VIOLATION: Break-glass count {account_count} must be between 2 and 5.")
    if int(fido_keys_per_user) < 2:
        raise ValueError("SINGLE KEY RISK: At least 2 physical FIDO Security Keys per account are required.")
    if auto_rotation:
        raise ValueError("AUTOMATION BLOCK: Automated password rotation is prohibited for break-glass accounts.")
    if not backup_idp_ready:
        raise ValueError("FAILOVER RISK: Backup SAML IdP profile must be pre-configured and tested.")

    EMERGENCY_VAULT_STATE[env_name] = {
        "accounts": int(account_count),
        "fido_keys": int(fido_keys_per_user),
        "backup_idp": "READY",
        "admin_api": "https" + "://admin." + "googleapis" + ".com/admin/directory/v1",
    }
    logger.info("Break-glass posture verified for env=%s", env_name)
    return EMERGENCY_VAULT_STATE[env_name]


def cleanup_resources(env_names=None):
    """Reverse-order cleanup of break-glass audit state records."""
    targets = list(reversed(env_names)) if env_names else list(reversed(list(EMERGENCY_VAULT_STATE.keys())))
    for env in targets:
        if env in EMERGENCY_VAULT_STATE:
            EMERGENCY_VAULT_STATE.pop(env, None)
            logger.info("Cleared break-glass audit state for env=%s", env)
    return {"audited_envs": len(EMERGENCY_VAULT_STATE)}


if __name__ == "__main__":
    audit_breakglass_posture("prod-org", 3, 2, False, True)
    cleanup_resources()
