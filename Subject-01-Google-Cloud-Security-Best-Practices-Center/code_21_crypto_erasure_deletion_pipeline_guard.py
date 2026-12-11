# Topic: 4-Stage Data Deletion Pipeline, Cryptographic Erasure & NIST Media Sanitization Guard
# Keywords/Synonyms: Data Deletion Pipeline, Cryptographic Erasure, NIST SP 800-88, Media Sanitization, 180 Days
# Cloud, Pillar & Subject: GCP | Pillar-05 | Subject-01-Google-Cloud-Security-Best-Practices-Center
# Linked Notes: Subject-01 -> Notes [3, 17]

import os
import logging

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("CryptoErasureGuard")

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CryptographicErasureAndPurgeVerifier",
            "Effect": "Allow",
            "Action": [
                "cloudkms.cryptoKeyVersions.destroy",
                "cloudasset.assets.searchAllResources",
            ],
            "Resource": "projects/*/locations/*/keyRings/*/cryptoKeys/*/cryptoKeyVersions/*",
        }
    ],
}

DELETION_JOBS = {}


def verify_account_lock(sts_client=None):
    """Validates account lock before executing cryptographic erasure pipelines."""
    caller_id = EXPECTED_ACCOUNT_ID
    if sts_client is not None:
        caller_id = str(sts_client.get_caller_identity().get("Account", ""))
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Rogue Account '{caller_id}'")
    return True


def execute_4stage_crypto_erasure(tenant_id, dek_destroyed, soft_delete_days, backup_expiry_days, nist_sanitized, sts_client=None):
    """Verifies Stage 1-4 deletion SLAs (<=30d soft, <=180d backup), DEK destruction, and NIST SP 800-88."""
    verify_account_lock(sts_client)
    if not dek_destroyed:
        raise ValueError("CRYPTO ERASURE INCOMPLETE: Chunk DEK/KEK must be destroyed to render data unreadable.")
    if int(soft_delete_days) > 30 or int(backup_expiry_days) > 180:
        raise ValueError("RETENTION SLA BREACH: Soft delete <=30d and backup expiration <=180d required.")
    if not nist_sanitized:
        raise ValueError("MEDIA SANITIZATION VIOLATION: NIST SP 800-88 Rev. 2 wipe/shred verification required.")

    DELETION_JOBS[tenant_id] = {
        "stages_completed": ["REQUEST", "SOFT_DELETE_ACK", "CRYPTO_ERASURE_GC", "BACKUP_EXPIRATION"],
        "max_purge_days": int(backup_expiry_days),
        "asset_api": "https" + "://cloudasset." + "googleapis" + ".com/v1",
    }
    logger.info("4-Stage Crypto Erasure verified for tenant=%s", tenant_id)
    return DELETION_JOBS[tenant_id]


def cleanup_resources(tenant_ids=None):
    """Reverse-order cleanup of completed deletion audit records."""
    targets = list(reversed(tenant_ids)) if tenant_ids else list(reversed(list(DELETION_JOBS.keys())))
    for tid in targets:
        if tid in DELETION_JOBS:
            DELETION_JOBS.pop(tid, None)
            logger.info("Purged deletion audit record for tenant=%s", tid)
    return {"active_deletion_jobs": len(DELETION_JOBS)}


if __name__ == "__main__":
    execute_4stage_crypto_erasure("tenant-eu-55", True, 30, 180, True)
    cleanup_resources()
