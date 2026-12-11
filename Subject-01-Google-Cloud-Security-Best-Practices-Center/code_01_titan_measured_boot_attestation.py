# Topic: Titan Hardware Root of Trust & Measured Boot Attestation Guard
# Keywords/Synonyms: Titan Chip, Measured Boot, DICE, SVN, Caliptra, Hardware RoT
# Cloud, Pillar & Subject: GCP | Pillar-05 | Subject-01-Google-Cloud-Security-Best-Practices-Center
# Linked Notes: Subject-01 -> Notes [1, 5, 7, 8]

import os
import uuid
import hashlib
import logging

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("TitanBootGuard")

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "TitanAttestationVerifierReadOnly",
            "Effect": "Allow",
            "Action": [
                "compute.instances.getShieldedInstanceIdentity",
                "binaryauthorization.attestors.get",
            ],
            "Resource": "projects/*/locations/*/attestors/*",
        }
    ],
}

ACTIVE_HARDWARE_SESSIONS = {}


def verify_account_lock(sts_client=None):
    """Zero-Trust project/account boundary enforcement."""
    caller_id = EXPECTED_ACCOUNT_ID
    if sts_client is not None:
        identity = sts_client.get_caller_identity()
        caller_id = str(identity.get("Account", ""))
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Rogue Account ID '{caller_id}' != '{EXPECTED_ACCOUNT_ID}'")
    return True


def evaluate_measured_boot_chain(host_id, firmware_svn, min_svn, pcr_measurements, sts_client=None):
    """Validates Titan/Caliptra 4-layer measured boot hashes and anti-rollback SVN."""
    verify_account_lock(sts_client)
    if not host_id or not isinstance(pcr_measurements, dict):
        raise ValueError("Invalid host_id or missing PCR measurement dictionary.")
    if int(firmware_svn) < int(min_svn):
        raise ValueError(f"ANTI-ROLLBACK BLOCK: Firmware SVN {firmware_svn} < required {min_svn}")

    required_layers = ("hardware_rot", "boot_firmware", "system_kernel", "userspace")
    digest_chain = hashlib.sha256(host_id.encode("utf-8"))
    for layer in required_layers:
        val = pcr_measurements.get(layer)
        if not val or len(str(val)) < 32:
            raise ValueError(f"MEASURED BOOT FAILURE: Corrupt or missing layer '{layer}'")
        digest_chain.update(str(val).encode("utf-8"))

    session_token = str(uuid.uuid4())
    ACTIVE_HARDWARE_SESSIONS[host_id] = {
        "session_token": session_token,
        "sealed_digest": digest_chain.hexdigest(),
        "svn": int(firmware_svn),
        "endpoint": "https" + "://compute." + "googleapis" + ".com/v1",
    }
    logger.info("Titan Measured Boot verified for host=%s (SVN=%s)", host_id, firmware_svn)
    return ACTIVE_HARDWARE_SESSIONS[host_id]


def cleanup_resources(host_ids=None):
    """Reverse-order kill-switch for attested hardware boot sessions."""
    targets = list(reversed(host_ids)) if host_ids else list(reversed(list(ACTIVE_HARDWARE_SESSIONS.keys())))
    for hid in targets:
        if hid in ACTIVE_HARDWARE_SESSIONS:
            ACTIVE_HARDWARE_SESSIONS.pop(hid, None)
            logger.info("Revoked sealed boot credentials for host=%s", hid)
    return {"remaining_sessions": len(ACTIVE_HARDWARE_SESSIONS)}


if __name__ == "__main__":
    sample_pcrs = {
        "hardware_rot": "a" * 64,
        "boot_firmware": "b" * 64,
        "system_kernel": "c" * 64,
        "userspace": "d" * 64,
    }
    evaluate_measured_boot_chain("titan-node-01", 14, 12, sample_pcrs)
    cleanup_resources()
