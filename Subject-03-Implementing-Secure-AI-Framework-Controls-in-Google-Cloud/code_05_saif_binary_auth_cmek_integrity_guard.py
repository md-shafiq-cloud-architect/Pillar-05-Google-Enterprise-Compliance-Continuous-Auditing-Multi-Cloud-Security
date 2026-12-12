# Topic: SAIF Model/Container Supply-Chain Integrity (Binary Authorization, Hash & CMEK)
# Keywords/Synonyms: gcp, binary-authorization, cmek, cloud-kms, sha256, assured-oss, saif
# Cloud, Pillar & Subject: GCP | Pillar-05-Google-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-03-Implementing-Secure-AI-Framework-Controls-in-Google-Cloud
# Linked Notes: Subject-03 -> Notes [1]

import hashlib
import os

EXPECTED_PROJECT_ID = os.getenv("EXPECTED_PROJECT_ID", "saif-ai-prod-01")
LEAST_PRIVILEGE_POLICY = {
    "role": "roles/binaryauthorization.attestorsVerifier",
    "permissions": [
        "binaryauthorization.attestors.verifyImageAttested",
        "cloudkms.cryptoKeys.get",
    ],
}

def verify_project_lock(project_client=None):
    active_project = project_client.get_project_id() if project_client else os.getenv("GOOGLE_CLOUD_PROJECT", EXPECTED_PROJECT_ID)
    if active_project != EXPECTED_PROJECT_ID:
        raise PermissionError(f"Rogue GCP Project detected: {active_project}")
    return active_project

def verify_model_and_container_integrity(model_bytes, expected_sha256, kms_key_name, attestor_verified=True):
    if not attestor_verified:
        raise ValueError("Binary Authorization attestation missing: unsigned ML container rejected")
    if not kms_key_name.startswith(f"projects/{EXPECTED_PROJECT_ID}/locations/"):
        raise ValueError("CMEK Cloud KMS key must belong to the locked SAIF GCP project")
    actual_sha256 = hashlib.sha256(model_bytes).hexdigest()
    if actual_sha256 != expected_sha256:
        raise ValueError("Model artifact SHA-256 digest mismatch: tampering detected")
    return {
        "IntegrityVerified": True,
        "Digest": actual_sha256,
        "CmekKey": kms_key_name,
        "BinaryAuth": "ATTESTED",
    }

def cleanup_resources(attestation_cache):
    if isinstance(attestation_cache, dict):
        attestation_cache.clear()
    return {"status": "ATTESTATION_CACHE_CLEARED"}
