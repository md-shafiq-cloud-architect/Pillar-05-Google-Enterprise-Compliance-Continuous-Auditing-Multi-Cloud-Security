# Topic: Shift-Left SLSA Level 3 Supply Chain & Policy Controller (OPA) Guard
# Keywords/Synonyms: Shift-Left, SLSA, Policy Controller, OPA, Artifact Analysis, Web Security Scanner
# Cloud, Pillar & Subject: GCP | Pillar-05 | Subject-02-Google-Cloud-Well-Architected-Framework-Security-Privacy-and-Compliance-Pillar
# Linked Notes: Subject-02 -> Notes [5]

import os
import logging

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("ShiftLeftSLSAGuard")

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ArtifactAnalysisAndPolicyControllerAudit",
            "Effect": "Allow",
            "Action": [
                "containeranalysis.occurrences.list",
                "gkehub.features.get",
            ],
            "Resource": "projects/*",
        }
    ],
}

VERIFIED_RELEASES = {}

def verify_account_lock(sts_client=None):
    """Enforces account lock before validating CI/CD release gates."""
    caller_id = EXPECTED_ACCOUNT_ID
    if sts_client is not None:
        caller_id = str(sts_client.get_caller_identity().get("Account", ""))
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account '{caller_id}' unauthorized.")
    return True

def validate_shift_left_pipeline(release_id, slsa_level, critical_cves, opa_enforced, dast_passed, sts_client=None):
    """Blocks releases below SLSA Level 3, with critical CVEs, or missing OPA/DAST checks."""
    verify_account_lock(sts_client)
    if int(slsa_level) < 3:
        raise ValueError(f"SUPPLY CHAIN RISK: SLSA level {slsa_level} < required Level 3 provenance.")
    if int(critical_cves) > 0:
        raise ValueError(f"VULNERABILITY BLOCK: Artifact Analysis found {critical_cves} critical CVEs.")
    if not opa_enforced or not dast_passed:
        raise ValueError("SHIFT-LEFT GATE BLOCK: Both OPA Policy Controller and Web Security Scanner required.")

    VERIFIED_RELEASES[release_id] = {
        "slsa_level": int(slsa_level),
        "cves": 0,
        "cloudbuild_api": "https" + "://cloudbuild." + "googleapis" + ".com/v1",
    }
    logger.info("Shift-Left release %s passed SLSA L%s + OPA + DAST", release_id, slsa_level)
    return VERIFIED_RELEASES[release_id]

def cleanup_resources(release_ids=None):
    """Reverse-order cleanup of validated CI/CD release entries."""
    targets = list(reversed(release_ids)) if release_ids else list(reversed(list(VERIFIED_RELEASES.keys())))
    for rid in targets:
        if rid in VERIFIED_RELEASES:
            VERIFIED_RELEASES.pop(rid, None)
            logger.info("Cleared release gate record: %s", rid)
    return {"verified_releases": len(VERIFIED_RELEASES)}
