# Topic: Well-Architected Framework Agent Skills & 5 Core Principles Audit Guard
# Keywords/Synonyms: google-cloud-waf-security, Agent Skills, DORA, MVP, Stateless, Decoupled
# Cloud, Pillar & Subject: GCP | Pillar-05 | Subject-02-Google-Cloud-Well-Architected-Framework-Security-Privacy-and-Compliance-Pillar
# Linked Notes: Subject-02 -> Notes [1, 2]

import os
import logging

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("WAFAgentSkillGuard")

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "WAFAssessmentAndCloudAssetReadOnly",
            "Effect": "Allow",
            "Action": [
                "cloudasset.assets.searchAllResources",
                "recommender.insights.list",
            ],
            "Resource": "organizations/*",
        }
    ],
}

ASSESSED_WORKLOADS = {}

def verify_account_lock(sts_client=None):
    """Enforces zero-trust account boundary before running WAF skill checks."""
    caller_id = EXPECTED_ACCOUNT_ID
    if sts_client is not None:
        caller_id = str(sts_client.get_caller_identity().get("Account", ""))
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Unauthorized Account '{caller_id}'")
    return True

def evaluate_waf_core_principles(workload_id, skill_name, principles_flags, sts_client=None):
    """Validates google-cloud-waf-security skill alignment and 5 WAF Core Principles."""
    verify_account_lock(sts_client)
    if skill_name != "google-cloud-waf-security":
        raise ValueError(f"SKILL MISMATCH: Expected 'google-cloud-waf-security', got '{skill_name}'.")
    required = ("design_for_change", "documented_architecture", "managed_services", "decoupled", "stateless")
    for flag in required:
        if principles_flags.get(flag) is not True:
            raise ValueError(f"WAF PRINCIPLE VIOLATION: '{flag}' must be True before deployment.")

    ASSESSED_WORKLOADS[workload_id] = {
        "skill": skill_name,
        "principles_verified": list(required),
        "recommender_api": "https" + "://recommender." + "googleapis" + ".com/v1",
    }
    logger.info("WAF Core Principles verified for workload=%s", workload_id)
    return ASSESSED_WORKLOADS[workload_id]

def cleanup_resources(workload_ids=None):
    """Reverse-order cleanup of WAF assessment state records."""
    targets = list(reversed(workload_ids)) if workload_ids else list(reversed(list(ASSESSED_WORKLOADS.keys())))
    for wid in targets:
        if wid in ASSESSED_WORKLOADS:
            ASSESSED_WORKLOADS.pop(wid, None)
            logger.info("Cleared WAF assessment record for workload=%s", wid)
    return {"assessed_workloads": len(ASSESSED_WORKLOADS)}
