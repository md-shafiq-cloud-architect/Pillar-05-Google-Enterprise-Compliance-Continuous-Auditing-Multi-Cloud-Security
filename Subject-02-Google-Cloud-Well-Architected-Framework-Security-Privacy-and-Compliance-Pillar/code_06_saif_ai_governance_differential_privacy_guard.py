# Topic: Secure AI Framework (SAIF), Explainable AI, Lineage & Differential Privacy Guard
# Keywords/Synonyms: SAIF, Differential Privacy, Fairness Indicators, Explainable AI, Data Lineage, Poisoning
# Cloud, Pillar & Subject: GCP | Pillar-05 | Subject-02-Google-Cloud-Well-Architected-Framework-Security-Privacy-and-Compliance-Pillar
# Linked Notes: Subject-02 -> Notes [7, 11, 12]

import os
import logging

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("SAIFGovernanceGuard")

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SAIFLineageAndModelEvaluationAudit",
            "Effect": "Allow",
            "Action": [
                "datacatalog.entries.get",
                "aiplatform.models.get",
            ],
            "Resource": "projects/*/locations/*/models/*",
        }
    ],
}

GOVERNED_MODELS = {}

def verify_account_lock(sts_client=None):
    """Validates account lock before auditing AI governance controls."""
    caller_id = EXPECTED_ACCOUNT_ID
    if sts_client is not None:
        caller_id = str(sts_client.get_caller_identity().get("Account", ""))
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Unauthorized Account '{caller_id}'")
    return True

def audit_saif_ai_governance(model_id, lineage_tracked, fairness_checked, dp_epsilon, hitl_enabled, sts_client=None):
    """Enforces Knowledge Catalog lineage, fairness evaluation, differential privacy epsilon, and HITL."""
    verify_account_lock(sts_client)
    if not lineage_tracked or not fairness_checked:
        raise ValueError("AI GOVERNANCE BLOCK: Data lineage and fairness bias evaluation are mandatory.")
    if float(dp_epsilon) <= 0.0 or float(dp_epsilon) > 2.0:
        raise ValueError(f"PRIVACY LEAK RISK: Differential privacy epsilon={dp_epsilon} must be in (0.0, 2.0].")
    if not hitl_enabled:
        raise ValueError("AUTONOMY RISK: Human-in-the-loop (HITL) oversight must be enabled.")

    GOVERNED_MODELS[model_id] = {
        "dp_epsilon": float(dp_epsilon),
        "lineage": True,
        "hitl": True,
        "ai_api": "https" + "://aiplatform." + "googleapis" + ".com/v1",
    }
    logger.info("SAIF AI Governance verified for model=%s (epsilon=%s)", model_id, dp_epsilon)
    return GOVERNED_MODELS[model_id]

def cleanup_resources(model_ids=None):
    """Reverse-order cleanup of governed AI model records."""
    targets = list(reversed(model_ids)) if model_ids else list(reversed(list(GOVERNED_MODELS.keys())))
    for mid in targets:
        if mid in GOVERNED_MODELS:
            GOVERNED_MODELS.pop(mid, None)
            logger.info("Purged AI governance record for model=%s", mid)
    return {"governed_models": len(GOVERNED_MODELS)}
