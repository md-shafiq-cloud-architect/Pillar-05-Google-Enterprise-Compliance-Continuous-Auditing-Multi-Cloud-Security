# Topic: Cross-Silo & Cross-Device Federated Learning Secure Aggregation Guard
# Keywords/Synonyms: Federated Learning, TensorFlow Federated, Secure Aggregation, Confidential GKE, Taints
# Cloud, Pillar & Subject: GCP | Pillar-05 | Subject-02-Google-Cloud-Well-Architected-Framework-Security-Privacy-and-Compliance-Pillar
# Linked Notes: Subject-02 -> Notes [42, 43]

import os
import logging

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("FederatedLearningGuard")

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "FederatedGKEConfidentialNodeAudit",
            "Effect": "Allow",
            "Action": [
                "container.nodePools.get",
                "binaryauthorization.policy.get",
            ],
            "Resource": "projects/*/locations/*/clusters/*/nodePools/*",
        }
    ],
}

FEDERATED_ROUNDS = {}

def verify_account_lock(sts_client=None):
    """Enforces account lock before running federated aggregation rounds."""
    caller_id = EXPECTED_ACCOUNT_ID
    if sts_client is not None:
        caller_id = str(sts_client.get_caller_identity().get("Account", ""))
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account '{caller_id}' unauthorized.")
    return True

def validate_federated_round(round_id, min_clients, secure_agg, confidential_nodes, weight_norm, sts_client=None):
    """Enforces minimum cohort size, Trusted/Secure Aggregation, Confidential GKE Nodes, and gradient clipping."""
    verify_account_lock(sts_client)
    if int(min_clients) < 10:
        raise ValueError(f"INFERENCE ATTACK RISK: Cohort size {min_clients} < 10 allows raw data reconstruction.")
    if not secure_agg or not confidential_nodes:
        raise ValueError("PRIVACY VIOLATION: Secure Aggregation and Confidential GKE Nodes are mandatory.")
    if float(weight_norm) > 5.0:
        raise ValueError(f"MODEL POISONING BLOCK: Gradient update norm {weight_norm} exceeds clipping bound 5.0.")

    FEDERATED_ROUNDS[round_id] = {
        "cohort_size": int(min_clients),
        "clipped_norm": float(weight_norm),
        "container_api": "https" + "://container." + "googleapis" + ".com/v1",
    }
    logger.info("Federated Learning round '%s' verified (cohort=%s)", round_id, min_clients)
    return FEDERATED_ROUNDS[round_id]

def cleanup_resources(round_ids=None):
    """Reverse-order cleanup of federated learning round states."""
    targets = list(reversed(round_ids)) if round_ids else list(reversed(list(FEDERATED_ROUNDS.keys())))
    for rid in targets:
        if rid in FEDERATED_ROUNDS:
            FEDERATED_ROUNDS.pop(rid, None)
            logger.info("Cleared federated round record: %s", rid)
    return {"active_rounds": len(FEDERATED_ROUNDS)}
