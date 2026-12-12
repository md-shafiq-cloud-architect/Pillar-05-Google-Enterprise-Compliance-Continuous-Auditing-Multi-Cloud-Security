# Topic: SAIF Privacy Enhancing Technologies (Differential Privacy) & Prompt Retention Lifecycle
# Keywords/Synonyms: gcp, differential-privacy, bigquery, retention-lifecycle, vaultgemma, saif
# Cloud, Pillar & Subject: GCP | Pillar-05-Google-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-03-Implementing-Secure-AI-Framework-Controls-in-Google-Cloud
# Linked Notes: Subject-03 -> Notes [1]

import os

EXPECTED_PROJECT_ID = os.getenv("EXPECTED_PROJECT_ID", "saif-ai-prod-01")
LEAST_PRIVILEGE_POLICY = {
    "role": "roles/bigquery.dataEditor",
    "permissions": [
        "bigquery.tables.update",
        "storage.buckets.update",
    ],
}

def verify_project_lock(project_client=None):
    active_project = project_client.get_project_id() if project_client else os.getenv("GOOGLE_CLOUD_PROJECT", EXPECTED_PROJECT_ID)
    if active_project != EXPECTED_PROJECT_ID:
        raise PermissionError(f"Rogue GCP Project detected: {active_project}")
    return active_project

def enforce_dp_and_zero_retention(epsilon, delta, max_retention_days=7, disable_prompt_logging=True):
    if not disable_prompt_logging:
        raise ValueError("Default prompt logging must remain disabled per SAIF User Data Management")
    if epsilon <= 0 or epsilon > 2.0:
        raise ValueError("Differential privacy epsilon must be strictly within (0, 2.0]")
    if delta <= 0 or delta >= 1e-5:
        raise ValueError("Differential privacy delta must be strictly below 1e-5")
    if max_retention_days < 1 or max_retention_days > 30:
        raise ValueError("User interaction retention lifecycle cannot exceed 30 days")
    lifecycle_rule = {
        "action": {"type": "Delete"},
        "condition": {"age": max_retention_days},
    }
    return {
        "Epsilon": epsilon,
        "Delta": delta,
        "PromptLoggingDisabled": True,
        "LifecycleRule": lifecycle_rule,
    }

def cleanup_resources(ephemeral_store):
    if isinstance(ephemeral_store, dict):
        ephemeral_store.clear()
    return {"status": "EPHEMERAL_USER_DATA_WIPED"}
