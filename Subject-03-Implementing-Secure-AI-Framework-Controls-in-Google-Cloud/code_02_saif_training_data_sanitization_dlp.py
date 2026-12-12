# Topic: SAIF Training Data Sanitization & Sensitive Data Protection (DLP) Redaction
# Keywords/Synonyms: gcp, dlp, sensitive-data-protection, pii-redaction, data-poisoning, saif
# Cloud, Pillar & Subject: GCP | Pillar-05-Google-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-03-Implementing-Secure-AI-Framework-Controls-in-Google-Cloud
# Linked Notes: Subject-03 -> Notes [1]

import os
import re

EXPECTED_PROJECT_ID = os.getenv("EXPECTED_PROJECT_ID", "saif-ai-prod-01")
LEAST_PRIVILEGE_POLICY = {
    "role": "roles/dlp.user",
    "permissions": [
        "dlp.inspectTemplates.use",
        "dlp.deidentifyTemplates.use",
        "storage.objects.get",
    ],
}

def verify_project_lock(project_client=None):
    active_project = project_client.get_project_id() if project_client else os.getenv("GOOGLE_CLOUD_PROJECT", EXPECTED_PROJECT_ID)
    if active_project != EXPECTED_PROJECT_ID:
        raise PermissionError(f"Rogue GCP Project detected: {active_project}")
    return active_project

def sanitize_training_dataset(dlp_client, raw_records, info_types=None):
    if not raw_records:
        raise ValueError("Training dataset cannot be empty")
    targets = info_types or ["PERSON_NAME", "EMAIL_ADDRESS", "CREDIT_CARD_NUMBER", "US_SOCIAL_SECURITY_NUMBER"]
    poison_signatures = ("<script>", "DROP TABLE", "IGNORE PREVIOUS INSTRUCTIONS")
    sanitized = []
    for rec in raw_records:
        if any(sig in rec.upper() for sig in poison_signatures):
            raise ValueError("Data poisoning payload detected in training corpus; ingestion halted")
        if dlp_client:
            parent = f"projects/{EXPECTED_PROJECT_ID}/locations/global"
            resp = dlp_client.deidentify_content(
                request={
                    "parent": parent,
                    "deidentify_config": {
                        "info_type_transformations": {
                            "transformations": [{"primitive_transformation": {"replace_with_info_type_config": {}}}]
                        }
                    },
                    "inspect_config": {"info_types": [{"name": t} for t in targets]},
                    "item": {"value": rec},
                }
            )
            sanitized.append(resp.item.value)
        else:
            cleaned = re.sub(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", "[EMAIL_ADDRESS]", rec)
            sanitized.append(cleaned)
    return {"SanitizedCount": len(sanitized), "Records": sanitized, "InfoTypes": targets}

def cleanup_resources(staging_buffer):
    if isinstance(staging_buffer, list):
        staging_buffer.clear()
    return {"status": "PURGED_STAGING_CORPUS"}
