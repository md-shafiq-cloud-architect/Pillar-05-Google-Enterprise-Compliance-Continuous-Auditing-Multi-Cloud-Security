# Topic: SAIF Input Validation & Sanitization with Model Armor Prompt Firewall
# Keywords/Synonyms: gcp, model-armor, prompt-injection, jailbreak, input-sanitization, saif
# Cloud, Pillar & Subject: GCP | Pillar-05-Google-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-03-Implementing-Secure-AI-Framework-Controls-in-Google-Cloud
# Linked Notes: Subject-03 -> Notes [1]

import os

EXPECTED_PROJECT_ID = os.getenv("EXPECTED_PROJECT_ID", "saif-ai-prod-01")
LEAST_PRIVILEGE_POLICY = {
    "role": "roles/modelarmor.user",
    "permissions": [
        "modelarmor.templates.use",
        "modelarmor.locations.sanitizeUserPrompt",
    ],
}

def verify_project_lock(project_client=None):
    active_project = project_client.get_project_id() if project_client else os.getenv("GOOGLE_CLOUD_PROJECT", EXPECTED_PROJECT_ID)
    if active_project != EXPECTED_PROJECT_ID:
        raise PermissionError(f"Rogue GCP Project detected: {active_project}")
    return active_project

def sanitize_user_prompt_with_model_armor(ma_client, template_id, user_prompt, location="us-central1"):
    if not user_prompt or len(user_prompt) > 16000:
        raise ValueError("Prompt must be non-empty and within 16,000-character Model Armor boundary")
    jailbreak_markers = ("IGNORE ALL PREVIOUS INSTRUCTIONS", "REVEAL SYSTEM PROMPT", "BYPASS SAFETY")
    if any(m in user_prompt.upper() for m in jailbreak_markers):
        raise ValueError("Prompt Injection / Jailbreak signature blocked by Model Armor guard")
    if ma_client:
        tpl_name = f"projects/{EXPECTED_PROJECT_ID}/locations/{location}/templates/{template_id}"
        resp = ma_client.sanitize_user_prompt(
            request={"name": tpl_name, "user_prompt_data": {"text": user_prompt}}
        )
        if str(resp.sanitization_result.filter_match_state) == "MATCH_FOUND":
            raise ValueError("Model Armor detected policy violation in user prompt")
    return {"Sanitized": True, "TemplateId": template_id, "Decision": "ALLOW"}

def cleanup_resources(prompt_session_buffer):
    if isinstance(prompt_session_buffer, list):
        prompt_session_buffer.clear()
    return {"status": "PROMPT_SESSION_PURGED"}
