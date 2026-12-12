# Topic: SAIF Risk Governance & 15-Risk Control Coverage Self-Assessment Engine
# Keywords/Synonyms: gcp, saif-risk-assessment, risk-governance, scc-risk-management, audit, saif
# Cloud, Pillar & Subject: GCP | Pillar-05-Google-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-03-Implementing-Secure-AI-Framework-Controls-in-Google-Cloud
# Linked Notes: Subject-03 -> Notes [1]

import os

EXPECTED_PROJECT_ID = os.getenv("EXPECTED_PROJECT_ID", "saif-ai-prod-01")
LEAST_PRIVILEGE_POLICY = {
    "role": "roles/securitycenter.adminViewer",
    "permissions": [
        "securitycenter.securityHealthAnalyticsSettings.get",
    ],
}

def verify_project_lock(project_client=None):
    active_project = project_client.get_project_id() if project_client else os.getenv("GOOGLE_CLOUD_PROJECT", EXPECTED_PROJECT_ID)
    if active_project != EXPECTED_PROJECT_ID:
        raise PermissionError(f"Rogue GCP Project detected: {active_project}")
    return active_project

def assess_saif_four_pillar_coverage(control_status_map):
    required_pillars = {"Data", "Infrastructure", "Model", "Application"}
    if not required_pillars.issubset(set(control_status_map.keys())):
        raise ValueError("SAIF Risk Assessment must cover Data, Infrastructure, Model, and Application pillars")
    unmitigated = [p for p, score in control_status_map.items() if score < 0.90]
    if unmitigated:
        raise ValueError(f"Unacceptable residual AI risk in pillars: {unmitigated}")
    avg_score = round(sum(control_status_map.values()) / len(control_status_map), 4)
    return {"SaifRiskGate": "APPROVED", "AverageCoverage": avg_score}

def cleanup_resources(assessment_state):
    if isinstance(assessment_state, dict):
        assessment_state.clear()
    return {"status": "ASSESSMENT_STATE_RESET"}
