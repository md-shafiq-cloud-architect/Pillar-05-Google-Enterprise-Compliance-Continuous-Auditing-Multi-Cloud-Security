# Topic: SAIF Assurance Controls (SCC AI Protection, Virtual Red Teaming & Artifact Analysis)
# Keywords/Synonyms: gcp, security-command-center, virtual-red-teaming, ai-protection, artifact-analysis, saif
# Cloud, Pillar & Subject: GCP | Pillar-05-Google-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-03-Implementing-Secure-AI-Framework-Controls-in-Google-Cloud
# Linked Notes: Subject-03 -> Notes [1]

import os

EXPECTED_PROJECT_ID = os.getenv("EXPECTED_PROJECT_ID", "saif-ai-prod-01")
LEAST_PRIVILEGE_POLICY = {
    "role": "roles/securitycenter.findingsViewer",
    "permissions": [
        "securitycenter.findings.list",
        "containeranalysis.occurrences.list",
    ],
}

def verify_project_lock(project_client=None):
    active_project = project_client.get_project_id() if project_client else os.getenv("GOOGLE_CLOUD_PROJECT", EXPECTED_PROJECT_ID)
    if active_project != EXPECTED_PROJECT_ID:
        raise PermissionError(f"Rogue GCP Project detected: {active_project}")
    return active_project

def evaluate_scc_attack_paths_and_cves(findings):
    critical_paths = []
    critical_cves = []
    for item in findings:
        cat = item.get("category", "")
        sev = item.get("severity", "LOW")
        if cat == "TOXIC_COMBINATION_ATTACK_PATH" and sev in {"HIGH", "CRITICAL"}:
            critical_paths.append(item.get("resource_name", "unknown"))
        if cat == "CONTAINER_VULNERABILITY" and sev == "CRITICAL":
            critical_cves.append(item.get("cve_id", "CVE-UNKNOWN"))
    if critical_paths or critical_cves:
        raise ValueError(f"Assurance gate failed: attack_paths={critical_paths}, critical_cves={critical_cves}")
    return {"AssuranceGate": "PASS", "EvaluatedFindings": len(findings)}

def cleanup_resources(findings_cache):
    if isinstance(findings_cache, list):
        findings_cache.clear()
    return {"status": "FINDINGS_CACHE_CLEARED"}
