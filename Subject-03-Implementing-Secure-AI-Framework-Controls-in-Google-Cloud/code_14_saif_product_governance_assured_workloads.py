# Topic: SAIF Product Governance (Assured Workloads Data Residency & ISO 42001 Compliance)
# Keywords/Synonyms: gcp, assured-workloads, data-residency, iso-42001, nist-ai-rmf, governance, saif
# Cloud, Pillar & Subject: GCP | Pillar-05-Google-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-03-Implementing-Secure-AI-Framework-Controls-in-Google-Cloud
# Linked Notes: Subject-03 -> Notes [1]

import os

EXPECTED_PROJECT_ID = os.getenv("EXPECTED_PROJECT_ID", "saif-ai-prod-01")
LEAST_PRIVILEGE_POLICY = {
    "role": "roles/assuredworkloads.viewer",
    "permissions": [
        "assuredworkloads.workloads.get",
        "orgpolicy.policy.get",
    ],
}

def verify_project_lock(project_client=None):
    active_project = project_client.get_project_id() if project_client else os.getenv("GOOGLE_CLOUD_PROJECT", EXPECTED_PROJECT_ID)
    if active_project != EXPECTED_PROJECT_ID:
        raise PermissionError(f"Rogue GCP Project detected: {active_project}")
    return active_project

def enforce_data_boundary_and_frameworks(deploy_region, approved_regions, active_frameworks):
    if deploy_region not in approved_regions:
        raise ValueError(f"Data residency violation: {deploy_region} is outside Assured Workloads boundary")
    required_frameworks = {"ISO_IEC_42001", "NIST_AI_RMF"}
    if not required_frameworks.issubset(set(active_frameworks)):
        raise ValueError("Product governance requires both ISO_IEC_42001 and NIST_AI_RMF controls")
    return {
        "RegionApproved": deploy_region,
        "FrameworksVerified": sorted(list(required_frameworks)),
    }

def cleanup_resources(compliance_registry):
    if isinstance(compliance_registry, dict):
        compliance_registry.clear()
    return {"status": "COMPLIANCE_REGISTRY_CLEARED"}
