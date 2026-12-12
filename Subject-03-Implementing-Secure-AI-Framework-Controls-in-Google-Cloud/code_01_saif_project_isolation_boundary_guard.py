# Topic: SAIF Multi-Project Isolation & Shared Responsibility Perimeter Guard
# Keywords/Synonyms: gcp, saif, project-isolation, security-project, data-project, artifact-project
# Cloud, Pillar & Subject: GCP | Pillar-05-Google-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-03-Implementing-Secure-AI-Framework-Controls-in-Google-Cloud
# Linked Notes: Subject-03 -> Notes [1]

import os
import re

EXPECTED_PROJECT_ID = os.getenv("EXPECTED_PROJECT_ID", "saif-ai-prod-01")
LEAST_PRIVILEGE_POLICY = {
    "role": "roles/aiplatform.user",
    "permissions": [
        "aiplatform.endpoints.predict",
        "resourcemanager.projects.get",
    ],
    "forbidden_cross_project_roles": ["roles/owner", "roles/editor"],
}

def verify_project_lock(project_client=None):
    active_project = project_client.get_project_id() if project_client else os.getenv("GOOGLE_CLOUD_PROJECT", EXPECTED_PROJECT_ID)
    if active_project != EXPECTED_PROJECT_ID:
        raise PermissionError(f"Rogue GCP Project detected: {active_project}")
    return active_project

def validate_saif_project_topology(project_map):
    required_tiers = {"security_project", "data_project", "ai_prod_project", "artifact_project"}
    if not required_tiers.issubset(set(project_map.keys())):
        raise ValueError("SAIF topology requires isolated security, data, ai_prod, and artifact projects")
    ids = list(project_map.values())
    if len(set(ids)) != len(ids):
        raise ValueError("SAIF blast-radius isolation violated: projects must have distinct GCP Project IDs")
    for pid in ids:
        if not re.fullmatch(r"[a-z][a-z0-9-]{4,28}[a-z0-9]", pid):
            raise ValueError(f"Invalid GCP Project ID format: {pid}")
    return {"TopologyVerified": True, "IsolatedProjects": len(ids)}

def cleanup_resources(topology_registry):
    if isinstance(topology_registry, dict):
        topology_registry.clear()
    return {"status": "CLEARED_TOPOLOGY_REGISTRY"}
