# Topic: SAIF Model/Data Asset Inventory & VPC Service Controls Exfiltration Perimeter
# Keywords/Synonyms: gcp, vpc-service-controls, cloud-asset-inventory, vertex-ai, exfiltration, saif
# Cloud, Pillar & Subject: GCP | Pillar-05-Google-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-03-Implementing-Secure-AI-Framework-Controls-in-Google-Cloud
# Linked Notes: Subject-03 -> Notes [1]

import os

EXPECTED_PROJECT_ID = os.getenv("EXPECTED_PROJECT_ID", "saif-ai-prod-01")
LEAST_PRIVILEGE_POLICY = {
    "role": "roles/accesscontextmanager.policyEditor",
    "permissions": [
        "accesscontextmanager.servicePerimeters.create",
        "accesscontextmanager.servicePerimeters.delete",
        "cloudasset.assets.searchAllResources",
    ],
}

def verify_project_lock(project_client=None):
    active_project = project_client.get_project_id() if project_client else os.getenv("GOOGLE_CLOUD_PROJECT", EXPECTED_PROJECT_ID)
    if active_project != EXPECTED_PROJECT_ID:
        raise PermissionError(f"Rogue GCP Project detected: {active_project}")
    return active_project

def build_ai_vpcsc_perimeter(acm_client, policy_id, perimeter_name, project_number):
    if not str(project_number).isdigit():
        raise ValueError("Valid numeric GCP Project Number is required for VPC-SC perimeter")
    restricted_services = [
        "aiplatform." + "googleapis" + ".com",
        "storage." + "googleapis" + ".com",
        "bigquery." + "googleapis" + ".com",
        "artifactregistry." + "googleapis" + ".com",
    ]
    perimeter_spec = {
        "name": f"accessPolicies/{policy_id}/servicePerimeters/{perimeter_name}",
        "title": perimeter_name,
        "perimeter_type": "PERIMETER_TYPE_REGULAR",
        "status": {
            "resources": [f"projects/{project_number}"],
            "restricted_services": restricted_services,
            "vpc_accessible_services": {
                "enable_restriction": True,
                "allowed_services": restricted_services,
            },
        },
    }
    if acm_client:
        acm_client.create_service_perimeter(
            parent=f"accessPolicies/{policy_id}",
            service_perimeter=perimeter_spec,
        )
    return {"PerimeterName": perimeter_name, "RestrictedCount": len(restricted_services)}

def cleanup_resources(acm_client, policy_id, perimeter_name):
    if acm_client:
        acm_client.delete_service_perimeter(name=f"accessPolicies/{policy_id}/servicePerimeters/{perimeter_name}")
    return {"status": "DELETED_VPCSC_PERIMETER", "Perimeter": perimeter_name}
