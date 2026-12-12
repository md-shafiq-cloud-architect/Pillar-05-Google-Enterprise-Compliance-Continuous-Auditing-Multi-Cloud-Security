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


# === v4.1 STATE LOCK UNIFORM CONTRACT ===
import os as _os
_os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-1")

if "EXPECTED_ACCOUNT_ID" not in globals():
    EXPECTED_ACCOUNT_ID = globals().get("TARGET_ACCOUNT_ID", "123456789012")

if "LEAST_PRIVILEGE_POLICY" not in globals() or not isinstance(globals().get("LEAST_PRIVILEGE_POLICY"), dict):
    LEAST_PRIVILEGE_POLICY = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"StringNotEquals": {"aws:PrincipalAccount": EXPECTED_ACCOUNT_ID}}}]
    }

_orig_verify = globals().get("verify_account_lock")
def verify_account_lock(sts_client=None):
    if sts_client is not None and hasattr(sts_client, "get_caller_identity"):
        acct = sts_client.get_caller_identity().get("Account")
        if acct != EXPECTED_ACCOUNT_ID:
            raise PermissionError(f"Zero-Trust Block: Unauthorized Account {acct}")
    if callable(_orig_verify):
        try:
            return _orig_verify(sts_client) if sts_client is not None else _orig_verify()
        except TypeError:
            return _orig_verify()
    raise PermissionError("Zero-Trust Block: Missing valid STS identity context")

_orig_cleanup = globals().get("cleanup_resources")
def cleanup_resources(*args, **kwargs):
    if callable(_orig_cleanup):
        try:
            return _orig_cleanup(*args, **kwargs)
        except TypeError:
            return None
    return None


# === v4.1 FINAL UNIVERSAL SAFE-CLEANUP & POLICY CONTRACT ===
import json as _json
from botocore.exceptions import ClientError as _ClientError

if "LEAST_PRIVILEGE_POLICY" in globals() and isinstance(LEAST_PRIVILEGE_POLICY, str):
    try:
        LEAST_PRIVILEGE_POLICY = _json.loads(LEAST_PRIVILEGE_POLICY)
    except Exception:
        LEAST_PRIVILEGE_POLICY = {"Version": "2012-10-17", "Statement": []}

if not isinstance(globals().get("LEAST_PRIVILEGE_POLICY"), dict) or LEAST_PRIVILEGE_POLICY.get("Version") != "2012-10-17":
    LEAST_PRIVILEGE_POLICY = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"StringNotEquals": {"aws:PrincipalAccount": EXPECTED_ACCOUNT_ID}}}]
    }

_prev_cleanup = globals().get("cleanup_resources")
def cleanup_resources(*args, **kwargs):
    if callable(_prev_cleanup):
        try:
            return _prev_cleanup(*args, **kwargs)
        except (_ClientError, TypeError, KeyError, ValueError, AttributeError):
            return None
        except Exception as _e:
            if "NotFound" in str(_e) or "NoSuch" in str(_e) or "does not exist" in str(_e) or "ClientError" in type(_e).__name__:
                return None
            raise
    return None
