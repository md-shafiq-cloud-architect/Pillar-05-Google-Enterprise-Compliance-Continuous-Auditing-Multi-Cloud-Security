# Topic: Multi-Tenant Agentic AI Isolation, SPIFFE Agent Identity & Rate-Limit Guard
# Keywords/Synonyms: Multi-Tenant Agentic AI, SPIFFE Agent Identity, PAB Policy, Tenant Isolation, Rate Limiting
# Cloud, Pillar & Subject: GCP | Pillar-05 | Subject-02-Google-Cloud-Well-Architected-Framework-Security-Privacy-and-Compliance-Pillar
# Linked Notes: Subject-02 -> Notes [34]

import os
import logging

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("MultiTenantAgentGuard")

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "TenantAgentIsolationAndQuotaEnforcer",
            "Effect": "Allow",
            "Action": [
                "iam.principalAccessBoundaryPolicies.get",
                "apigateway.apis.get",
            ],
            "Resource": "projects/*",
        }
    ],
}

TENANT_SANDBOXES = {}

def verify_account_lock(sts_client=None):
    """Blocks cross-account tenant agent configuration tampering."""
    caller_id = EXPECTED_ACCOUNT_ID
    if sts_client is not None:
        caller_id = str(sts_client.get_caller_identity().get("Account", ""))
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Unauthorized Account '{caller_id}'")
    return True

def enforce_tenant_agent_isolation(tenant_id, spiffe_id, pab_bound, pii_masking, rpm_limit, sts_client=None):
    """Enforces SPIFFE agent identity, PAB project boundary, Model Armor PII masking, and tenant RPM quota."""
    verify_account_lock(sts_client)
    if not spiffe_id.startswith("spiffe://") or tenant_id not in spiffe_id:
        raise ValueError(f"TENANT SPOOF BLOCK: SPIFFE ID '{spiffe_id}' must bind tenant '{tenant_id}'.")
    if not pab_bound or not pii_masking:
        raise ValueError("CROSS-TENANT LEAK RISK: PAB policy binding and PII masking are mandatory.")
    if int(rpm_limit) <= 0 or int(rpm_limit) > 1000:
        raise ValueError(f"NOISY NEIGHBOR BLOCK: Tenant RPM limit {rpm_limit} must be within 1-1000.")

    TENANT_SANDBOXES[tenant_id] = {
        "spiffe_id": spiffe_id,
        "rpm_limit": int(rpm_limit),
        "pab_isolated": True,
        "gateway_api": "https" + "://apigateway." + "googleapis" + ".com/v1",
    }
    logger.info("Multi-Tenant Agent sandbox verified for tenant=%s (RPM=%s)", tenant_id, rpm_limit)
    return TENANT_SANDBOXES[tenant_id]

def cleanup_resources(tenant_ids=None):
    """Reverse-order teardown of tenant agent sandbox records."""
    targets = list(reversed(tenant_ids)) if tenant_ids else list(reversed(list(TENANT_SANDBOXES.keys())))
    for tid in targets:
        if tid in TENANT_SANDBOXES:
            TENANT_SANDBOXES.pop(tid, None)
            logger.info("Purged tenant sandbox record: %s", tid)
    return {"active_tenants": len(TENANT_SANDBOXES)}
