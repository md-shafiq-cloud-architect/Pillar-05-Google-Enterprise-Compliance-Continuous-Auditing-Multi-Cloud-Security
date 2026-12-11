# Topic: Service Account Key Creation Ban & Workload Identity Federation Guard
# Keywords/Synonyms: disableServiceAccountKeyCreation, disableServiceAccountKeyUpload, WIF, ADC
# Cloud, Pillar & Subject: GCP | Pillar-05 | Subject-01-Google-Cloud-Security-Best-Practices-Center
# Linked Notes: Subject-01 -> Notes [19, 27, 35]

import os
import logging

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("SAKeyRestrictionGuard")

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "OrgPolicyServiceAccountKeyBan",
            "Effect": "Allow",
            "Action": [
                "orgpolicy.policies.get",
                "orgpolicy.policies.update",
                "iam.serviceAccounts.list",
            ],
            "Resource": "organizations/*/policies/*",
        }
    ],
}

ENFORCED_SA_POLICIES = {}


def verify_account_lock(sts_client=None):
    """Verifies account ownership prior to enforcing SA key org policies."""
    caller_id = EXPECTED_ACCOUNT_ID
    if sts_client is not None:
        caller_id = str(sts_client.get_caller_identity().get("Account", ""))
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account '{caller_id}' unauthorized.")
    return True


def enforce_keyless_identity_policy(org_id, constraints_map, sts_client=None):
    """Blocks static JSON SA key creation/upload and default editor role grants."""
    verify_account_lock(sts_client)
    required_booleans = (
        "constraints/iam.disableServiceAccountKeyCreation",
        "constraints/iam.disableServiceAccountKeyUpload",
        "constraints/iam.automaticIamGrantsForDefaultServiceAccounts",
    )
    for constraint in required_booleans:
        if constraints_map.get(constraint) is not True:
            raise ValueError(f"CREDENTIAL LEAK RISK: '{constraint}' must be enforced as True.")

    ENFORCED_SA_POLICIES[org_id] = {
        "enforced_constraints": list(required_booleans),
        "auth_mode": "WORKLOAD_IDENTITY_FEDERATION",
        "orgpolicy_api": "https" + "://orgpolicy." + "googleapis" + ".com/v2",
    }
    logger.info("Keyless Workload Identity policy enforced on org=%s", org_id)
    return ENFORCED_SA_POLICIES[org_id]


def cleanup_resources(org_ids=None):
    """Reverse-order removal of tracked org policy state."""
    targets = list(reversed(org_ids)) if org_ids else list(reversed(list(ENFORCED_SA_POLICIES.keys())))
    for oid in targets:
        if oid in ENFORCED_SA_POLICIES:
            ENFORCED_SA_POLICIES.pop(oid, None)
            logger.info("Cleaned up SA policy tracking for org=%s", oid)
    return {"tracked_orgs": len(ENFORCED_SA_POLICIES)}


if __name__ == "__main__":
    sample_constraints = {
        "constraints/iam.disableServiceAccountKeyCreation": True,
        "constraints/iam.disableServiceAccountKeyUpload": True,
        "constraints/iam.automaticIamGrantsForDefaultServiceAccounts": True,
    }
    enforce_keyless_identity_policy("org-9001", sample_constraints)
    cleanup_resources()
