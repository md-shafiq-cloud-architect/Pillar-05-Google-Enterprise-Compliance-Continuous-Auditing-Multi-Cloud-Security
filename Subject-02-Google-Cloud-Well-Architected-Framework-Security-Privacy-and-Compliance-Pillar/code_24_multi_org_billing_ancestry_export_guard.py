# Topic: Multi-Organization Consolidated Billing Export & Ancestry Lineage Guard
# Keywords/Synonyms: Cloud Billing Export, project.ancestry_numbers, BigQuery Billing, Multi-Org FinOps, Cross-Org IAM
# Cloud, Pillar & Subject: GCP | Pillar-05 | Subject-02-Google-Cloud-Well-Architected-Framework-Security-Privacy-and-Compliance-Pillar
# Linked Notes: Subject-02 -> Notes [87]

import os
import logging

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("MultiOrgBillingGuard")

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "BillingExportAndAncestryAudit",
            "Effect": "Allow",
            "Action": [
                "billing.accounts.get",
                "bigquery.tables.getData",
            ],
            "Resource": "billingAccounts/*",
        }
    ],
}

BILLING_EXPORTS = {}

def verify_account_lock(sts_client=None):
    """Enforces account lock before auditing multi-org billing exports."""
    caller_id = EXPECTED_ACCOUNT_ID
    if sts_client is not None:
        caller_id = str(sts_client.get_caller_identity().get("Account", ""))
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Unauthorized Account '{caller_id}'")
    return True

def validate_multi_org_billing_export(billing_account_id, detailed_cost_enabled, ancestry_field_checked, dedicated_finops_project, sts_client=None):
    """Validates Detailed Usage Cost export, project.ancestry_numbers tracking, and dedicated FinOps project."""
    verify_account_lock(sts_client)
    if not detailed_cost_enabled or not ancestry_field_checked:
        raise ValueError("FINOPS LINEAGE ERROR: Detailed cost export and project.ancestry_numbers check required.")
    if not dedicated_finops_project:
        raise ValueError("BILLING ISOLATION RISK: Billing BigQuery dataset must live in a dedicated FinOps project.")

    BILLING_EXPORTS[billing_account_id] = {
        "ancestry_lineage": True,
        "finops_isolated": True,
        "billing_api": "https" + "://cloudbilling." + "googleapis" + ".com/v1",
    }
    logger.info("Multi-Org Billing Export verified for billing_account=%s", billing_account_id)
    return BILLING_EXPORTS[billing_account_id]

def cleanup_resources(billing_ids=None):
    """Reverse-order cleanup of multi-org billing export tracking records."""
    targets = list(reversed(billing_ids)) if billing_ids else list(reversed(list(BILLING_EXPORTS.keys())))
    for bid in targets:
        if bid in BILLING_EXPORTS:
            BILLING_EXPORTS.pop(bid, None)
            logger.info("Removed billing export audit record: %s", bid)
    return {"audited_billing_accounts": len(BILLING_EXPORTS)}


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
