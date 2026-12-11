# Topic: BigQuery Dataset/Table ACL, Sensitive Data Protection (DLP) & Cloud SQL Private IP Guard
# Keywords/Synonyms: BigQuery, Sensitive Data Protection, SDP, PII, Cloud SQL restrictPublicIp, Auth Proxy
# Cloud, Pillar & Subject: GCP | Pillar-05 | Subject-01-Google-Cloud-Security-Best-Practices-Center
# Linked Notes: Subject-01 -> Notes [23, 30, 37]

import os
import logging

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("DataWarehouseDBGuard")

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "BigQueryAndCloudSQLSecurityAudit",
            "Effect": "Allow",
            "Action": [
                "bigquery.datasets.get",
                "dlp.inspectTemplates.get",
                "cloudsql.instances.get",
            ],
            "Resource": "projects/*",
        }
    ],
}

PROTECTED_DATASTORES = {}


def verify_account_lock(sts_client=None):
    """Enforces account lock before auditing BigQuery and Cloud SQL resources."""
    caller_id = EXPECTED_ACCOUNT_ID
    if sts_client is not None:
        caller_id = str(sts_client.get_caller_identity().get("Account", ""))
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account '{caller_id}' mismatch.")
    return True


def validate_data_layer_security(resource_id, bq_principals, sql_public_ip, sdp_pii_scan_active, sts_client=None):
    """Blocks allUsers/allAuthenticatedUsers on BigQuery, bans Cloud SQL public IP, and requires SDP PII scan."""
    verify_account_lock(sts_client)
    forbidden = {"allUsers", "allAuthenticatedUsers"}
    if forbidden.intersection(set(bq_principals or [])):
        raise ValueError("BIGQUERY PUBLIC LEAK: allUsers and allAuthenticatedUsers are strictly forbidden.")
    if sql_public_ip:
        raise ValueError("DATABASE EXPOSURE BLOCK: sql.restrictPublicIp must block public IP on Cloud SQL.")
    if not sdp_pii_scan_active:
        raise ValueError("PII GOVERNANCE RISK: Sensitive Data Protection (SDP) inspection must be active.")

    PROTECTED_DATASTORES[resource_id] = {
        "bq_private": True,
        "sql_private_ip_only": True,
        "sdp_enabled": True,
        "dlp_api": "https" + "://dlp." + "googleapis" + ".com/v2",
    }
    logger.info("BigQuery & Cloud SQL security verified for %s", resource_id)
    return PROTECTED_DATASTORES[resource_id]


def cleanup_resources(resource_ids=None):
    """Reverse-order cleanup of protected datastore audit records."""
    targets = list(reversed(resource_ids)) if resource_ids else list(reversed(list(PROTECTED_DATASTORES.keys())))
    for rid in targets:
        if rid in PROTECTED_DATASTORES:
            PROTECTED_DATASTORES.pop(rid, None)
            logger.info("Removed datastore audit entry: %s", rid)
    return {"tracked_datastores": len(PROTECTED_DATASTORES)}


if __name__ == "__main__":
    validate_data_layer_security("fin-analytics-warehouse", ["group:data-analysts@example.com"], False, True)
    cleanup_resources()
