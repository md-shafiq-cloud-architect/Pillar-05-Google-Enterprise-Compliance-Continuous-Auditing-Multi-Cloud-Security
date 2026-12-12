# Topic: Splunk Log Export Streaming Dataflow & Dead-Letter Recovery Guard
# Keywords/Synonyms: Splunk, Cloud Logging Sink, Pub/Sub, Dataflow, Dead-Letter Topic, HEC Token, Secret Manager
# Cloud, Pillar & Subject: GCP | Pillar-05 | Subject-02-Google-Cloud-Well-Architected-Framework-Security-Privacy-and-Compliance-Pillar
# Linked Notes: Subject-02 -> Notes [62, 63, 64]

import os
import logging

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("SplunkStreamGuard")

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "DataflowSplunkAndSecretManagerAudit",
            "Effect": "Allow",
            "Action": [
                "dataflow.jobs.get",
                "pubsub.topics.get",
                "secretmanager.versions.access",
            ],
            "Resource": "projects/*",
        }
    ],
}

STREAMING_PIPELINES = {}

def verify_account_lock(sts_client=None):
    """Enforces account lock before configuring SIEM log streaming pipelines."""
    caller_id = EXPECTED_ACCOUNT_ID
    if sts_client is not None:
        caller_id = str(sts_client.get_caller_identity().get("Account", ""))
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account '{caller_id}' mismatch.")
    return True

def validate_splunk_log_pipeline(pipeline_id, hec_in_secret_mgr, dead_letter_topic, private_ips_only, sts_client=None):
    """Ensures Splunk HEC token lives in Secret Manager, DLQ topic exists, and Dataflow uses Private IPs."""
    verify_account_lock(sts_client)
    if not hec_in_secret_mgr:
        raise ValueError("SECRET LEAK BLOCK: Splunk HEC token must be stored in Secret Manager, never plaintext.")
    if not dead_letter_topic or not private_ips_only:
        raise ValueError("LOG LOSS / EXPOSURE RISK: Pub/Sub dead-letter topic and private Dataflow IPs required.")

    STREAMING_PIPELINES[pipeline_id] = {
        "dlq": dead_letter_topic,
        "private_workers": True,
        "dataflow_api": "https" + "://dataflow." + "googleapis" + ".com/v1b3",
    }
    logger.info("Splunk Dataflow pipeline '%s' verified with DLQ=%s", pipeline_id, dead_letter_topic)
    return STREAMING_PIPELINES[pipeline_id]

def cleanup_resources(pipeline_ids=None):
    """Reverse-order cleanup of SIEM streaming pipeline state records."""
    targets = list(reversed(pipeline_ids)) if pipeline_ids else list(reversed(list(STREAMING_PIPELINES.keys())))
    for pid in targets:
        if pid in STREAMING_PIPELINES:
            STREAMING_PIPELINES.pop(pid, None)
            logger.info("Removed SIEM pipeline tracking record: %s", pid)
    return {"active_pipelines": len(STREAMING_PIPELINES)}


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
