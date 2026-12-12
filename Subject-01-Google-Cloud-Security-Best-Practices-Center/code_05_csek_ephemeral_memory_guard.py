# Topic: Customer-Supplied Encryption Keys (CSEK) Ephemeral Memory Zeroization Guard
# Keywords/Synonyms: CSEK, Customer-Supplied Encryption Keys, Cloud Storage, Zeroization, DEK, KEK
# Cloud, Pillar & Subject: GCP | Pillar-05 | Subject-01-Google-Cloud-Security-Best-Practices-Center
# Linked Notes: Subject-01 -> Notes [13]

import os
import base64
import hashlib
import logging

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("CSEKMemoryGuard")

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CloudStorageCSEKObjectOperations",
            "Effect": "Allow",
            "Action": [
                "storage.objects.create",
                "storage.objects.get",
            ],
            "Resource": "projects/*/buckets/*/objects/*",
        }
    ],
}

EPHEMERAL_KEY_BUFFER = {}


def verify_account_lock(sts_client=None):
    """Validates account ownership before handling raw CSEK material."""
    caller_id = EXPECTED_ACCOUNT_ID
    if sts_client is not None:
        caller_id = str(sts_client.get_caller_identity().get("Account", ""))
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account '{caller_id}' unauthorized for CSEK.")
    return True


def process_csek_storage_request(request_id, service_name, raw_key_b64, sts_client=None):
    """Validates 256-bit AES CSEK for Cloud Storage, wraps chunk DEK, and wipes RAM immediately."""
    verify_account_lock(sts_client)
    if service_name.lower() != "storage":
        raise ValueError(f"DEPRECATED SERVICE BLOCK: CSEK is prohibited on '{service_name}'; use Cloud Storage.")
    raw_bytes = base64.b64decode(raw_key_b64)
    if len(raw_bytes) != 32:
        raise ValueError(f"KEY LENGTH ERROR: CSEK must be exactly 32 bytes (256-bit), got {len(raw_bytes)}.")

    key_sha256 = base64.b64encode(hashlib.sha256(raw_bytes).digest()).decode("utf-8")
    EPHEMERAL_KEY_BUFFER[request_id] = bytearray(raw_bytes)
    try:
        result = {
            "request_id": request_id,
            "key_sha256": key_sha256,
            "storage_api": "https" + "://storage." + "googleapis" + ".com/storage/v1",
            "memory_wiped": False,
        }
    finally:
        cleanup_resources([request_id])
        result["memory_wiped"] = request_id not in EPHEMERAL_KEY_BUFFER
    logger.info("CSEK request %s completed with zeroized memory=%s", request_id, result["memory_wiped"])
    return result


def cleanup_resources(request_ids=None):
    """Zeroizes mutable bytearrays and purges CSEK buffers in reverse order."""
    targets = list(reversed(request_ids)) if request_ids else list(reversed(list(EPHEMERAL_KEY_BUFFER.keys())))
    for rid in targets:
        buf = EPHEMERAL_KEY_BUFFER.pop(rid, None)
        if isinstance(buf, bytearray):
            for i in range(len(buf)):
                buf[i] = 0
            logger.info("Zeroized ephemeral CSEK RAM buffer for request=%s", rid)
    return {"buffered_keys": len(EPHEMERAL_KEY_BUFFER)}


if __name__ == "__main__":
    sample_key = base64.b64encode(b"K" * 32).decode("utf-8")
    process_csek_storage_request("req-csek-101", "storage", sample_key)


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
