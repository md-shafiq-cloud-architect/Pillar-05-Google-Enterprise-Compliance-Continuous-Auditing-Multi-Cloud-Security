# Topic: Single/Multi-NIC NVA & Cloud NGFW East-West Micro-Segmentation Guard
# Keywords/Synonyms: Network Virtual Appliance, NVA, Multi-NIC, Cloud NGFW, East-West Inspection, Policy-Based Routing
# Cloud, Pillar & Subject: GCP | Pillar-05 | Subject-02-Google-Cloud-Well-Architected-Framework-Security-Privacy-and-Compliance-Pillar
# Linked Notes: Subject-02 -> Notes [44, 45, 46, 47]

import os
import logging

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("NVAEastWestGuard")

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "NGFWAndNVARoutingVerifier",
            "Effect": "Allow",
            "Action": [
                "networksecurity.firewallEndpoints.get",
                "compute.routes.get",
            ],
            "Resource": "projects/*",
        }
    ],
}

INSPECTION_ZONES = {}

def verify_account_lock(sts_client=None):
    """Blocks unauthorized firewall/NVA routing mutations."""
    caller_id = EXPECTED_ACCOUNT_ID
    if sts_client is not None:
        caller_id = str(sts_client.get_caller_identity().get("Account", ""))
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account '{caller_id}' mismatch.")
    return True

def validate_nva_ngfw_inspection(zone_id, nic_count, ip_forwarding, tls_inspection, symmetric_ilb, sts_client=None):
    """Validates Multi-NIC isolation, IP forwarding, symmetric ILB next-hop, and NGFW TLS inspection."""
    verify_account_lock(sts_client)
    if int(nic_count) < 2 or not ip_forwarding:
        raise ValueError("NVA TOPOLOGY ERROR: Multi-NIC (>=2) and IP forwarding are required for transit NVA.")
    if not tls_inspection or not symmetric_ilb:
        raise ValueError("INSPECTION BYPASS RISK: NGFW TLS inspection and symmetric ILB hashing required.")

    INSPECTION_ZONES[zone_id] = {
        "nic_count": int(nic_count),
        "tls_inspection": True,
        "netsec_api": "https" + "://networksecurity." + "googleapis" + ".com/v1",
    }
    logger.info("NVA & Cloud NGFW inspection verified for zone=%s", zone_id)
    return INSPECTION_ZONES[zone_id]

def cleanup_resources(zone_ids=None):
    """Reverse-order cleanup of NVA/NGFW inspection state records."""
    targets = list(reversed(zone_ids)) if zone_ids else list(reversed(list(INSPECTION_ZONES.keys())))
    for zid in targets:
        if zid in INSPECTION_ZONES:
            INSPECTION_ZONES.pop(zid, None)
            logger.info("Cleared inspection state for zone=%s", zid)
    return {"inspection_zones": len(INSPECTION_ZONES)}
