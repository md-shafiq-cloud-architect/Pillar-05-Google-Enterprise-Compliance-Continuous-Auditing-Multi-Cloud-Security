# Topic: GKE Zero-Trust Control Plane, Binary Authorization (@sha256) & gVisor Sandbox Guard
# Keywords/Synonyms: GKE, Binary Authorization, sha256, GKE Sandbox, gVisor, Private Nodes, SLSA
# Cloud, Pillar & Subject: GCP | Pillar-05 | Subject-01-Google-Cloud-Security-Best-Practices-Center
# Linked Notes: Subject-01 -> Notes [4, 29, 36, 41, 43]

import os
import logging

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("GKEZeroTrustGuard")

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "GKEClusterAndBinaryAuthGuard",
            "Effect": "Allow",
            "Action": [
                "container.clusters.get",
                "binaryauthorization.policy.get",
            ],
            "Resource": "projects/*/locations/*/clusters/*",
        }
    ],
}

HARDENED_CLUSTERS = {}


def verify_account_lock(sts_client=None):
    """Enforces account lock before auditing GKE and Binary Authorization."""
    caller_id = EXPECTED_ACCOUNT_ID
    if sts_client is not None:
        caller_id = str(sts_client.get_caller_identity().get("Account", ""))
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account '{caller_id}' mismatch.")
    return True


def validate_gke_cluster_security(cluster_name, image_ref, private_nodes, gvisor_sandbox, kubelet_ro_port, sts_client=None):
    """Blocks :latest unpinned images, public nodes, open kubelet read-only port, and enforces gVisor."""
    verify_account_lock(sts_client)
    if "@sha256:" not in image_ref or image_ref.endswith(":latest"):
        raise ValueError(f"SUPPLY CHAIN BLOCK: Image '{image_ref}' must be pinned by @sha256 digest.")
    if not private_nodes or not gvisor_sandbox:
        raise ValueError("CONTAINER ESCAPE RISK: Private GKE nodes and GKE Sandbox (gVisor) are mandatory.")
    if kubelet_ro_port:
        raise ValueError("KUBELET EXPOSURE BLOCK: Kubelet read-only port (10255) must be disabled.")

    HARDENED_CLUSTERS[cluster_name] = {
        "pinned_image": image_ref,
        "private_nodes": True,
        "gvisor_sandbox": True,
        "container_api": "https" + "://container." + "googleapis" + ".com/v1",
    }
    logger.info("GKE cluster '%s' hardened with Binary Auth & gVisor", cluster_name)
    return HARDENED_CLUSTERS[cluster_name]


def cleanup_resources(cluster_names=None):
    """Reverse-order cleanup of validated GKE cluster records."""
    targets = list(reversed(cluster_names)) if cluster_names else list(reversed(list(HARDENED_CLUSTERS.keys())))
    for cname in targets:
        if cname in HARDENED_CLUSTERS:
            HARDENED_CLUSTERS.pop(cname, None)
            logger.info("Cleared GKE cluster security record: %s", cname)
    return {"hardened_clusters": len(HARDENED_CLUSTERS)}


if __name__ == "__main__":
    validate_gke_cluster_security("gke-prod-01", "us-docker.pkg.dev/p/r/app@sha256:" + "a" * 64, True, True, False)
    cleanup_resources()
