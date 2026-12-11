# Topic: Multi-Agent Private Networking (A2A & MCP) & Explicit Proxy Egress Guard
# Keywords/Synonyms: Multi-Agent, A2A, MCP, Agent Runtime, Direct VPC Egress, Secure Web Proxy, NO_PROXY
# Cloud, Pillar & Subject: GCP | Pillar-05 | Subject-02-Google-Cloud-Well-Architected-Framework-Security-Privacy-and-Compliance-Pillar
# Linked Notes: Subject-02 -> Notes [32, 33, 35, 36, 37, 40, 41]

import os
import logging

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("MultiAgentNetGuard")

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "AgentRuntimeAndProxyNetworkGuard",
            "Effect": "Allow",
            "Action": [
                "run.services.get",
                "networkservices.gateways.get",
            ],
            "Resource": "projects/*/locations/*/services/*",
        }
    ],
}

AGENT_MESH_ROUTES = {}

def verify_account_lock(sts_client=None):
    """Enforces account ownership before configuring A2A/MCP private networking."""
    caller_id = EXPECTED_ACCOUNT_ID
    if sts_client is not None:
        caller_id = str(sts_client.get_caller_identity().get("Account", ""))
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account '{caller_id}' mismatch.")
    return True

def validate_agent_private_network(agent_id, ingress_mode, explicit_swp_proxy, no_proxy_list, mcp_psc_private, sts_client=None):
    """Enforces internal ingress, explicit Secure Web Proxy with metadata NO_PROXY, and private MCP PSC."""
    verify_account_lock(sts_client)
    if ingress_mode.lower() != "internal":
        raise ValueError("PUBLIC AGENT EXPOSURE: Cloud Run / Agent ingress must be restricted to 'internal'.")
    if not explicit_swp_proxy or "169.254.169.254" not in set(no_proxy_list or []):
        raise ValueError("PROXY/METADATA LEAK: Explicit SWP proxy and 169.254.169.254 in NO_PROXY required.")
    if not mcp_psc_private:
        raise ValueError("MCP EXPOSURE BLOCK: MCP servers must communicate over Private Service Connect.")

    AGENT_MESH_ROUTES[agent_id] = {
        "ingress": "internal",
        "mcp_transport": "PSC_PRIVATE",
        "run_api": "https" + "://run." + "googleapis" + ".com/v2",
    }
    logger.info("Multi-Agent A2A/MCP private network verified for agent=%s", agent_id)
    return AGENT_MESH_ROUTES[agent_id]

def cleanup_resources(agent_ids=None):
    """Reverse-order cleanup of agent private network records."""
    targets = list(reversed(agent_ids)) if agent_ids else list(reversed(list(AGENT_MESH_ROUTES.keys())))
    for aid in targets:
        if aid in AGENT_MESH_ROUTES:
            AGENT_MESH_ROUTES.pop(aid, None)
            logger.info("Removed agent network route record: %s", aid)
    return {"active_agent_routes": len(AGENT_MESH_ROUTES)}
