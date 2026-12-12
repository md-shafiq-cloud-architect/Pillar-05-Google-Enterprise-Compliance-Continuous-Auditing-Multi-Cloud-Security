# Topic: SAIF Agentic AI Permissions, User Auth OAuth Propagation & MCP/A2A Guard
# Keywords/Synonyms: gcp, agent-engine, adk, mcp, a2a, oauth2, user-auth, agent-permissions, saif
# Cloud, Pillar & Subject: GCP | Pillar-05-Google-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security | Subject-03-Implementing-Secure-AI-Framework-Controls-in-Google-Cloud
# Linked Notes: Subject-03 -> Notes [1]

import os

EXPECTED_PROJECT_ID = os.getenv("EXPECTED_PROJECT_ID", "saif-ai-prod-01")
LEAST_PRIVILEGE_POLICY = {
    "role": "roles/aiplatform.agentUser",
    "permissions": [
        "aiplatform.reasoningEngines.query",
        "iam.serviceAccounts.actAs",
    ],
}

def verify_project_lock(project_client=None):
    active_project = project_client.get_project_id() if project_client else os.getenv("GOOGLE_CLOUD_PROJECT", EXPECTED_PROJECT_ID)
    if active_project != EXPECTED_PROJECT_ID:
        raise PermissionError(f"Rogue GCP Project detected: {active_project}")
    return active_project

def authorize_agent_tool_call(auth_mode, user_oauth_token, requested_scopes, allowed_mcp_tools, target_tool):
    if auth_mode not in {"USER_AUTH", "AGENT_AUTH"}:
        raise ValueError("Agent auth_mode must be explicitly USER_AUTH or AGENT_AUTH")
    if auth_mode == "USER_AUTH" and not user_oauth_token:
        raise ValueError("USER_AUTH mode requires delegated OAuth 2.0/OIDC user token to prevent confused deputy")
    if target_tool not in allowed_mcp_tools:
        raise ValueError(f"MCP/A2A tool '{target_tool}' rejected: not in agent least-privilege allowlist")
    if any("auth/cloud-platform" in sc for sc in requested_scopes):
        raise ValueError("Over-broad cloud-platform OAuth scope rejected for AI agent")
    return {
        "Authorized": True,
        "AuthMode": auth_mode,
        "ApprovedTool": target_tool,
    }

def cleanup_resources(agent_session_tokens):
    if isinstance(agent_session_tokens, dict):
        agent_session_tokens.clear()
    return {"status": "AGENT_TOKENS_REVOKED"}
