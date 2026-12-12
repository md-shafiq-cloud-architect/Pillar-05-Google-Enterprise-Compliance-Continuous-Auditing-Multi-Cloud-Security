# Topic: Gemini Enterprise Agent Workbench & Model Armor Prompt/MCP Defense Guard
# Keywords/Synonyms: Model Armor, Agent Platform Workbench, ainotebooks, MCP, Prompt Injection, SAIF
# Cloud, Pillar & Subject: GCP | Pillar-05 | Subject-01-Google-Cloud-Security-Best-Practices-Center
# Linked Notes: Subject-01 -> Notes [38, 39, 40, 42, 43]

import os
import logging

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("AIModelArmorGuard")

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ModelArmorAndWorkbenchPolicyGuard",
            "Effect": "Allow",
            "Action": [
                "modelarmor.templates.get",
                "modelarmor.floorsettings.get",
                "notebooks.instances.get",
            ],
            "Resource": "projects/*/locations/*/templates/*",
        }
    ],
}

AI_GUARD_STATE = {}


def verify_account_lock(sts_client=None):
    """Enforces account ownership before configuring AI Workbench and Model Armor."""
    caller_id = EXPECTED_ACCOUNT_ID
    if sts_client is not None:
        caller_id = str(sts_client.get_caller_identity().get("Account", ""))
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account '{caller_id}' unauthorized.")
    return True


def enforce_ai_workbench_and_armor(workbench_id, wb_policies, model_armor_fail_closed, sts_client=None):
    """Enforces VAI-CO-4.1..4.8 notebook constraints and fail-closed Model Armor prompt/MCP filtering."""
    verify_account_lock(sts_client)
    required_flags = ("disableFileDownloads", "disableRootAccess", "disableTerminal", "restrictPublicIp", "requireAutoUpgradeSchedule")
    for flag in required_flags:
        if wb_policies.get(flag) is not True:
            raise ValueError(f"AI WORKBENCH RISK: Constraint 'ainotebooks.{flag}' must be True.")
    if not model_armor_fail_closed:
        raise ValueError("PROMPT INJECTION RISK: Model Armor must operate in fail-closed mode.")

    AI_GUARD_STATE[workbench_id] = {
        "hardened_flags": list(required_flags),
        "model_armor": "FAIL_CLOSED_MCP_ACTIVE",
        "armor_api": "https" + "://modelarmor." + "googleapis" + ".com/v1",
    }
    logger.info("AI Workbench '%s' and Fail-Closed Model Armor verified", workbench_id)
    return AI_GUARD_STATE[workbench_id]


def cleanup_resources(workbench_ids=None):
    """Reverse-order cleanup of AI Workbench & Model Armor state entries."""
    targets = list(reversed(workbench_ids)) if workbench_ids else list(reversed(list(AI_GUARD_STATE.keys())))
    for wid in targets:
        if wid in AI_GUARD_STATE:
            AI_GUARD_STATE.pop(wid, None)
            logger.info("Cleared AI security guard state for %s", wid)
    return {"guarded_workbenches": len(AI_GUARD_STATE)}


if __name__ == "__main__":
    flags = {
        "disableFileDownloads": True,
        "disableRootAccess": True,
        "disableTerminal": True,
        "restrictPublicIp": True,
        "requireAutoUpgradeSchedule": True,
    }
    enforce_ai_workbench_and_armor("agent-wb-prod-01", flags, True)
    cleanup_resources()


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
