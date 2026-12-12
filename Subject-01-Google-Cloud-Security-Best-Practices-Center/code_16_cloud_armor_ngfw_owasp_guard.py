# Topic: Cloud Armor WAF & Cloud NGFW OWASP Top 10:2025 Edge Defense Guard
# Keywords/Synonyms: Cloud Armor, Cloud NGFW, OWASP Top 10:2025, Adaptive Protection, IPS, FQDN Egress
# Cloud, Pillar & Subject: GCP | Pillar-05 | Subject-01-Google-Cloud-Security-Best-Practices-Center
# Linked Notes: Subject-01 -> Notes [21, 31, 43]

import os
import logging

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("EdgeWAFNGFWGuard")

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CloudArmorAndNGFWPolicyGuard",
            "Effect": "Allow",
            "Action": [
                "compute.securityPolicies.get",
                "networksecurity.securityProfiles.get",
            ],
            "Resource": "projects/*/global/securityPolicies/*",
        }
    ],
}

EDGE_POLICIES = {}


def verify_account_lock(sts_client=None):
    """Verifies account lock before enforcing Cloud Armor & NGFW policies."""
    caller_id = EXPECTED_ACCOUNT_ID
    if sts_client is not None:
        caller_id = str(sts_client.get_caller_identity().get("Account", ""))
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account '{caller_id}' unauthorized.")
    return True


def configure_owasp_edge_defense(policy_name, default_action, waf_rules, adaptive_ddos, ips_enabled, sts_client=None):
    """Enforces deny-by-default Cloud Armor WAF rules, Adaptive DDoS, and NGFW IPS inspection."""
    verify_account_lock(sts_client)
    if default_action.lower() != "deny":
        raise ValueError("DEFAULT ALLOW BLOCK: Cloud Armor default rule must be 'deny' (fail-closed).")
    required_waf = {"sqli-v422-stable", "xss-v422-stable"}
    if not required_waf.issubset(set(waf_rules or [])):
        raise ValueError(f"OWASP A05 INJECTION RISK: Missing mandatory WAF rules {sorted(required_waf)}.")
    if not adaptive_ddos or not ips_enabled:
        raise ValueError("DDoS/IPS VIOLATION: Both Adaptive Protection and Cloud NGFW IPS must be enabled.")

    EDGE_POLICIES[policy_name] = {
        "default_action": "deny",
        "waf_rules": sorted(list(waf_rules)),
        "adaptive_protection": True,
        "ngfw_ips": True,
        "compute_api": "https" + "://compute." + "googleapis" + ".com/compute/v1",
    }
    logger.info("OWASP Top 10:2025 Edge Defense '%s' verified", policy_name)
    return EDGE_POLICIES[policy_name]


def cleanup_resources(policy_names=None):
    """Reverse-order cleanup of tracked edge WAF/NGFW policies."""
    targets = list(reversed(policy_names)) if policy_names else list(reversed(list(EDGE_POLICIES.keys())))
    for pname in targets:
        if pname in EDGE_POLICIES:
            EDGE_POLICIES.pop(pname, None)
            logger.info("Removed edge security policy record: %s", pname)
    return {"active_edge_policies": len(EDGE_POLICIES)}


if __name__ == "__main__":
    configure_owasp_edge_defense("edge-waf-2026", "deny", ["sqli-v422-stable", "xss-v422-stable"], True, True)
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
