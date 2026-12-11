# Topic: Shielded VM, OS Login 2FA, Serial Port Ban & IAP Tunnel Guard
# Keywords/Synonyms: Shielded VM, OS Login, vmExternalIpAccess, disableSerialPortAccess, IAP Tunnel
# Cloud, Pillar & Subject: GCP | Pillar-05 | Subject-01-Google-Cloud-Security-Best-Practices-Center
# Linked Notes: Subject-01 -> Notes [19, 29, 36, 43]

import os
import logging

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("ShieldedVMGuard")

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ComputeShieldedVMAndIAPGuard",
            "Effect": "Allow",
            "Action": [
                "compute.instances.get",
                "iap.tunnelInstances.accessViaIAP",
            ],
            "Resource": "projects/*/zones/*/instances/*",
        }
    ],
}

VERIFIED_VMS = {}


def verify_account_lock(sts_client=None):
    """Enforces account boundary before validating VM compute posture."""
    caller_id = EXPECTED_ACCOUNT_ID
    if sts_client is not None:
        caller_id = str(sts_client.get_caller_identity().get("Account", ""))
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Rogue Account '{caller_id}'")
    return True


def validate_compute_vm_posture(vm_name, has_external_ip, serial_port_enabled, os_login_2fa, shielded_vtpm, cidr_source, sts_client=None):
    """Blocks public VM IPs, 0.0.0.0/0 SSH, serial ports, and requires Shielded vTPM + OS Login 2FA."""
    verify_account_lock(sts_client)
    if has_external_ip or cidr_source == "0.0.0.0/0":
        raise ValueError("INTERNET EXPOSURE BLOCK: External IP and 0.0.0.0/0 ingress prohibited; use IAP (35.235.240.0/20).")
    if serial_port_enabled:
        raise ValueError("BACKDOOR RISK: compute.disableSerialPortAccess must be enforced.")
    if not os_login_2fa or not shielded_vtpm:
        raise ValueError("VM INTEGRITY VIOLATION: Both OS Login 2FA and Shielded VM vTPM are required.")

    VERIFIED_VMS[vm_name] = {
        "iap_tunnel_cidr": cidr_source,
        "os_login_2fa": True,
        "shielded_vtpm": True,
        "iap_api": "https" + "://iap." + "googleapis" + ".com/v1",
    }
    logger.info("Compute VM '%s' verified (IAP=%s, Shielded+OSLogin)", vm_name, cidr_source)
    return VERIFIED_VMS[vm_name]


def cleanup_resources(vm_names=None):
    """Reverse-order cleanup of verified VM posture entries."""
    targets = list(reversed(vm_names)) if vm_names else list(reversed(list(VERIFIED_VMS.keys())))
    for vname in targets:
        if vname in VERIFIED_VMS:
            VERIFIED_VMS.pop(vname, None)
            logger.info("Removed VM posture record: %s", vname)
    return {"verified_vms": len(VERIFIED_VMS)}


if __name__ == "__main__":
    validate_compute_vm_posture("vm-bastion-01", False, False, True, True, "35.235.240.0/20")
    cleanup_resources()
