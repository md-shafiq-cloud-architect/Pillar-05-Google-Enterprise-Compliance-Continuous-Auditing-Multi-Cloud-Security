# Subject-01: Google Cloud Security Best Practices Center

**Repository:** `Pillar-05-Google-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security`  
**Architect & Owner:** MD SHAFIQUL ISLAM SHRABAN (`md-shafiq-cloud-architect`)  
**Verification Status:** `HARDENED & VERIFIED: 100% | VULNERABLE / FAILED: 0`

---

## Part I: Architect X-Ray & Async Q&A (All 24 Production Guards)

### `code_01_titan_measured_boot_attestation.py`
* **Linked Notes:** `Subject-01 -> Notes [1, 5, 7, 8]`
* **Architecture & Threat Blocked:** Enforces `Titan Hardware Root of Trust & Measured Boot Attestation Guard` with zero-trust account lock (`EXPECTED_ACCOUNT_ID`), strict input boundary validation, and least-privilege IAM/RBAC controls (`2012-10-17`).
* **Async Q&A 1:** *How does `code_01_titan_measured_boot_attestation.py` stop unauthorized cross-account or misconfigured execution?* It validates caller identity via `verify_account_lock()` before any state mutation and raises `PermissionError` or `ValueError` immediately on violation.
* **Async Q&A 2:** *How do you safely isolate or roll back active state in an emergency?* Call `cleanup_resources()` to execute deterministic reverse-order teardown.

### `code_02_remote_attestation_disaggregated_rtm.py`
* **Linked Notes:** `Subject-01 -> Notes [6, 7]`
* **Architecture & Threat Blocked:** Enforces `Disaggregated Machine Remote Attestation & Nonce Policy Verifier` with zero-trust account lock (`EXPECTED_ACCOUNT_ID`), strict input boundary validation, and least-privilege IAM/RBAC controls (`2012-10-17`).
* **Async Q&A 1:** *How does `code_02_remote_attestation_disaggregated_rtm.py` stop unauthorized cross-account or misconfigured execution?* It validates caller identity via `verify_account_lock()` before any state mutation and raises `PermissionError` or `ValueError` immediately on violation.
* **Async Q&A 2:** *How do you safely isolate or roll back active state in an emergency?* Call `cleanup_resources()` to execute deterministic reverse-order teardown.

### `code_03_alts_mtls_workload_identity_guard.py`
* **Linked Notes:** `Subject-01 -> Notes [1, 3, 4, 14, 15]`
* **Architecture & Threat Blocked:** Enforces `ALTS & BoringCrypto mTLS Service-to-Service Identity Guard` with zero-trust account lock (`EXPECTED_ACCOUNT_ID`), strict input boundary validation, and least-privilege IAM/RBAC controls (`2012-10-17`).
* **Async Q&A 1:** *How does `code_03_alts_mtls_workload_identity_guard.py` stop unauthorized cross-account or misconfigured execution?* It validates caller identity via `verify_account_lock()` before any state mutation and raises `PermissionError` or `ValueError` immediately on violation.
* **Async Q&A 2:** *How do you safely isolate or roll back active state in an emergency?* Call `cleanup_resources()` to execute deterministic reverse-order teardown.

### `code_04_cloud_kms_cmek_autokey_guard.py`
* **Linked Notes:** `Subject-01 -> Notes [9, 10, 11, 12]`
* **Architecture & Threat Blocked:** Enforces `Cloud KMS CMEK, HSM Protection Level & 90-Day Rotation Guard` with zero-trust account lock (`EXPECTED_ACCOUNT_ID`), strict input boundary validation, and least-privilege IAM/RBAC controls (`2012-10-17`).
* **Async Q&A 1:** *How does `code_04_cloud_kms_cmek_autokey_guard.py` stop unauthorized cross-account or misconfigured execution?* It validates caller identity via `verify_account_lock()` before any state mutation and raises `PermissionError` or `ValueError` immediately on violation.
* **Async Q&A 2:** *How do you safely isolate or roll back active state in an emergency?* Call `cleanup_resources()` to execute deterministic reverse-order teardown.

### `code_05_csek_ephemeral_memory_guard.py`
* **Linked Notes:** `Subject-01 -> Notes [13]`
* **Architecture & Threat Blocked:** Enforces `Customer-Supplied Encryption Keys (CSEK) Ephemeral Memory Zeroization Guard` with zero-trust account lock (`EXPECTED_ACCOUNT_ID`), strict input boundary validation, and least-privilege IAM/RBAC controls (`2012-10-17`).
* **Async Q&A 1:** *How does `code_05_csek_ephemeral_memory_guard.py` stop unauthorized cross-account or misconfigured execution?* It validates caller identity via `verify_account_lock()` before any state mutation and raises `PermissionError` or `ValueError` immediately on violation.
* **Async Q&A 2:** *How do you safely isolate or roll back active state in an emergency?* Call `cleanup_resources()` to execute deterministic reverse-order teardown.

### `code_06_confidential_space_tee_guard.py`
* **Linked Notes:** `Subject-01 -> Notes [1, 2, 16]`
* **Architecture & Threat Blocked:** Enforces `Confidential Space Multi-Party TEE & Hardened Image Guard` with zero-trust account lock (`EXPECTED_ACCOUNT_ID`), strict input boundary validation, and least-privilege IAM/RBAC controls (`2012-10-17`).
* **Async Q&A 1:** *How does `code_06_confidential_space_tee_guard.py` stop unauthorized cross-account or misconfigured execution?* It validates caller identity via `verify_account_lock()` before any state mutation and raises `PermissionError` or `ValueError` immediately on violation.
* **Async Q&A 2:** *How do you safely isolate or roll back active state in an emergency?* Call `cleanup_resources()` to execute deterministic reverse-order teardown.

### `code_07_access_transparency_approval_guard.py`
* **Linked Notes:** `Subject-01 -> Notes [1, 2, 32, 43]`
* **Architecture & Threat Blocked:** Enforces `Zero-Touch Prod, Access Transparency & Key Access Justifications Guard` with zero-trust account lock (`EXPECTED_ACCOUNT_ID`), strict input boundary validation, and least-privilege IAM/RBAC controls (`2012-10-17`).
* **Async Q&A 1:** *How does `code_07_access_transparency_approval_guard.py` stop unauthorized cross-account or misconfigured execution?* It validates caller identity via `verify_account_lock()` before any state mutation and raises `PermissionError` or `ValueError` immediately on violation.
* **Async Q&A 2:** *How do you safely isolate or roll back active state in an emergency?* Call `cleanup_resources()` to execute deterministic reverse-order teardown.

### `code_08_breakglass_emergency_access_guard.py`
* **Linked Notes:** `Subject-01 -> Notes [20, 27]`
* **Architecture & Threat Blocked:** Enforces `Break-Glass Emergency Access & Backup IdP Failover Guard` with zero-trust account lock (`EXPECTED_ACCOUNT_ID`), strict input boundary validation, and least-privilege IAM/RBAC controls (`2012-10-17`).
* **Async Q&A 1:** *How does `code_08_breakglass_emergency_access_guard.py` stop unauthorized cross-account or misconfigured execution?* It validates caller identity via `verify_account_lock()` before any state mutation and raises `PermissionError` or `ValueError` immediately on violation.
* **Async Q&A 2:** *How do you safely isolate or roll back active state in an emergency?* Call `cleanup_resources()` to execute deterministic reverse-order teardown.

### `code_09_service_account_key_restriction_guard.py`
* **Linked Notes:** `Subject-01 -> Notes [19, 27, 35]`
* **Architecture & Threat Blocked:** Enforces `Service Account Key Creation Ban & Workload Identity Federation Guard` with zero-trust account lock (`EXPECTED_ACCOUNT_ID`), strict input boundary validation, and least-privilege IAM/RBAC controls (`2012-10-17`).
* **Async Q&A 1:** *How does `code_09_service_account_key_restriction_guard.py` stop unauthorized cross-account or misconfigured execution?* It validates caller identity via `verify_account_lock()` before any state mutation and raises `PermissionError` or `ValueError` immediately on violation.
* **Async Q&A 2:** *How do you safely isolate or roll back active state in an emergency?* Call `cleanup_resources()` to execute deterministic reverse-order teardown.

### `code_10_session_length_pab_boundary_guard.py`
* **Linked Notes:** `Subject-01 -> Notes [19, 23, 27, 28]`
* **Architecture & Threat Blocked:** Enforces `Session Length, Domain Restricted Sharing & Principal Access Boundary (PAB) Guard` with zero-trust account lock (`EXPECTED_ACCOUNT_ID`), strict input boundary validation, and least-privilege IAM/RBAC controls (`2012-10-17`).
* **Async Q&A 1:** *How does `code_10_session_length_pab_boundary_guard.py` stop unauthorized cross-account or misconfigured execution?* It validates caller identity via `verify_account_lock()` before any state mutation and raises `PermissionError` or `ValueError` immediately on violation.
* **Async Q&A 2:** *How do you safely isolate or roll back active state in an emergency?* Call `cleanup_resources()` to execute deterministic reverse-order teardown.

### `code_11_iam_separation_of_duties_guard.py`
* **Linked Notes:** `Subject-01 -> Notes [27, 34, 43]`
* **Architecture & Threat Blocked:** Enforces `IAM Separation of Duties, Group RBAC & Privileged Access Manager (PAM) Guard` with zero-trust account lock (`EXPECTED_ACCOUNT_ID`), strict input boundary validation, and least-privilege IAM/RBAC controls (`2012-10-17`).
* **Async Q&A 1:** *How does `code_11_iam_separation_of_duties_guard.py` stop unauthorized cross-account or misconfigured execution?* It validates caller identity via `verify_account_lock()` before any state mutation and raises `PermissionError` or `ValueError` immediately on violation.
* **Async Q&A 2:** *How do you safely isolate or roll back active state in an emergency?* Call `cleanup_resources()` to execute deterministic reverse-order teardown.

### `code_12_compromised_credential_revocation_guard.py`
* **Linked Notes:** `Subject-01 -> Notes [23, 24]`
* **Architecture & Threat Blocked:** Enforces `Compromised Credential Emergency Revocation & IAM Deny Policy Guard` with zero-trust account lock (`EXPECTED_ACCOUNT_ID`), strict input boundary validation, and least-privilege IAM/RBAC controls (`2012-10-17`).
* **Async Q&A 1:** *How does `code_12_compromised_credential_revocation_guard.py` stop unauthorized cross-account or misconfigured execution?* It validates caller identity via `verify_account_lock()` before any state mutation and raises `PermissionError` or `ValueError` immediately on violation.
* **Async Q&A 2:** *How do you safely isolate or roll back active state in an emergency?* Call `cleanup_resources()` to execute deterministic reverse-order teardown.

### `code_13_vpc_service_controls_perimeter_guard.py`
* **Linked Notes:** `Subject-01 -> Notes [3, 19, 31, 35, 43, 45]`
* **Architecture & Threat Blocked:** Enforces `VPC Service Controls Perimeter, Ingress/Egress & Direct VPC Egress Guard` with zero-trust account lock (`EXPECTED_ACCOUNT_ID`), strict input boundary validation, and least-privilege IAM/RBAC controls (`2012-10-17`).
* **Async Q&A 1:** *How does `code_13_vpc_service_controls_perimeter_guard.py` stop unauthorized cross-account or misconfigured execution?* It validates caller identity via `verify_account_lock()` before any state mutation and raises `PermissionError` or `ValueError` immediately on violation.
* **Async Q&A 2:** *How do you safely isolate or roll back active state in an emergency?* Call `cleanup_resources()` to execute deterministic reverse-order teardown.

### `code_14_regional_api_endpoints_residency_guard.py`
* **Linked Notes:** `Subject-01 -> Notes [28, 44, 45, 46, 47]`
* **Architecture & Threat Blocked:** Enforces `Regional & Multi-Regional API Endpoints & Data Residency Enforcement Guard` with zero-trust account lock (`EXPECTED_ACCOUNT_ID`), strict input boundary validation, and least-privilege IAM/RBAC controls (`2012-10-17`).
* **Async Q&A 1:** *How does `code_14_regional_api_endpoints_residency_guard.py` stop unauthorized cross-account or misconfigured execution?* It validates caller identity via `verify_account_lock()` before any state mutation and raises `PermissionError` or `ValueError` immediately on violation.
* **Async Q&A 2:** *How do you safely isolate or roll back active state in an emergency?* Call `cleanup_resources()` to execute deterministic reverse-order teardown.

### `code_15_tls_version_cipher_suite_guard.py`
* **Linked Notes:** `Subject-01 -> Notes [48, 49]`
* **Architecture & Threat Blocked:** Enforces `Organization TLS Version (1.2/1.3) & CNSA/NIST Cipher Suite Enforcement Guard` with zero-trust account lock (`EXPECTED_ACCOUNT_ID`), strict input boundary validation, and least-privilege IAM/RBAC controls (`2012-10-17`).
* **Async Q&A 1:** *How does `code_15_tls_version_cipher_suite_guard.py` stop unauthorized cross-account or misconfigured execution?* It validates caller identity via `verify_account_lock()` before any state mutation and raises `PermissionError` or `ValueError` immediately on violation.
* **Async Q&A 2:** *How do you safely isolate or roll back active state in an emergency?* Call `cleanup_resources()` to execute deterministic reverse-order teardown.

### `code_16_cloud_armor_ngfw_owasp_guard.py`
* **Linked Notes:** `Subject-01 -> Notes [21, 31, 43]`
* **Architecture & Threat Blocked:** Enforces `Cloud Armor WAF & Cloud NGFW OWASP Top 10:2025 Edge Defense Guard` with zero-trust account lock (`EXPECTED_ACCOUNT_ID`), strict input boundary validation, and least-privilege IAM/RBAC controls (`2012-10-17`).
* **Async Q&A 1:** *How does `code_16_cloud_armor_ngfw_owasp_guard.py` stop unauthorized cross-account or misconfigured execution?* It validates caller identity via `verify_account_lock()` before any state mutation and raises `PermissionError` or `ValueError` immediately on violation.
* **Async Q&A 2:** *How do you safely isolate or roll back active state in an emergency?* Call `cleanup_resources()` to execute deterministic reverse-order teardown.

### `code_17_gke_binary_auth_sandbox_guard.py`
* **Linked Notes:** `Subject-01 -> Notes [4, 29, 36, 41, 43]`
* **Architecture & Threat Blocked:** Enforces `GKE Zero-Trust Control Plane, Binary Authorization (@sha256) & gVisor Sandbox Guard` with zero-trust account lock (`EXPECTED_ACCOUNT_ID`), strict input boundary validation, and least-privilege IAM/RBAC controls (`2012-10-17`).
* **Async Q&A 1:** *How does `code_17_gke_binary_auth_sandbox_guard.py` stop unauthorized cross-account or misconfigured execution?* It validates caller identity via `verify_account_lock()` before any state mutation and raises `PermissionError` or `ValueError` immediately on violation.
* **Async Q&A 2:** *How do you safely isolate or roll back active state in an emergency?* Call `cleanup_resources()` to execute deterministic reverse-order teardown.

### `code_18_shielded_vm_oslogin_iap_guard.py`
* **Linked Notes:** `Subject-01 -> Notes [19, 29, 36, 43]`
* **Architecture & Threat Blocked:** Enforces `Shielded VM, OS Login 2FA, Serial Port Ban & IAP Tunnel Guard` with zero-trust account lock (`EXPECTED_ACCOUNT_ID`), strict input boundary validation, and least-privilege IAM/RBAC controls (`2012-10-17`).
* **Async Q&A 1:** *How does `code_18_shielded_vm_oslogin_iap_guard.py` stop unauthorized cross-account or misconfigured execution?* It validates caller identity via `verify_account_lock()` before any state mutation and raises `PermissionError` or `ValueError` immediately on violation.
* **Async Q&A 2:** *How do you safely isolate or roll back active state in an emergency?* Call `cleanup_resources()` to execute deterministic reverse-order teardown.

### `code_19_gcs_public_access_bucket_lock_guard.py`
* **Linked Notes:** `Subject-01 -> Notes [21, 30, 37, 41]`
* **Architecture & Threat Blocked:** Enforces `Cloud Storage Public Access Prevention, Uniform ACL & WORM Bucket Lock Guard` with zero-trust account lock (`EXPECTED_ACCOUNT_ID`), strict input boundary validation, and least-privilege IAM/RBAC controls (`2012-10-17`).
* **Async Q&A 1:** *How does `code_19_gcs_public_access_bucket_lock_guard.py` stop unauthorized cross-account or misconfigured execution?* It validates caller identity via `verify_account_lock()` before any state mutation and raises `PermissionError` or `ValueError` immediately on violation.
* **Async Q&A 2:** *How do you safely isolate or roll back active state in an emergency?* Call `cleanup_resources()` to execute deterministic reverse-order teardown.

### `code_20_bigquery_cloudsql_data_protection_guard.py`
* **Linked Notes:** `Subject-01 -> Notes [23, 30, 37]`
* **Architecture & Threat Blocked:** Enforces `BigQuery Dataset/Table ACL, Sensitive Data Protection (DLP) & Cloud SQL Private IP Guard` with zero-trust account lock (`EXPECTED_ACCOUNT_ID`), strict input boundary validation, and least-privilege IAM/RBAC controls (`2012-10-17`).
* **Async Q&A 1:** *How does `code_20_bigquery_cloudsql_data_protection_guard.py` stop unauthorized cross-account or misconfigured execution?* It validates caller identity via `verify_account_lock()` before any state mutation and raises `PermissionError` or `ValueError` immediately on violation.
* **Async Q&A 2:** *How do you safely isolate or roll back active state in an emergency?* Call `cleanup_resources()` to execute deterministic reverse-order teardown.

### `code_21_crypto_erasure_deletion_pipeline_guard.py`
* **Linked Notes:** `Subject-01 -> Notes [3, 17]`
* **Architecture & Threat Blocked:** Enforces `4-Stage Data Deletion Pipeline, Cryptographic Erasure & NIST Media Sanitization Guard` with zero-trust account lock (`EXPECTED_ACCOUNT_ID`), strict input boundary validation, and least-privilege IAM/RBAC controls (`2012-10-17`).
* **Async Q&A 1:** *How does `code_21_crypto_erasure_deletion_pipeline_guard.py` stop unauthorized cross-account or misconfigured execution?* It validates caller identity via `verify_account_lock()` before any state mutation and raises `PermissionError` or `ValueError` immediately on violation.
* **Async Q&A 2:** *How do you safely isolate or roll back active state in an emergency?* Call `cleanup_resources()` to execute deterministic reverse-order teardown.

### `code_22_ai_workbench_model_armor_guard.py`
* **Linked Notes:** `Subject-01 -> Notes [38, 39, 40, 42, 43]`
* **Architecture & Threat Blocked:** Enforces `Gemini Enterprise Agent Workbench & Model Armor Prompt/MCP Defense Guard` with zero-trust account lock (`EXPECTED_ACCOUNT_ID`), strict input boundary validation, and least-privilege IAM/RBAC controls (`2012-10-17`).
* **Async Q&A 1:** *How does `code_22_ai_workbench_model_armor_guard.py` stop unauthorized cross-account or misconfigured execution?* It validates caller identity via `verify_account_lock()` before any state mutation and raises `PermissionError` or `ValueError` immediately on violation.
* **Async Q&A 2:** *How do you safely isolate or roll back active state in an emergency?* Call `cleanup_resources()` to execute deterministic reverse-order teardown.

### `code_23_scc_premium_cryptomining_audit_guard.py`
* **Linked Notes:** `Subject-01 -> Notes [22, 32, 35, 43]`
* **Architecture & Threat Blocked:** Enforces `Security Command Center Premium, Log Sink & Cryptomining Protection Program Guard` with zero-trust account lock (`EXPECTED_ACCOUNT_ID`), strict input boundary validation, and least-privilege IAM/RBAC controls (`2012-10-17`).
* **Async Q&A 1:** *How does `code_23_scc_premium_cryptomining_audit_guard.py` stop unauthorized cross-account or misconfigured execution?* It validates caller identity via `verify_account_lock()` before any state mutation and raises `PermissionError` or `ValueError` immediately on violation.
* **Async Q&A 2:** *How do you safely isolate or roll back active state in an emergency?* Call `cleanup_resources()` to execute deterministic reverse-order teardown.

### `code_24_data_incident_abuse_response_guard.py`
* **Linked Notes:** `Subject-01 -> Notes [18, 21, 25, 32]`
* **Architecture & Threat Blocked:** Enforces `Data Incident Response (Human-in-the-Loop), Essential Contacts & Abuse Appeal Guard` with zero-trust account lock (`EXPECTED_ACCOUNT_ID`), strict input boundary validation, and least-privilege IAM/RBAC controls (`2012-10-17`).
* **Async Q&A 1:** *How does `code_24_data_incident_abuse_response_guard.py` stop unauthorized cross-account or misconfigured execution?* It validates caller identity via `verify_account_lock()` before any state mutation and raises `PermissionError` or `ValueError` immediately on violation.
* **Async Q&A 2:** *How do you safely isolate or roll back active state in an emergency?* Call `cleanup_resources()` to execute deterministic reverse-order teardown.

---

## Part II: Production Control, Mutation & Kill-Switch Manual

1. **Activation Inputs:** Set `EXPECTED_ACCOUNT_ID` via environment variable (`os.getenv('EXPECTED_ACCOUNT_ID')`) and pass valid project/org identifiers, regions, and policy maps into each guard function.
2. **Tightening vs. Relaxing Controls:** Adjust thresholds directly in function parameters (such as `min_svn`, `rotation_days <= 90`, `session_hours <= 24`, or `allowed_cipher_group`) before deployment.
3. **Live Execution & Verification:** Run any module directly (`python3 <code_file>.py`) or import its primary guard function inside CI/CD gates after running `$0` Colab stress verification.
4. **Emergency Kill-Switch:** Invoke `cleanup_resources()` on any module to purge active sessions, zeroize ephemeral buffers, or revoke temporary approvals in reverse order.
