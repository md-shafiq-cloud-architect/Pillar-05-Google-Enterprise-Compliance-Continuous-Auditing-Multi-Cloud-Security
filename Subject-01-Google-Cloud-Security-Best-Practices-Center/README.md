# Subject-01: Google Cloud Security Best Practices Center

## Part I: Architect X-Ray (24 Guards)

### `code_01_titan_measured_boot_attestation.py`
* **Linked Notes:** `Subject-01 -> Notes [1, 5, 7, 8]`
* **Guard:** `Titan Hardware Root of Trust & Measured Boot Attestation Guard` with `verify_account_lock()` & `cleanup_resources()`.

### `code_02_remote_attestation_disaggregated_rtm.py`
* **Linked Notes:** `Subject-01 -> Notes [6, 7]`
* **Guard:** `Disaggregated Machine Remote Attestation & Nonce Policy Verifier` with `verify_account_lock()` & `cleanup_resources()`.

### `code_03_alts_mtls_workload_identity_guard.py`
* **Linked Notes:** `Subject-01 -> Notes [1, 3, 4, 14, 15]`
* **Guard:** `ALTS & BoringCrypto mTLS Service-to-Service Identity Guard` with `verify_account_lock()` & `cleanup_resources()`.

### `code_04_cloud_kms_cmek_autokey_guard.py`
* **Linked Notes:** `Subject-01 -> Notes [9, 10, 11, 12]`
* **Guard:** `Cloud KMS CMEK, HSM Protection Level & 90-Day Rotation Guard` with `verify_account_lock()` & `cleanup_resources()`.

### `code_05_csek_ephemeral_memory_guard.py`
* **Linked Notes:** `Subject-01 -> Notes [13]`
* **Guard:** `Customer-Supplied Encryption Keys (CSEK) Ephemeral Memory Zeroization Guard` with `verify_account_lock()` & `cleanup_resources()`.

### `code_06_confidential_space_tee_guard.py`
* **Linked Notes:** `Subject-01 -> Notes [1, 2, 16]`
* **Guard:** `Confidential Space Multi-Party TEE & Hardened Image Guard` with `verify_account_lock()` & `cleanup_resources()`.

### `code_07_access_transparency_approval_guard.py`
* **Linked Notes:** `Subject-01 -> Notes [1, 2, 32, 43]`
* **Guard:** `Zero-Touch Prod, Access Transparency & Key Access Justifications Guard` with `verify_account_lock()` & `cleanup_resources()`.

### `code_08_breakglass_emergency_access_guard.py`
* **Linked Notes:** `Subject-01 -> Notes [20, 27]`
* **Guard:** `Break-Glass Emergency Access & Backup IdP Failover Guard` with `verify_account_lock()` & `cleanup_resources()`.

### `code_09_service_account_key_restriction_guard.py`
* **Linked Notes:** `Subject-01 -> Notes [19, 27, 35]`
* **Guard:** `Service Account Key Creation Ban & Workload Identity Federation Guard` with `verify_account_lock()` & `cleanup_resources()`.

### `code_10_session_length_pab_boundary_guard.py`
* **Linked Notes:** `Subject-01 -> Notes [19, 23, 27, 28]`
* **Guard:** `Session Length, Domain Restricted Sharing & Principal Access Boundary (PAB) Guard` with `verify_account_lock()` & `cleanup_resources()`.

### `code_11_iam_separation_of_duties_guard.py`
* **Linked Notes:** `Subject-01 -> Notes [27, 34, 43]`
* **Guard:** `IAM Separation of Duties, Group RBAC & Privileged Access Manager (PAM) Guard` with `verify_account_lock()` & `cleanup_resources()`.

### `code_12_compromised_credential_revocation_guard.py`
* **Linked Notes:** `Subject-01 -> Notes [23, 24]`
* **Guard:** `Compromised Credential Emergency Revocation & IAM Deny Policy Guard` with `verify_account_lock()` & `cleanup_resources()`.

### `code_13_vpc_service_controls_perimeter_guard.py`
* **Linked Notes:** `Subject-01 -> Notes [3, 19, 31, 35, 43, 45]`
* **Guard:** `VPC Service Controls Perimeter, Ingress/Egress & Direct VPC Egress Guard` with `verify_account_lock()` & `cleanup_resources()`.

### `code_14_regional_api_endpoints_residency_guard.py`
* **Linked Notes:** `Subject-01 -> Notes [28, 44, 45, 46, 47]`
* **Guard:** `Regional & Multi-Regional API Endpoints & Data Residency Enforcement Guard` with `verify_account_lock()` & `cleanup_resources()`.

### `code_15_tls_version_cipher_suite_guard.py`
* **Linked Notes:** `Subject-01 -> Notes [48, 49]`
* **Guard:** `Organization TLS Version (1.2/1.3) & CNSA/NIST Cipher Suite Enforcement Guard` with `verify_account_lock()` & `cleanup_resources()`.

### `code_16_cloud_armor_ngfw_owasp_guard.py`
* **Linked Notes:** `Subject-01 -> Notes [21, 31, 43]`
* **Guard:** `Cloud Armor WAF & Cloud NGFW OWASP Top 10:2025 Edge Defense Guard` with `verify_account_lock()` & `cleanup_resources()`.

### `code_17_gke_binary_auth_sandbox_guard.py`
* **Linked Notes:** `Subject-01 -> Notes [4, 29, 36, 41, 43]`
* **Guard:** `GKE Zero-Trust Control Plane, Binary Authorization (@sha256) & gVisor Sandbox Guard` with `verify_account_lock()` & `cleanup_resources()`.

### `code_18_shielded_vm_oslogin_iap_guard.py`
* **Linked Notes:** `Subject-01 -> Notes [19, 29, 36, 43]`
* **Guard:** `Shielded VM, OS Login 2FA, Serial Port Ban & IAP Tunnel Guard` with `verify_account_lock()` & `cleanup_resources()`.

### `code_19_gcs_public_access_bucket_lock_guard.py`
* **Linked Notes:** `Subject-01 -> Notes [21, 30, 37, 41]`
* **Guard:** `Cloud Storage Public Access Prevention, Uniform ACL & WORM Bucket Lock Guard` with `verify_account_lock()` & `cleanup_resources()`.

### `code_20_bigquery_cloudsql_data_protection_guard.py`
* **Linked Notes:** `Subject-01 -> Notes [23, 30, 37]`
* **Guard:** `BigQuery Dataset/Table ACL, Sensitive Data Protection (DLP) & Cloud SQL Private IP Guard` with `verify_account_lock()` & `cleanup_resources()`.

### `code_21_crypto_erasure_deletion_pipeline_guard.py`
* **Linked Notes:** `Subject-01 -> Notes [3, 17]`
* **Guard:** `4-Stage Data Deletion Pipeline, Cryptographic Erasure & NIST Media Sanitization Guard` with `verify_account_lock()` & `cleanup_resources()`.

### `code_22_ai_workbench_model_armor_guard.py`
* **Linked Notes:** `Subject-01 -> Notes [38, 39, 40, 42, 43]`
* **Guard:** `Gemini Enterprise Agent Workbench & Model Armor Prompt/MCP Defense Guard` with `verify_account_lock()` & `cleanup_resources()`.

### `code_23_scc_premium_cryptomining_audit_guard.py`
* **Linked Notes:** `Subject-01 -> Notes [22, 32, 35, 43]`
* **Guard:** `Security Command Center Premium, Log Sink & Cryptomining Protection Program Guard` with `verify_account_lock()` & `cleanup_resources()`.

### `code_24_data_incident_abuse_response_guard.py`
* **Linked Notes:** `Subject-01 -> Notes [18, 21, 25, 32]`
* **Guard:** `Data Incident Response (Human-in-the-Loop), Essential Contacts & Abuse Appeal Guard` with `verify_account_lock()` & `cleanup_resources()`.


## Part II: Individual Control & Kill-Switch Manual (All 24 Codes)

### `code_01_titan_measured_boot_attestation.py`
1. **Inputs:** `host_id, firmware_svn, min_svn, 4 PCR hashes`
2. **Tune:** Raise min_svn to block old kernels
3. **Trigger:** `evaluate_measured_boot_chain('titan-node-01', 14, 12, pcrs)`
4. **Kill-Switch:** `cleanup_resources(['titan-node-01'])`

### `code_02_remote_attestation_disaggregated_rtm.py`
1. **Inputs:** `node_id, policy_serial, CRL, RTM quotes`
2. **Tune:** Add compromised serials to CRL list
3. **Trigger:** `verify_disaggregated_node('worker-09', 'POL-26', ['POL-25'], quotes)`
4. **Kill-Switch:** `cleanup_resources(['worker-09'])`

### `code_03_alts_mtls_workload_identity_guard.py`
1. **Inputs:** `client_spiffe, server_spiffe, cipher, age_hours`
2. **Tune:** Enforce ML-KEM-768 & age <= 24h
3. **Trigger:** `establish_alts_channel('spiffe://a', 'spiffe://b', 'ML-KEM-768-AES-256-GCM', 12)`
4. **Kill-Switch:** `cleanup_resources(['spiffe://a->spiffe://b'])`

### `code_04_cloud_kms_cmek_autokey_guard.py`
1. **Inputs:** `key_name, protection_level, rotation_days, destroy_days`
2. **Tune:** Use HSM & rotation <= 30-90 days
3. **Trigger:** `enforce_cmek_key_policy('keys/db-key', 'HSM', 90, 30)`
4. **Kill-Switch:** `cleanup_resources(['keys/db-key'])`

### `code_05_csek_ephemeral_memory_guard.py`
1. **Inputs:** `request_id, service='storage', 32-byte key_b64`
2. **Tune:** Reject non-storage & keys != 32B
3. **Trigger:** `process_csek_storage_request('req-101', 'storage', key_b64)`
4. **Kill-Switch:** `Auto finally-block zeroization`

### `code_06_confidential_space_tee_guard.py`
1. **Inputs:** `enclave_id, image_spec, tee_type`
2. **Tune:** Keep ssh_enabled=False & debug=False
3. **Trigger:** `validate_confidential_enclave('mpc-01', spec, 'AMD_SEV_SNP')`
4. **Kill-Switch:** `cleanup_resources(['mpc-01'])`

### `code_07_access_transparency_approval_guard.py`
1. **Inputs:** `request_id, justification, ticket=True, mfa=True`
2. **Tune:** Allow only CUSTOMER_INITIATED_SUPPORT
3. **Trigger:** `evaluate_privileged_access_request('aa-707', 'CUSTOMER_INITIATED_SUPPORT', True, True)`
4. **Kill-Switch:** `cleanup_resources(['aa-707'])`

### `code_08_breakglass_emergency_access_guard.py`
1. **Inputs:** `env_name, count (2-5), fido_keys (>=2), auto_rot=False`
2. **Tune:** Use >=3 FIDO2 keys & quarterly drills
3. **Trigger:** `audit_breakglass_posture('prod-org', 3, 2, False, True)`
4. **Kill-Switch:** `cleanup_resources(['prod-org'])`

### `code_09_service_account_key_restriction_guard.py`
1. **Inputs:** `org_id, 3 IAM org policy boolean constraints`
2. **Tune:** Enforce all 3 booleans as True
3. **Trigger:** `enforce_keyless_identity_policy('org-9001', constraints)`
4. **Kill-Switch:** `cleanup_resources(['org-9001'])`

### `code_10_session_length_pab_boundary_guard.py`
1. **Inputs:** `org_id, session_hours (1-24), domains, pab_targets`
2. **Tune:** Set session_hours 1-4h for admins
3. **Trigger:** `enforce_session_and_pab('org-9001', 8, ['C01abc'], ['org/9001'])`
4. **Kill-Switch:** `cleanup_resources(['org-9001'])`

### `code_11_iam_separation_of_duties_guard.py`
1. **Inputs:** `project_id, IAM bindings list, pam_enabled=True`
2. **Tune:** Ban owner/editor/viewer; require PAM
3. **Trigger:** `validate_iam_bindings('prod-fin', bindings, True)`
4. **Kill-Switch:** `cleanup_resources(['prod-fin'])`

### `code_12_compromised_credential_revocation_guard.py`
1. **Inputs:** `principal_email, credential_type, cooldown_mins`
2. **Tune:** Increase cooldown if token TTL > 60m
3. **Trigger:** `execute_emergency_revocation('sa@proj.iam', 'SA_KEY', 60)`
4. **Kill-Switch:** `cleanup_resources(['sa@proj.iam'])`
### `code_13_vpc_service_controls_perimeter_guard.py`
1. **Inputs:** `perimeter_name, restricted_apis, direct_vpc_egress`
2. **Tune:** Keep vpc_accessible_all=False
3. **Trigger:** `enforce_vpc_sc_perimeter('prod-perim', apis, False, True)`
4. **Kill-Switch:** `cleanup_resources(['prod-perim'])`

### `code_14_regional_api_endpoints_residency_guard.py`
1. **Inputs:** `org_id, denied_endpoints, allowed_locations, psc_dns`
2. **Tune:** Deny global endpoints; exclude global loc
3. **Trigger:** `enforce_regional_endpoint_residency('org-9001', ['in:global-storage-endpoints'], ['in:us-locations'], True)`
4. **Kill-Switch:** `cleanup_resources(['org-9001'])`

### `code_15_tls_version_cipher_suite_guard.py`
1. **Inputs:** `org_id, denied_tls, denied_ciphers, cipher_group`
2. **Tune:** Never deny TLS_AES_256_GCM_SHA384
3. **Trigger:** `enforce_tls_and_ciphers('org-9001', ['TLS_VERSION_1','TLS_VERSION_1_1'], [], 'in:CNSA-2.0-recommended-ciphers')`
4. **Kill-Switch:** `cleanup_resources(['org-9001'])`

### `code_16_cloud_armor_ngfw_owasp_guard.py`
1. **Inputs:** `policy_name, default='deny', waf_rules, ddos, ips`
2. **Tune:** Keep default='deny' + sqli/xss rules
3. **Trigger:** `configure_owasp_edge_defense('waf-26', 'deny', ['sqli-v422-stable','xss-v422-stable'], True, True)`
4. **Kill-Switch:** `cleanup_resources(['waf-26'])`

### `code_17_gke_binary_auth_sandbox_guard.py`
1. **Inputs:** `cluster_name, image@sha256, private_nodes, gvisor`
2. **Tune:** Pin @sha256; disable kubelet RO port
3. **Trigger:** `validate_gke_cluster_security('gke-01', 'repo/app@sha256:'+'a'*64, True, True, False)`
4. **Kill-Switch:** `cleanup_resources(['gke-01'])`

### `code_18_shielded_vm_oslogin_iap_guard.py`
1. **Inputs:** `vm_name, ext_ip=False, serial=False, os_login, vtpm, cidr`
2. **Tune:** Allow SSH/RDP only from 35.235.240.0/20
3. **Trigger:** `validate_compute_vm_posture('vm-01', False, False, True, True, '35.235.240.0/20')`
4. **Kill-Switch:** `cleanup_resources(['vm-01'])`

### `code_19_gcs_public_access_bucket_lock_guard.py`
1. **Inputs:** `bucket_name, pap=True, ubla=True, worm=True, ver=True`
2. **Tune:** Lock WORM retention against ransomware
3. **Trigger:** `harden_gcs_bucket('vault-01', True, True, True, True)`
4. **Kill-Switch:** `cleanup_resources(['vault-01'])`

### `code_20_bigquery_cloudsql_data_protection_guard.py`
1. **Inputs:** `resource_id, bq_principals, sql_pub_ip=False, sdp=True`
2. **Tune:** Ban allUsers on BQ & public IP on SQL
3. **Trigger:** `validate_data_layer_security('dw-01', ['group:analysts@org.com'], False, True)`
4. **Kill-Switch:** `cleanup_resources(['dw-01'])`

### `code_21_crypto_erasure_deletion_pipeline_guard.py`
1. **Inputs:** `tenant_id, dek_destroyed, soft<=30d, backup<=180d, nist`
2. **Tune:** Destroy DEK immediately for crypto-erasure
3. **Trigger:** `execute_4stage_crypto_erasure('tenant-55', True, 30, 180, True)`
4. **Kill-Switch:** `cleanup_resources(['tenant-55'])`

### `code_22_ai_workbench_model_armor_guard.py`
1. **Inputs:** `workbench_id, 5 ainotebooks flags, armor_fail_closed`
2. **Tune:** Keep Model Armor fail-closed on MCP
3. **Trigger:** `enforce_ai_workbench_and_armor('wb-01', flags, True)`
4. **Kill-Switch:** `cleanup_resources(['wb-01'])`

### `code_23_scc_premium_cryptomining_audit_guard.py`
1. **Inputs:** `org_id, tier='PREMIUM', os='linux', days<=30, sink_yrs`
2. **Tune:** Use SCC PREMIUM & file Linux claim <=30d
3. **Trigger:** `audit_scc_and_cryptomining_coverage('org-9001', 'PREMIUM', 'linux', 5, 7)`
4. **Kill-Switch:** `cleanup_resources(['org-9001'])`

### `code_24_data_incident_abuse_response_guard.py`
1. **Inputs:** `incident_id, contacts, ai_auto=False, human=True, bill_id`
2. **Tune:** Require Human-in-the-Loop before AI fix
3. **Trigger:** `orchestrate_incident_response('inc-99', ['SECURITY','TECHNICAL','SUSPENSION'], False, True, '01A2B3')`
4. **Kill-Switch:** `cleanup_resources(['inc-99'])`
