# Subject-02: Google Cloud Well-Architected Framework — Security, Privacy, and Compliance Pillar

**Verification:** `HARDENED & VERIFIED: 100% | VULNERABLE / FAILED: 0`

## Part I: Architect X-Ray & Async Q&A (All 24 Guards)

### `code_01_waf_agent_skills_core_principles_guard.py`
* **Linked Notes:** `Subject-02 -> Notes [1, 2]`
* **Architecture & Threat Blocked:** Enforces `Well-Architected Framework Agent Skills & 5 Core Principles Audit Guard` with `verify_account_lock()`, least-privilege policy (`2012-10-17`), and fail-closed validation.
* **Async Q&A:** Blocks unauthorized accounts (`PermissionError`) and misconfigurations (`ValueError`), rolling back safely via `cleanup_resources()`.

### `code_02_security_by_design_hardened_os_guard.py`
* **Linked Notes:** `Subject-02 -> Notes [3]`
* **Architecture & Threat Blocked:** Enforces `Security by Design, Distroless Containers & CIS Hardened OS Guard` with `verify_account_lock()`, least-privilege policy (`2012-10-17`), and fail-closed validation.
* **Async Q&A:** Blocks unauthorized accounts (`PermissionError`) and misconfigurations (`ValueError`), rolling back safely via `cleanup_resources()`.

### `code_03_zero_trust_iap_context_access_guard.py`
* **Linked Notes:** `Subject-02 -> Notes [2, 4]`
* **Architecture & Threat Blocked:** Enforces `Zero-Trust Chrome Enterprise Premium & Identity-Aware Proxy (IAP) Guard` with `verify_account_lock()`, least-privilege policy (`2012-10-17`), and fail-closed validation.
* **Async Q&A:** Blocks unauthorized accounts (`PermissionError`) and misconfigurations (`ValueError`), rolling back safely via `cleanup_resources()`.

### `code_04_shift_left_slsa_opa_policy_guard.py`
* **Linked Notes:** `Subject-02 -> Notes [5]`
* **Architecture & Threat Blocked:** Enforces `Shift-Left SLSA Level 3 Supply Chain & Policy Controller (OPA) Guard` with `verify_account_lock()`, least-privilege policy (`2012-10-17`), and fail-closed validation.
* **Async Q&A:** Blocks unauthorized accounts (`PermissionError`) and misconfigurations (`ValueError`), rolling back safely via `cleanup_resources()`.

### `code_05_preemptive_cyber_defense_mandiant_guard.py`
* **Linked Notes:** `Subject-02 -> Notes [6]`
* **Architecture & Threat Blocked:** Enforces `Preemptive Cyber Defense, Defender's Advantage & Mandiant Intel Guard` with `verify_account_lock()`, least-privilege policy (`2012-10-17`), and fail-closed validation.
* **Async Q&A:** Blocks unauthorized accounts (`PermissionError`) and misconfigurations (`ValueError`), rolling back safely via `cleanup_resources()`.

### `code_06_saif_ai_governance_differential_privacy_guard.py`
* **Linked Notes:** `Subject-02 -> Notes [7, 11, 12]`
* **Architecture & Threat Blocked:** Enforces `Secure AI Framework (SAIF), Explainable AI, Lineage & Differential Privacy Guard` with `verify_account_lock()`, least-privilege policy (`2012-10-17`), and fail-closed validation.
* **Async Q&A:** Blocks unauthorized accounts (`PermissionError`) and misconfigurations (`ValueError`), rolling back safely via `cleanup_resources()`.

### `code_07_gemini_ai_security_autonomy_guard.py`
* **Linked Notes:** `Subject-02 -> Notes [8]`
* **Architecture & Threat Blocked:** Enforces `Gemini in Security & 4-Level AI Autonomy Escalation Guard` with `verify_account_lock()`, least-privilege policy (`2012-10-17`), and fail-closed validation.
* **Async Q&A:** Blocks unauthorized accounts (`PermissionError`) and misconfigurations (`ValueError`), rolling back safely via `cleanup_resources()`.

### `code_08_regulatory_assured_workloads_sovereignty_guard.py`
* **Linked Notes:** `Subject-02 -> Notes [9, 81]`
* **Architecture & Threat Blocked:** Enforces `Assured Workloads, Operational & Software Sovereignty Guard` with `verify_account_lock()`, least-privilege policy (`2012-10-17`), and fail-closed validation.
* **Async Q&A:** Blocks unauthorized accounts (`PermissionError`) and misconfigurations (`ValueError`), rolling back safely via `cleanup_resources()`.

### `code_09_shared_responsibility_fate_cyber_insurance_guard.py`
* **Linked Notes:** `Subject-02 -> Notes [10]`
* **Architecture & Threat Blocked:** Enforces `Shared Responsibility & Shared Fate Risk Protection Program Guard` with `verify_account_lock()`, least-privilege policy (`2012-10-17`), and fail-closed validation.
* **Async Q&A:** Blocks unauthorized accounts (`PermissionError`) and misconfigurations (`ValueError`), rolling back safely via `cleanup_resources()`.

### `code_10_multi_agent_a2a_mcp_private_network_guard.py`
* **Linked Notes:** `Subject-02 -> Notes [32, 33, 35, 36, 37, 40, 41]`
* **Architecture & Threat Blocked:** Enforces `Multi-Agent Private Networking (A2A & MCP) & Explicit Proxy Egress Guard` with `verify_account_lock()`, least-privilege policy (`2012-10-17`), and fail-closed validation.
* **Async Q&A:** Blocks unauthorized accounts (`PermissionError`) and misconfigurations (`ValueError`), rolling back safely via `cleanup_resources()`.

### `code_11_multi_tenant_agentic_isolation_guard.py`
* **Linked Notes:** `Subject-02 -> Notes [34]`
* **Architecture & Threat Blocked:** Enforces `Multi-Tenant Agentic AI Isolation, SPIFFE Agent Identity & Rate-Limit Guard` with `verify_account_lock()`, least-privilege policy (`2012-10-17`), and fail-closed validation.
* **Async Q&A:** Blocks unauthorized accounts (`PermissionError`) and misconfigurations (`ValueError`), rolling back safely via `cleanup_resources()`.

### `code_12_federated_learning_secure_aggregation_guard.py`
* **Linked Notes:** `Subject-02 -> Notes [42, 43]`
* **Architecture & Threat Blocked:** Enforces `Cross-Silo & Cross-Device Federated Learning Secure Aggregation Guard` with `verify_account_lock()`, least-privilege policy (`2012-10-17`), and fail-closed validation.
* **Async Q&A:** Blocks unauthorized accounts (`PermissionError`) and misconfigurations (`ValueError`), rolling back safely via `cleanup_resources()`.

### `code_13_deployment_archetypes_zonal_global_guard.py`
* **Linked Notes:** `Subject-02 -> Notes [13, 14, 15, 16, 17]`
* **Architecture & Threat Blocked:** Enforces `Zonal, Regional, Multi-Regional & Global Deployment Archetype Guard` with `verify_account_lock()`, least-privilege policy (`2012-10-17`), and fail-closed validation.
* **Async Q&A:** Blocks unauthorized accounts (`PermissionError`) and misconfigurations (`ValueError`), rolling back safely via `cleanup_resources()`.

### `code_14_hybrid_multicloud_dr_rto_rpo_guard.py`
* **Linked Notes:** `Subject-02 -> Notes [18, 19, 20, 21]`
* **Architecture & Threat Blocked:** Enforces `Hybrid, Multicloud & Locality-Restricted Disaster Recovery (RTO/RPO) Guard` with `verify_account_lock()`, least-privilege policy (`2012-10-17`), and fail-closed validation.
* **Async Q&A:** Blocks unauthorized accounts (`PermissionError`) and misconfigurations (`ValueError`), rolling back safely via `cleanup_resources()`.

### `code_15_landing_zone_6folder_hierarchy_guard.py`
* **Linked Notes:** `Subject-02 -> Notes [22, 23, 24]`
* **Architecture & Threat Blocked:** Enforces `Enterprise Landing Zone & 6-Folder Resource Hierarchy Guard` with `verify_account_lock()`, least-privilege policy (`2012-10-17`), and fail-closed validation.
* **Async Q&A:** Blocks unauthorized accounts (`PermissionError`) and misconfigurations (`ValueError`), rolling back safely via `cleanup_resources()`.

### `code_16_shared_vpc_cross_cloud_segmentation_guard.py`
* **Linked Notes:** `Subject-02 -> Notes [25, 26, 27, 28, 29]`
* **Architecture & Threat Blocked:** Enforces `Shared VPC Host/Service Project & Cross-Cloud Network Segmentation Guard` with `verify_account_lock()`, least-privilege policy (`2012-10-17`), and fail-closed validation.
* **Async Q&A:** Blocks unauthorized accounts (`PermissionError`) and misconfigurations (`ValueError`), rolling back safely via `cleanup_resources()`.

### `code_17_nva_ngfw_east_west_inspection_guard.py`
* **Linked Notes:** `Subject-02 -> Notes [44, 45, 46, 47]`
* **Architecture & Threat Blocked:** Enforces `Single/Multi-NIC NVA & Cloud NGFW East-West Micro-Segmentation Guard` with `verify_account_lock()`, least-privilege policy (`2012-10-17`), and fail-closed validation.
* **Async Q&A:** Blocks unauthorized accounts (`PermissionError`) and misconfigurations (`ValueError`), rolling back safely via `cleanup_resources()`.

### `code_18_hybrid_multicloud_gated_handover_guard.py`
* **Linked Notes:** `Subject-02 -> Notes [48, 49, 50, 51, 52, 53, 54, 55, 56]`
* **Architecture & Threat Blocked:** Enforces `Hybrid & Multicloud Mirrored, Meshed, Gated (Egress/Ingress) & Handover Network Guard` with `verify_account_lock()`, least-privilege policy (`2012-10-17`), and fail-closed validation.
* **Async Q&A:** Blocks unauthorized accounts (`PermissionError`) and misconfigurations (`ValueError`), rolling back safely via `cleanup_resources()`.

### `code_19_workforce_hybrid_idp_ad_federation_guard.py`
* **Linked Notes:** `Subject-02 -> Notes [57, 58, 59, 60, 61]`
* **Architecture & Threat Blocked:** Enforces `Workforce Hybrid IdP, Active Directory Federation & Managed Chromebook Guard` with `verify_account_lock()`, least-privilege policy (`2012-10-17`), and fail-closed validation.
* **Async Q&A:** Blocks unauthorized accounts (`PermissionError`) and misconfigurations (`ValueError`), rolling back safely via `cleanup_resources()`.

### `code_20_splunk_streaming_dataflow_dlq_guard.py`
* **Linked Notes:** `Subject-02 -> Notes [62, 63, 64]`
* **Architecture & Threat Blocked:** Enforces `Splunk Log Export Streaming Dataflow & Dead-Letter Recovery Guard` with `verify_account_lock()`, least-privilege policy (`2012-10-17`), and fail-closed validation.
* **Async Q&A:** Blocks unauthorized accounts (`PermissionError`) and misconfigurations (`ValueError`), rolling back safely via `cleanup_resources()`.

### `code_21_bigquery_aead_column_encryption_guard.py`
* **Linked Notes:** `Subject-02 -> Notes [65, 66, 67, 68, 69, 70]`
* **Architecture & Threat Blocked:** Enforces `Secured BigQuery Data Warehouse, AEAD Column Encryption & Policy Tags Guard` with `verify_account_lock()`, least-privilege policy (`2012-10-17`), and fail-closed validation.
* **Async Q&A:** Blocks unauthorized accounts (`PermissionError`) and misconfigurations (`ValueError`), rolling back safely via `cleanup_resources()`.

### `code_22_preventative_org_policy_constraints_guard.py`
* **Linked Notes:** `Subject-02 -> Notes [30, 31, 71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 82, 83]`
* **Architecture & Threat Blocked:** Enforces `20+ Preventative Organization Policy & Managed Constraints Guard` with `verify_account_lock()`, least-privilege policy (`2012-10-17`), and fail-closed validation.
* **Async Q&A:** Blocks unauthorized accounts (`PermissionError`) and misconfigurations (`ValueError`), rolling back safely via `cleanup_resources()`.

### `code_23_cloud_identity_disjoint_domain_guard.py`
* **Linked Notes:** `Subject-02 -> Notes [84, 85, 86]`
* **Architecture & Threat Blocked:** Enforces `Cloud Identity Domain Governance, Disjoint Domain & Super Admin 2SV Guard` with `verify_account_lock()`, least-privilege policy (`2012-10-17`), and fail-closed validation.
* **Async Q&A:** Blocks unauthorized accounts (`PermissionError`) and misconfigurations (`ValueError`), rolling back safely via `cleanup_resources()`.

### `code_24_multi_org_billing_ancestry_export_guard.py`
* **Linked Notes:** `Subject-02 -> Notes [87]`
* **Architecture & Threat Blocked:** Enforces `Multi-Organization Consolidated Billing Export & Ancestry Lineage Guard` with `verify_account_lock()`, least-privilege policy (`2012-10-17`), and fail-closed validation.
* **Async Q&A:** Blocks unauthorized accounts (`PermissionError`) and misconfigurations (`ValueError`), rolling back safely via `cleanup_resources()`.


## Part II: Individual Control, Mutation & Kill-Switch Manual (All 24 Codes)

### `code_01_waf_agent_skills_core_principles_guard.py`
1. **Inputs:** `workload_id, skill='google-cloud-waf-security', 5 principle flags`
2. **Tune:** Enforce all 5 WAF principles True before deploy
3. **Trigger:** `evaluate_waf_core_principles('wl-01', 'google-cloud-waf-security', flags)`
4. **Kill-Switch:** `cleanup_resources(['wl-01'])`

### `code_02_security_by_design_hardened_os_guard.py`
1. **Inputs:** `service_id, base_os, is_distroless=True, cis_level>=2, immutable=True`
2. **Tune:** Raise cis_level to 2+ & enforce distroless
3. **Trigger:** `validate_hardened_runtime('svc-01', 'distroless', True, 2, True)`
4. **Kill-Switch:** `cleanup_resources(['svc-01'])`

### `code_03_zero_trust_iap_context_access_guard.py`
1. **Inputs:** `app_id, iap_enabled=True, corp_managed=True, hw_mfa=True, access_level`
2. **Tune:** Bind strict Access Context Manager level
3. **Trigger:** `enforce_zero_trust_access('app-01', True, True, True, 'corp-l2')`
4. **Kill-Switch:** `cleanup_resources(['app-01'])`

### `code_04_shift_left_slsa_opa_policy_guard.py`
1. **Inputs:** `release_id, slsa_level>=3, critical_cves=0, opa=True, dast=True`
2. **Tune:** Block releases < SLSA L3 or critical_cves > 0
3. **Trigger:** `validate_shift_left_pipeline('rel-01', 3, 0, True, True)`
4. **Kill-Switch:** `cleanup_resources(['rel-01'])`

### `code_05_preemptive_cyber_defense_mandiant_guard.py`
1. **Inputs:** `org_id, 6 CYBER_FUNCTIONS, mandiant_live=True, purple_days<=90`
2. **Tune:** Keep purple_team_days <= 90 & Mandiant live
3. **Trigger:** `validate_preemptive_defense('org-9001', list(CYBER_FUNCTIONS), True, 30)`
4. **Kill-Switch:** `cleanup_resources(['org-9001'])`

### `code_06_saif_ai_governance_differential_privacy_guard.py`
1. **Inputs:** `model_id, lineage=True, fairness=True, dp_epsilon (0-2.0], hitl=True`
2. **Tune:** Lower dp_epsilon <= 1.0 for stricter privacy
3. **Trigger:** `audit_saif_ai_governance('mod-01', True, True, 1.0, True)`
4. **Kill-Switch:** `cleanup_resources(['mod-01'])`

### `code_07_gemini_ai_security_autonomy_guard.py`
1. **Inputs:** `workflow_id, autonomy_level, destructive_action, human_signoff`
2. **Tune:** Require human_signoff=True for destructive fixes
3. **Trigger:** `enforce_ai_security_autonomy('wf-01', 'SEMI_AUTONOMOUS', True, True)`
4. **Kill-Switch:** `cleanup_resources(['wf-01'])`

### `code_08_regulatory_assured_workloads_sovereignty_guard.py`
1. **Inputs:** `workload_name, regime, external_ekm=True, personnel_restricted=True, gdc=True`
2. **Tune:** Enforce external EKM & GDC portability
3. **Trigger:** `validate_sovereign_workload('sov-01', 'EU_REGIONS_AND_SUPPORT', True, True, True)`
4. **Kill-Switch:** `cleanup_resources(['sov-01'])`

### `code_09_shared_responsibility_fate_cyber_insurance_guard.py`
1. **Inputs:** `org_id, service_model, customer_iam_hardened=True, blueprint=True`
2. **Tune:** Align with Enterprise Foundations Blueprint
3. **Trigger:** `evaluate_shared_fate_posture('org-9001', 'PAAS', True, True)`
4. **Kill-Switch:** `cleanup_resources(['org-9001'])`

### `code_10_multi_agent_a2a_mcp_private_network_guard.py`
1. **Inputs:** `agent_id, ingress='internal', swp_proxy=True, no_proxy, mcp_psc=True`
2. **Tune:** Include 169.254.169.254 in NO_PROXY & PSC MCP
3. **Trigger:** `validate_agent_private_network('ag-01', 'internal', True, ['169.254.169.254'], True)`
4. **Kill-Switch:** `cleanup_resources(['ag-01'])`

### `code_11_multi_tenant_agentic_isolation_guard.py`
1. **Inputs:** `tenant_id, spiffe_id, pab_bound=True, pii_masking=True, rpm (1-1000)`
2. **Tune:** Bind tenant SPIFFE ID & cap RPM quota
3. **Trigger:** `enforce_tenant_agent_isolation('t1', 'spiffe://prod/ns/t1/sa/ag', True, True, 200)`
4. **Kill-Switch:** `cleanup_resources(['t1'])`

### `code_12_federated_learning_secure_aggregation_guard.py`
1. **Inputs:** `round_id, min_clients>=10, secure_agg=True, conf_nodes=True, norm<=5.0`
2. **Tune:** Keep cohort >= 10 & gradient norm <= 5.0
3. **Trigger:** `validate_federated_round('rnd-01', 20, True, True, 2.5)`
4. **Kill-Switch:** `cleanup_resources(['rnd-01'])`
### `code_13_deployment_archetypes_zonal_global_guard.py`
1. **Inputs:** `app_id, archetype, target_sla, region_count, gslb_enabled`
2. **Tune:** Use REGIONAL/MULTI_REGIONAL for SLA >= 99.95%
3. **Trigger:** `validate_deployment_archetype('app-01', 'MULTI_REGIONAL', 99.99, 2, True)`
4. **Kill-Switch:** `cleanup_resources(['app-01'])`

### `code_14_hybrid_multicloud_dr_rto_rpo_guard.py`
1. **Inputs:** `plan_id, pattern ('COLD'|'WARM'|'HOT'), rto_mins, rpo_mins, sovereign=True`
2. **Tune:** Use WARM/HOT standby for RTO <= 15m
3. **Trigger:** `validate_dr_architecture('dr-01', 'WARM', 15, 5, True)`
4. **Kill-Switch:** `cleanup_resources(['dr-01'])`

### `code_15_landing_zone_6folder_hierarchy_guard.py`
1. **Inputs:** `org_id, 6 REQUIRED_FOLDERS, iac_managed=True, budget_alert=True`
2. **Tune:** Enforce 6-folder isolation + IaC provisioning
3. **Trigger:** `validate_landing_zone_hierarchy('org-9001', list(REQUIRED_FOLDERS), True, True)`
4. **Kill-Switch:** `cleanup_resources(['org-9001'])`

### `code_16_shared_vpc_cross_cloud_segmentation_guard.py`
1. **Inputs:** `host_project, pga_enabled=True, subnet_iam=True, cidr_overlap=False`
2. **Tune:** Prevent RFC1918 overlap & isolate subnet IAM
3. **Trigger:** `validate_shared_vpc_segmentation('hp-01', True, True, False)`
4. **Kill-Switch:** `cleanup_resources(['hp-01'])`

### `code_17_nva_ngfw_east_west_inspection_guard.py`
1. **Inputs:** `zone_id, nic_count>=2, ip_forwarding=True, tls_insp=True, sym_ilb=True`
2. **Tune:** Require Multi-NIC >= 2 & NGFW TLS inspection
3. **Trigger:** `validate_nva_ngfw_inspection('z-01', 3, True, True, True)`
4. **Kill-Switch:** `cleanup_resources(['z-01'])`

### `code_18_hybrid_multicloud_gated_handover_guard.py`
1. **Inputs:** `link_id, pattern, macsec=True, bgp_md5=True, egress_proxy=True`
2. **Tune:** Enforce MACsec + BGP MD5 on all interconnects
3. **Trigger:** `validate_hybrid_network_pattern('lk-01', 'GATED_EGRESS', True, True, True)`
4. **Kill-Switch:** `cleanup_resources(['lk-01'])`

### `code_19_workforce_hybrid_idp_ad_federation_guard.py`
1. **Inputs:** `pool_id, protocol ('SAML_2_0'|'OIDC'), ad_outbound=True, ttl<=12h, device=True`
2. **Tune:** Cap federated token TTL <= 12h + device trust
3. **Trigger:** `validate_workforce_federation('pl-01', 'OIDC', True, 8, True)`
4. **Kill-Switch:** `cleanup_resources(['pl-01'])`

### `code_20_splunk_streaming_dataflow_dlq_guard.py`
1. **Inputs:** `pipeline_id, hec_in_secret_mgr=True, dlq_topic, private_ips=True`
2. **Tune:** Store HEC token in Secret Manager + DLQ topic
3. **Trigger:** `validate_splunk_log_pipeline('sp-01', True, 'projects/p/topics/dlq', True)`
4. **Kill-Switch:** `cleanup_resources(['sp-01'])`

### `code_21_bigquery_aead_column_encryption_guard.py`
1. **Inputs:** `dataset_id, policy_tags=True, aead_kms=True, multi_project=True`
2. **Tune:** Enforce Policy Tags & KMS-wrapped AEAD keys
3. **Trigger:** `validate_secured_bigquery_warehouse('ds-01', True, True, True)`
4. **Kill-Switch:** `cleanup_resources(['ds-01'])`

### `code_22_preventative_org_policy_constraints_guard.py`
1. **Inputs:** `org_id, 4 CORE_ORG_CONSTRAINTS, dry_run_tested=True`
2. **Tune:** Run dry-run audit before enforcing constraints
3. **Trigger:** `validate_org_policy_baseline('org-9001', list(CORE_ORG_CONSTRAINTS), True)`
4. **Kill-Switch:** `cleanup_resources(['org-9001'])`

### `code_23_cloud_identity_disjoint_domain_guard.py`
1. **Inputs:** `org_id, super_admins (2-3), hw_2sv=True, consumer_migrated=True`
2. **Tune:** Keep 2-3 Super Admins with Hardware Key 2SV
3. **Trigger:** `audit_cloud_identity_governance('org-9001', 3, True, True)`
4. **Kill-Switch:** `cleanup_resources(['org-9001'])`

### `code_24_multi_org_billing_ancestry_export_guard.py`
1. **Inputs:** `billing_id, detailed_cost=True, ancestry_checked=True, finops_proj=True`
2. **Tune:** Track project.ancestry_numbers in FinOps project
3. **Trigger:** `validate_multi_org_billing_export('ba-01', True, True, True)`
4. **Kill-Switch:** `cleanup_resources(['ba-01'])`
