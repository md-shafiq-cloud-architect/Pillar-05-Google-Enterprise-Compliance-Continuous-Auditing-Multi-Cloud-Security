# Subject-03: Implementing Secure AI Framework (SAIF) Controls in Google Cloud (16 Hardened Guards)

## Part I: Architect X-Ray & Async Q&A

### `code_01_saif_project_isolation_boundary_guard.py`
- **Linked PDF Serials:** `Notes [1]` | **Keywords:** `gcp, saif, project-isolation, security-project, data-project, artifact-project`
- **Architect X-Ray:** Enforces `SAIF Multi-Project Isolation & Shared Responsibility Perimeter Guard` with `EXPECTED_PROJECT_ID` lock & `LEAST_PRIVILEGE_POLICY`.
- **Async Q&A:** Q1: Blocks rogue GCP projects via `verify_project_lock()`. Q2: Safely revokes or purges state via `cleanup_resources()`.

### `code_02_saif_training_data_sanitization_dlp.py`
- **Linked PDF Serials:** `Notes [1]` | **Keywords:** `gcp, dlp, sensitive-data-protection, pii-redaction, data-poisoning, saif`
- **Architect X-Ray:** Enforces `SAIF Training Data Sanitization & Sensitive Data Protection (DLP) Redaction` with `EXPECTED_PROJECT_ID` lock & `LEAST_PRIVILEGE_POLICY`.
- **Async Q&A:** Q1: Blocks rogue GCP projects via `verify_project_lock()`. Q2: Safely revokes or purges state via `cleanup_resources()`.

### `code_03_saif_pet_differential_privacy_lifecycle.py`
- **Linked PDF Serials:** `Notes [1]` | **Keywords:** `gcp, differential-privacy, bigquery, retention-lifecycle, vaultgemma, saif`
- **Architect X-Ray:** Enforces `SAIF Privacy Enhancing Technologies (Differential Privacy) & Prompt Retention Lifecycle` with `EXPECTED_PROJECT_ID` lock & `LEAST_PRIVILEGE_POLICY`.
- **Async Q&A:** Q1: Blocks rogue GCP projects via `verify_project_lock()`. Q2: Safely revokes or purges state via `cleanup_resources()`.

### `code_04_saif_model_inventory_vpcsc_perimeter.py`
- **Linked PDF Serials:** `Notes [1]` | **Keywords:** `gcp, vpc-service-controls, cloud-asset-inventory, vertex-ai, exfiltration, saif`
- **Architect X-Ray:** Enforces `SAIF Model/Data Asset Inventory & VPC Service Controls Exfiltration Perimeter` with `EXPECTED_PROJECT_ID` lock & `LEAST_PRIVILEGE_POLICY`.
- **Async Q&A:** Q1: Blocks rogue GCP projects via `verify_project_lock()`. Q2: Safely revokes or purges state via `cleanup_resources()`.

### `code_05_saif_binary_auth_cmek_integrity_guard.py`
- **Linked PDF Serials:** `Notes [1]` | **Keywords:** `gcp, binary-authorization, cmek, cloud-kms, sha256, assured-oss, saif`
- **Architect X-Ray:** Enforces `SAIF Model/Container Supply-Chain Integrity (Binary Authorization, Hash & CMEK)` with `EXPECTED_PROJECT_ID` lock & `LEAST_PRIVILEGE_POLICY`.
- **Async Q&A:** Q1: Blocks rogue GCP projects via `verify_project_lock()`. Q2: Safely revokes or purges state via `cleanup_resources()`.

### `code_06_saif_model_armor_prompt_firewall.py`
- **Linked PDF Serials:** `Notes [1]` | **Keywords:** `gcp, model-armor, prompt-injection, jailbreak, input-sanitization, saif`
- **Architect X-Ray:** Enforces `SAIF Input Validation & Sanitization with Model Armor Prompt Firewall` with `EXPECTED_PROJECT_ID` lock & `LEAST_PRIVILEGE_POLICY`.
- **Async Q&A:** Q1: Blocks rogue GCP projects via `verify_project_lock()`. Q2: Safely revokes or purges state via `cleanup_resources()`.

### `code_07_saif_model_output_grounding_safety_guard.py`
- **Linked PDF Serials:** `Notes [1]` | **Keywords:** `gcp, vertex-ai, grounding, output-sanitization, safety-filters, model-armor, saif`
- **Architect X-Ray:** Enforces `SAIF Output Validation, Safety Thresholds & Vertex AI Grounding Enforcer` with `EXPECTED_PROJECT_ID` lock & `LEAST_PRIVILEGE_POLICY`.
- **Async Q&A:** Q1: Blocks rogue GCP projects via `verify_project_lock()`. Q2: Safely revokes or purges state via `cleanup_resources()`.

### `code_08_saif_adversarial_redteam_eval_pipeline.py`
- **Linked PDF Serials:** `Notes [1]` | **Keywords:** `gcp, vertex-ai, model-evaluation, adversarial-testing, red-teaming, saif`
- **Architect X-Ray:** Enforces `SAIF Adversarial Testing & Vertex AI Model Safety Evaluation Gate` with `EXPECTED_PROJECT_ID` lock & `LEAST_PRIVILEGE_POLICY`.
- **Async Q&A:** Q1: Blocks rogue GCP projects via `verify_project_lock()`. Q2: Safely revokes or purges state via `cleanup_resources()`.

### `code_09_saif_app_access_iap_cloud_armor.py`
- **Linked PDF Serials:** `Notes [1]` | **Keywords:** `gcp, iap, cloud-armor, apigee, rate-limit, application-controls, saif`
- **Architect X-Ray:** Enforces `SAIF Application Access Control (IAP, Cloud Armor Rate Limit & Apigee Guard)` with `EXPECTED_PROJECT_ID` lock & `LEAST_PRIVILEGE_POLICY`.
- **Async Q&A:** Q1: Blocks rogue GCP projects via `verify_project_lock()`. Q2: Safely revokes or purges state via `cleanup_resources()`.

### `code_10_saif_agentic_permissions_user_auth.py`
- **Linked PDF Serials:** `Notes [1]` | **Keywords:** `gcp, agent-engine, adk, mcp, a2a, oauth2, user-auth, agent-permissions, saif`
- **Architect X-Ray:** Enforces `SAIF Agentic AI Permissions, User Auth OAuth Propagation & MCP/A2A Guard` with `EXPECTED_PROJECT_ID` lock & `LEAST_PRIVILEGE_POLICY`.
- **Async Q&A:** Q1: Blocks rogue GCP projects via `verify_project_lock()`. Q2: Safely revokes or purges state via `cleanup_resources()`.

### `code_11_saif_agent_observability_trace_audit.py`
- **Linked PDF Serials:** `Notes [1]` | **Keywords:** `gcp, cloud-trace, cloud-logging, cloud-monitoring, agent-observability, saif`
- **Architect X-Ray:** Enforces `SAIF Agent Observability, Step Telemetry & Cloud Trace Audit Guard` with `EXPECTED_PROJECT_ID` lock & `LEAST_PRIVILEGE_POLICY`.
- **Async Q&A:** Q1: Blocks rogue GCP projects via `verify_project_lock()`. Q2: Safely revokes or purges state via `cleanup_resources()`.

### `code_12_saif_scc_virtual_redteam_vuln_guard.py`
- **Linked PDF Serials:** `Notes [1]` | **Keywords:** `gcp, security-command-center, virtual-red-teaming, ai-protection, artifact-analysis, saif`
- **Architect X-Ray:** Enforces `SAIF Assurance Controls (SCC AI Protection, Virtual Red Teaming & Artifact Analysis)` with `EXPECTED_PROJECT_ID` lock & `LEAST_PRIVILEGE_POLICY`.
- **Async Q&A:** Q1: Blocks rogue GCP projects via `verify_project_lock()`. Q2: Safely revokes or purges state via `cleanup_resources()`.

### `code_13_saif_threat_detection_secops_soar.py`
- **Linked PDF Serials:** `Notes [1]` | **Keywords:** `gcp, google-secops, soar, threat-intelligence, incident-response, saif`
- **Architect X-Ray:** Enforces `SAIF Threat Detection & Google SecOps SOAR Automated Incident Response` with `EXPECTED_PROJECT_ID` lock & `LEAST_PRIVILEGE_POLICY`.
- **Async Q&A:** Q1: Blocks rogue GCP projects via `verify_project_lock()`. Q2: Safely revokes or purges state via `cleanup_resources()`.

### `code_14_saif_product_governance_assured_workloads.py`
- **Linked PDF Serials:** `Notes [1]` | **Keywords:** `gcp, assured-workloads, data-residency, iso-42001, nist-ai-rmf, governance, saif`
- **Architect X-Ray:** Enforces `SAIF Product Governance (Assured Workloads Data Residency & ISO 42001 Compliance)` with `EXPECTED_PROJECT_ID` lock & `LEAST_PRIVILEGE_POLICY`.
- **Async Q&A:** Q1: Blocks rogue GCP projects via `verify_project_lock()`. Q2: Safely revokes or purges state via `cleanup_resources()`.

### `code_15_saif_risk_governance_self_assessment.py`
- **Linked PDF Serials:** `Notes [1]` | **Keywords:** `gcp, saif-risk-assessment, risk-governance, scc-risk-management, audit, saif`
- **Architect X-Ray:** Enforces `SAIF Risk Governance & 15-Risk Control Coverage Self-Assessment Engine` with `EXPECTED_PROJECT_ID` lock & `LEAST_PRIVILEGE_POLICY`.
- **Async Q&A:** Q1: Blocks rogue GCP projects via `verify_project_lock()`. Q2: Safely revokes or purges state via `cleanup_resources()`.

### `code_16_saif_transparency_policy_disclosure_gate.py`
- **Linked PDF Serials:** `Notes [1]` | **Keywords:** `gcp, model-cards, explainable-ai, acceptable-use-policy, transparency, saif`
- **Architect X-Ray:** Enforces `SAIF User Transparency, Model Card Disclosure & Acceptable Use Policy Gate` with `EXPECTED_PROJECT_ID` lock & `LEAST_PRIVILEGE_POLICY`.
- **Async Q&A:** Q1: Blocks rogue GCP projects via `verify_project_lock()`. Q2: Safely revokes or purges state via `cleanup_resources()`.


## Part II: Production Control & Kill-Switch Manual

### `code_01_saif_project_isolation_boundary_guard.py` (Notes [1])
- **Run:** `validate_saif_project_topology(...)` | **Kill-Switch:** `cleanup_resources(...)`

### `code_02_saif_training_data_sanitization_dlp.py` (Notes [1])
- **Run:** `sanitize_training_dataset(...)` | **Kill-Switch:** `cleanup_resources(...)`

### `code_03_saif_pet_differential_privacy_lifecycle.py` (Notes [1])
- **Run:** `enforce_dp_and_zero_retention(...)` | **Kill-Switch:** `cleanup_resources(...)`

### `code_04_saif_model_inventory_vpcsc_perimeter.py` (Notes [1])
- **Run:** `build_ai_vpcsc_perimeter(...)` | **Kill-Switch:** `cleanup_resources(...)`

### `code_05_saif_binary_auth_cmek_integrity_guard.py` (Notes [1])
- **Run:** `verify_model_and_container_integrity(...)` | **Kill-Switch:** `cleanup_resources(...)`

### `code_06_saif_model_armor_prompt_firewall.py` (Notes [1])
- **Run:** `sanitize_user_prompt_with_model_armor(...)` | **Kill-Switch:** `cleanup_resources(...)`

### `code_07_saif_model_output_grounding_safety_guard.py` (Notes [1])
- **Run:** `validate_grounded_model_output(...)` | **Kill-Switch:** `cleanup_resources(...)`

### `code_08_saif_adversarial_redteam_eval_pipeline.py` (Notes [1])
- **Run:** `evaluate_adversarial_safety_gate(...)` | **Kill-Switch:** `cleanup_resources(...)`

### `code_09_saif_app_access_iap_cloud_armor.py` (Notes [1])
- **Run:** `enforce_ai_edge_access_policy(...)` | **Kill-Switch:** `cleanup_resources(...)`

### `code_10_saif_agentic_permissions_user_auth.py` (Notes [1])
- **Run:** `authorize_agent_tool_call(...)` | **Kill-Switch:** `cleanup_resources(...)`

### `code_11_saif_agent_observability_trace_audit.py` (Notes [1])
- **Run:** `record_agent_execution_trace(...)` | **Kill-Switch:** `cleanup_resources(...)`

### `code_12_saif_scc_virtual_redteam_vuln_guard.py` (Notes [1])
- **Run:** `evaluate_scc_attack_paths_and_cves(...)` | **Kill-Switch:** `cleanup_resources(...)`

### `code_13_saif_threat_detection_secops_soar.py` (Notes [1])
- **Run:** `trigger_ai_incident_containment(...)` | **Kill-Switch:** `cleanup_resources(...)`

### `code_14_saif_product_governance_assured_workloads.py` (Notes [1])
- **Run:** `enforce_data_boundary_and_frameworks(...)` | **Kill-Switch:** `cleanup_resources(...)`

### `code_15_saif_risk_governance_self_assessment.py` (Notes [1])
- **Run:** `assess_saif_four_pillar_coverage(...)` | **Kill-Switch:** `cleanup_resources(...)`

### `code_16_saif_transparency_policy_disclosure_gate.py` (Notes [1])
- **Run:** `validate_responsible_ai_disclosure(...)` | **Kill-Switch:** `cleanup_resources(...)`
