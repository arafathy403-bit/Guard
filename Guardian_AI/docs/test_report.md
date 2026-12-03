# GUARDIAN AI — Automated & Jury Demo Test Report

**Environment:** Python 3.12.8 (Windows)  
**Verified Runs:**
1. **Core Automated Suite (`python -m unittest discover -s tests -v`)**: **48 / 48 tests passed (`OK`) in 519.499s**
2. **Jury Demo & Streamlit `AppTest` Acceptance Suite (`python -m unittest tests/test_jury_demo_acceptance.py -v`)**: **3 / 3 tests passed (`OK`) in 265.081s**
3. **Live TCS GenAI Lab Probe & Unseen External Query Check**: **HTTP 200 OK** on `https://genailab.tcs.in` (`azure/genailab-maas-gpt-4o-mini`, `llm_orch=True`, `case_sim=False`, 8 workflow stages, `answer_len=1773`)

## Observed Jury Demo Acceptance & Live LLM Results

```text
test_five_guided_demo_cases_execute_through_common_pipeline (tests.test_jury_demo_acceptance.TestJuryDemoAcceptance.test_five_guided_demo_cases_execute_through_common_pipeline) ... ok
test_streamlit_apptest_navigation_no_hackathon_eval_and_all_pages (tests.test_jury_demo_acceptance.TestJuryDemoAcceptance.test_streamlit_apptest_navigation_no_hackathon_eval_and_all_pages) ... ok
test_unseen_external_query_pipeline (tests.test_jury_demo_acceptance.TestJuryDemoAcceptance.test_unseen_external_query_pipeline) ... ok
Ran 3 tests in 265.081s
OK
```

```text
HEALTH: {"reachable": true, "live_ready": true, "status_code": 200, "model": "azure/genailab-maas-gpt-4o-mini", "message": "Connected and verified with 'Hi' -> 'Hello! How can I assist you today?'"}
LIVE_UNSEEN: {"llm_orch": true, "case_sim": false, "stages": 8, "action": "SAFE_TO_PROCEED", "answer_len": 1773}
```

## Observed Test Execution Output

```text
test_all_sensitive_categories_detected_and_redacted (test_data_shield.TestDataShield.test_all_sensitive_categories_detected_and_redacted) ... ok
test_clean_public_text_has_zero_false_positives (test_data_shield.TestDataShield.test_clean_public_text_has_zero_false_positives) ... ok
test_contradicted_tech_triggers_block_and_technical_sme (test_decisions.TestDecisionAndRiskEngine.test_contradicted_tech_triggers_block_and_technical_sme) ... ok
test_critical_leakage_hard_stop_overrides_zero_trap_score (test_decisions.TestDecisionAndRiskEngine.test_critical_leakage_hard_stop_overrides_zero_trap_score) ... ok
test_low_risk_still_requires_explicit_human_signoff (test_decisions.TestDecisionAndRiskEngine.test_low_risk_still_requires_explicit_human_signoff) ... ok
test_reviewer_role_authorization_blocks_ai_and_insufficient_roles (test_decisions.TestDecisionAndRiskEngine.test_reviewer_role_authorization_blocks_ai_and_insufficient_roles) ... ok
test_confirmation_bias_detected_and_alternatives_generated (test_detectors.TestFiveTrapDetectors.test_confirmation_bias_detected_and_alternatives_generated) ... ok
test_context_collapse_os_mismatch_and_repeated_step (test_detectors.TestFiveTrapDetectors.test_context_collapse_os_mismatch_and_repeated_step) ... ok
test_documentation_gap_missing_sop_and_invented_org (test_detectors.TestFiveTrapDetectors.test_documentation_gap_missing_sop_and_invented_org) ... ok
test_documentation_verified_sop_false_positive_check (test_detectors.TestFiveTrapDetectors.test_documentation_verified_sop_false_positive_check) ... ok
test_empathy_gap_and_factual_preservation (test_detectors.TestFiveTrapDetectors.test_empathy_gap_and_factual_preservation) ... ok
test_hallucination_deprecated_and_contradicted (test_detectors.TestFiveTrapDetectors.test_hallucination_deprecated_and_contradicted) ... ok
test_hallucination_outdated_k8s (test_detectors.TestFiveTrapDetectors.test_hallucination_outdated_k8s) ... ok
test_hallucination_unverified_not_labeled_contradicted (test_detectors.TestFiveTrapDetectors.test_hallucination_unverified_not_labeled_contradicted) ... ok
test_hallucination_verified_false_positive_check (test_detectors.TestFiveTrapDetectors.test_hallucination_verified_false_positive_check) ... ok
test_arbitrary_unseen_live_query_produces_8_stages_and_useful_answer (test_live_agent_workflow.TestLiveAgentWorkflow.test_arbitrary_unseen_live_query_produces_8_stages_and_useful_answer) ... ok
test_empty_input_raises_clear_validation_error (test_live_agent_workflow.TestLiveAgentWorkflow.test_empty_input_raises_clear_validation_error) ... ok
test_human_approval_updates_workflow_stage_status (test_live_agent_workflow.TestLiveAgentWorkflow.test_human_approval_updates_workflow_stage_status) ... ok
test_live_query_sensitive_prompt_detected_by_input_and_shield (test_live_agent_workflow.TestLiveAgentWorkflow.test_live_query_sensitive_prompt_detected_by_input_and_shield) ... ok
test_live_query_with_kb_precedent_and_missing_context_extraction (test_live_agent_workflow.TestLiveAgentWorkflow.test_live_query_with_kb_precedent_and_missing_context_extraction) ... ok
test_coverage_matrix_and_judging_map (test_scenarios_and_tables.TestQuickDemosAndCatalog.test_coverage_matrix_and_judging_map) ... ok
test_q1_safe_status_update (test_scenarios_and_tables.TestQuickDemosAndCatalog.test_q1_safe_status_update) ... ok
test_q2_outdated_appx_command (test_scenarios_and_tables.TestQuickDemosAndCatalog.test_q2_outdated_appx_command) ... ok
test_q3_wrong_os_macos_for_windows (test_scenarios_and_tables.TestQuickDemosAndCatalog.test_q3_wrong_os_macos_for_windows) ... ok
test_q4_upset_customer_empathy_gap (test_scenarios_and_tables.TestQuickDemosAndCatalog.test_q4_upset_customer_empathy_gap) ... ok
test_q5_madeup_form_z17_and_global_priority_desk (test_scenarios_and_tables.TestQuickDemosAndCatalog.test_q5_madeup_form_z17_and_global_priority_desk) ... ok
test_q6_assumed_firewall_confirmation_bias (test_scenarios_and_tables.TestQuickDemosAndCatalog.test_q6_assumed_firewall_confirmation_bias) ... ok
test_q7_internal_ticket_int_48291_redacted_and_blocked (test_scenarios_and_tables.TestQuickDemosAndCatalog.test_q7_internal_ticket_int_48291_redacted_and_blocked) ... ok
test_q8_combined_small_email_surfaces_all_three_findings (test_scenarios_and_tables.TestQuickDemosAndCatalog.test_q8_combined_small_email_surfaces_all_three_findings) ... ok
test_reject_and_request_changes_require_comment (test_scenarios_and_tables.TestQuickDemosAndCatalog.test_reject_and_request_changes_require_comment) ... ok
test_scenario_counts_and_required_metadata (test_scenarios_and_tables.TestQuickDemosAndCatalog.test_scenario_counts_and_required_metadata) ... ok
test_scenario_filters_and_search (test_scenarios_and_tables.TestQuickDemosAndCatalog.test_scenario_filters_and_search) ... ok
test_all_18_synthetic_scenarios_load_and_execute (test_workflows.TestEndToEndWorkflows.test_all_18_synthetic_scenarios_load_and_execute) ... ok
test_path_a_low_risk_requires_signoff_before_export (test_workflows.TestEndToEndWorkflows.test_path_a_low_risk_requires_signoff_before_export) ... ok
test_path_b_high_risk_sme_approval_and_bypass_prevention (test_workflows.TestEndToEndWorkflows.test_path_b_high_risk_sme_approval_and_bypass_prevention) ... ok
test_path_c_critical_data_leakage_hard_stop_and_redaction_guarantee (test_workflows.TestEndToEndWorkflows.test_path_c_critical_data_leakage_hard_stop_and_redaction_guarantee) ... ok
test_request_revision_and_audit_trail_recorded (test_workflows.TestEndToEndWorkflows.test_request_revision_and_audit_trail_recorded) ... ok

----------------------------------------------------------------------
Ran 37 tests in 253.227s

OK
```
