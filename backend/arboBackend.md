.
├── alembic
│   ├── env.py
│   ├── __pycache__
│   │   ├── env.cpython-311.pyc
│   │   ├── env.cpython-313.pyc
│   │   └── env.cpython-314.pyc
│   ├── README
│   ├── script.py.mako
│   └── versions
│       ├── 7b4c3d2e1f0a_add_event_count_to_alerts.py
│       ├── 7c4d5e6f2a1b_create_jwt_keys_table.py
│       ├── 8i9j0k1l2m3n4o5p6q_add_review_fields.py
│       ├── 9e1d2c3b4a5f_add_full_name_to_users.py
│       ├── a1b2c3d4e5f6_add_blocked_rules_table.py
│       ├── a9c3e7f1b2d4_add_dry_run_to_blocked_rules.py
│       ├── b3e91d4a7c02_create_mcp_api_keys_table.py
│       ├── cd7c6e63ceaa_initial_migration.py
│       ├── d4e5f6a7b8c9_add_risk_score_to_alerts.py
│       ├── e5f6a7b8c9d0_add_jwt_blacklist.py
│       ├── f6a7b8c9d0e1_add_user_extra_fields.py
│       ├── g7h8i9j0k1l2_add_alert_lock_fields.py
│       ├── h8i9j0k1l2m3_add_audit_logs.py
│       └── __pycache__
│           ├── 54f6e131241a_initial_migration.cpython-313.pyc
│           ├── 7b4c3d2e1f0a_add_event_count_to_alerts.cpython-311.pyc
│           ├── 7b4c3d2e1f0a_add_event_count_to_alerts.cpython-313.pyc
│           ├── 7b4c3d2e1f0a_add_event_count_to_alerts.cpython-314.pyc
│           ├── 7c4d5e6f2a1b_create_jwt_keys_table.cpython-311.pyc
│           ├── 7c4d5e6f2a1b_create_jwt_keys_table.cpython-313.pyc
│           ├── 7c4d5e6f2a1b_create_jwt_keys_table.cpython-314.pyc
│           ├── 8i9j0k1l2m3n4o5p6q_add_review_fields.cpython-313.pyc
│           ├── 8i9j0k1l2m3n4o5p6q_add_review_fields.cpython-314.pyc
│           ├── 9e1d2c3b4a5f_add_full_name_to_users.cpython-313.pyc
│           ├── 9e1d2c3b4a5f_add_full_name_to_users.cpython-314.pyc
│           ├── a1b2c3d4e5f6_add_blocked_rules_table.cpython-313.pyc
│           ├── a1b2c3d4e5f6_add_blocked_rules_table.cpython-314.pyc
│           ├── a9c3e7f1b2d4_add_dry_run_to_blocked_rules.cpython-313.pyc
│           ├── b3e91d4a7c02_create_mcp_api_keys_table.cpython-311.pyc
│           ├── b3e91d4a7c02_create_mcp_api_keys_table.cpython-313.pyc
│           ├── b3e91d4a7c02_create_mcp_api_keys_table.cpython-314.pyc
│           ├── cd7c6e63ceaa_initial_migration.cpython-311.pyc
│           ├── cd7c6e63ceaa_initial_migration.cpython-313.pyc
│           ├── cd7c6e63ceaa_initial_migration.cpython-314.pyc
│           ├── d4e5f6a7b8c9_add_risk_score_to_alerts.cpython-313.pyc
│           ├── d4e5f6a7b8c9_add_risk_score_to_alerts.cpython-314.pyc
│           ├── e5f6a7b8c9d0_add_jwt_blacklist.cpython-313.pyc
│           ├── e5f6a7b8c9d0_add_jwt_blacklist.cpython-314.pyc
│           ├── f6a7b8c9d0e1_add_user_extra_fields.cpython-313.pyc
│           ├── f6a7b8c9d0e1_add_user_extra_fields.cpython-314.pyc
│           ├── g7h8i9j0k1l2_add_alert_lock_fields.cpython-313.pyc
│           ├── g7h8i9j0k1l2_add_alert_lock_fields.cpython-314.pyc
│           ├── h8i9j0k1l2m3_add_audit_logs.cpython-313.pyc
│           └── h8i9j0k1l2m3_add_audit_logs.cpython-314.pyc
├── alembic.ini
├── app
│   ├── api
│   │   ├── endpoints
│   │   │   ├── ai.py
│   │   │   ├── ai.py.bak
│   │   │   ├── alert.py
│   │   │   ├── audit.py
│   │   │   ├── auth.py
│   │   │   ├── email_config.py
│   │   │   ├── engine.py
│   │   │   ├── firewall_mode.py
│   │   │   ├── __init__.py
│   │   │   ├── keys.py
│   │   │   ├── mitigations.py
│   │   │   ├── nodes.py
│   │   │   ├── __pycache__
│   │   │   │   ├── ai.cpython-311.pyc
│   │   │   │   ├── ai.cpython-313.pyc
│   │   │   │   ├── ai.cpython-314.pyc
│   │   │   │   ├── alert.cpython-311.pyc
│   │   │   │   ├── alert.cpython-313.pyc
│   │   │   │   ├── alert.cpython-314.pyc
│   │   │   │   ├── audit.cpython-313.pyc
│   │   │   │   ├── audit.cpython-314.pyc
│   │   │   │   ├── auth.cpython-311.pyc
│   │   │   │   ├── auth.cpython-313.pyc
│   │   │   │   ├── auth.cpython-314.pyc
│   │   │   │   ├── email_config.cpython-311.pyc
│   │   │   │   ├── email_config.cpython-313.pyc
│   │   │   │   ├── email_config.cpython-314.pyc
│   │   │   │   ├── engine.cpython-313.pyc
│   │   │   │   ├── engine.cpython-314.pyc
│   │   │   │   ├── firewall_mode.cpython-313.pyc
│   │   │   │   ├── firewall_mode.cpython-314.pyc
│   │   │   │   ├── __init__.cpython-311.pyc
│   │   │   │   ├── __init__.cpython-313.pyc
│   │   │   │   ├── __init__.cpython-314.pyc
│   │   │   │   ├── keys.cpython-311.pyc
│   │   │   │   ├── keys.cpython-313.pyc
│   │   │   │   ├── keys.cpython-314.pyc
│   │   │   │   ├── mitigations.cpython-313.pyc
│   │   │   │   ├── mitigations.cpython-314.pyc
│   │   │   │   ├── nodes.cpython-311.pyc
│   │   │   │   ├── nodes.cpython-313.pyc
│   │   │   │   ├── nodes.cpython-314.pyc
│   │   │   │   ├── users.cpython-313.pyc
│   │   │   │   └── users.cpython-314.pyc
│   │   │   └── users.py
│   │   ├── __init__.py
│   │   ├── __pycache__
│   │   │   ├── __init__.cpython-311.pyc
│   │   │   ├── __init__.cpython-313.pyc
│   │   │   ├── __init__.cpython-314.pyc
│   │   │   ├── schemas.cpython-311.pyc
│   │   │   ├── schemas.cpython-313.pyc
│   │   │   └── schemas.cpython-314.pyc
│   │   └── schemas.py
│   ├── Code.md
│   ├── core
│   │   ├── ai_runtime.json
│   │   ├── auth_utils.py
│   │   ├── config.py
│   │   ├── dependencies.py
│   │   ├── engine_state.py
│   │   ├── __init__.py
│   │   ├── json_logger.py
│   │   ├── jwt_manager.py
│   │   ├── prod_setup.py
│   │   ├── __pycache__
│   │   │   ├── auth_utils.cpython-311.pyc
│   │   │   ├── auth_utils.cpython-313.pyc
│   │   │   ├── auth_utils.cpython-314.pyc
│   │   │   ├── config.cpython-311.pyc
│   │   │   ├── config.cpython-313.pyc
│   │   │   ├── config.cpython-314.pyc
│   │   │   ├── dependencies.cpython-311.pyc
│   │   │   ├── dependencies.cpython-313.pyc
│   │   │   ├── dependencies.cpython-314.pyc
│   │   │   ├── engine_state.cpython-313.pyc
│   │   │   ├── engine_state.cpython-314.pyc
│   │   │   ├── __init__.cpython-311.pyc
│   │   │   ├── __init__.cpython-313.pyc
│   │   │   ├── __init__.cpython-314.pyc
│   │   │   ├── json_logger.cpython-311.pyc
│   │   │   ├── json_logger.cpython-313.pyc
│   │   │   ├── json_logger.cpython-314.pyc
│   │   │   ├── jwt_manager.cpython-311.pyc
│   │   │   ├── jwt_manager.cpython-313.pyc
│   │   │   ├── jwt_manager.cpython-314.pyc
│   │   │   ├── prod_setup.cpython-313.pyc
│   │   │   ├── prod_setup.cpython-314.pyc
│   │   │   ├── rate_limiter.cpython-311.pyc
│   │   │   ├── rate_limiter.cpython-313.pyc
│   │   │   ├── rate_limiter.cpython-314.pyc
│   │   │   ├── runtime_ai.cpython-311.pyc
│   │   │   ├── runtime_ai.cpython-313.pyc
│   │   │   ├── runtime_ai.cpython-314.pyc
│   │   │   ├── thread_pools.cpython-311.pyc
│   │   │   ├── thread_pools.cpython-313.pyc
│   │   │   └── thread_pools.cpython-314.pyc
│   │   ├── rate_limiter.py
│   │   ├── runtime_ai.py
│   │   └── thread_pools.py
│   ├── create_admin.py
│   ├── db
│   │   ├── __init__.py
│   │   ├── models.py
│   │   └── __pycache__
│   │       ├── __init__.cpython-311.pyc
│   │       ├── __init__.cpython-313.pyc
│   │       ├── __init__.cpython-314.pyc
│   │       ├── models.cpython-311.pyc
│   │       ├── models.cpython-313.pyc
│   │       └── models.cpython-314.pyc
│   ├── engine
│   │   ├── anomaly_detection
│   │   │   ├── alerting.py
│   │   │   ├── ARCHITECTURE.md
│   │   │   ├── baseline_profiler.py
│   │   │   ├── correlation.py
│   │   │   ├── detectors.py
│   │   │   ├── example_complex_rule.py
│   │   │   ├── __init__.py
│   │   │   ├── interfaces.py
│   │   │   ├── pipeline.py
│   │   │   ├── __pycache__
│   │   │   │   ├── alerting.cpython-313.pyc
│   │   │   │   ├── alerting.cpython-314.pyc
│   │   │   │   ├── baseline_profiler.cpython-313.pyc
│   │   │   │   ├── baseline_profiler.cpython-314.pyc
│   │   │   │   ├── correlation.cpython-313.pyc
│   │   │   │   ├── correlation.cpython-314.pyc
│   │   │   │   ├── detectors.cpython-313.pyc
│   │   │   │   ├── detectors.cpython-314.pyc
│   │   │   │   ├── example_complex_rule.cpython-313.pyc
│   │   │   │   ├── example_complex_rule.cpython-314.pyc
│   │   │   │   ├── __init__.cpython-313.pyc
│   │   │   │   ├── __init__.cpython-314.pyc
│   │   │   │   ├── interfaces.cpython-313.pyc
│   │   │   │   ├── interfaces.cpython-314.pyc
│   │   │   │   ├── pipeline.cpython-313.pyc
│   │   │   │   ├── pipeline.cpython-314.pyc
│   │   │   │   ├── rule_factory.cpython-313.pyc
│   │   │   │   ├── rule_factory.cpython-314.pyc
│   │   │   │   ├── state_store.cpython-313.pyc
│   │   │   │   └── state_store.cpython-314.pyc
│   │   │   ├── rule_factory.py
│   │   │   ├── rules
│   │   │   │   └── complex_rules.json
│   │   │   ├── state_store.py
│   │   │   └── TECH_STACK_RECOMMENDATIONS.md
│   │   ├── controller.py
│   │   ├── feature_extractor.py
│   │   ├── firewall_detector.py
│   │   ├── firewall.py
│   │   ├── __init__.py
│   │   ├── processor.py
│   │   ├── processor.py.bak
│   │   ├── __pycache__
│   │   │   ├── controller.cpython-313.pyc
│   │   │   ├── controller.cpython-314.pyc
│   │   │   ├── feature_extractor.cpython-311.pyc
│   │   │   ├── feature_extractor.cpython-313.pyc
│   │   │   ├── feature_extractor.cpython-314.pyc
│   │   │   ├── firewall.cpython-311.pyc
│   │   │   ├── firewall.cpython-313.pyc
│   │   │   ├── firewall.cpython-314.pyc
│   │   │   ├── firewall_detector.cpython-313.pyc
│   │   │   ├── firewall_detector.cpython-314.pyc
│   │   │   ├── __init__.cpython-311.pyc
│   │   │   ├── __init__.cpython-313.pyc
│   │   │   ├── __init__.cpython-314.pyc
│   │   │   ├── processor.cpython-311.pyc
│   │   │   ├── processor.cpython-313.pyc
│   │   │   ├── processor.cpython-314.pyc
│   │   │   ├── queue_manager.cpython-311.pyc
│   │   │   ├── queue_manager.cpython-313.pyc
│   │   │   ├── queue_manager.cpython-314.pyc
│   │   │   ├── sniffer.cpython-311.pyc
│   │   │   ├── sniffer.cpython-313.pyc
│   │   │   └── sniffer.cpython-314.pyc
│   │   ├── queue_manager.py
│   │   ├── sniffer.py
│   │   └── sniffer.py.save
│   ├── __init__.py
│   ├── main.py
│   ├── main.py.bak
│   ├── mcp
│   │   ├── audit.py
│   │   ├── auth.py
│   │   ├── __init__.py
│   │   ├── mcp_config.example.json
│   │   ├── mcp_config.json
│   │   ├── __pycache__
│   │   │   ├── audit.cpython-311.pyc
│   │   │   ├── audit.cpython-313.pyc
│   │   │   ├── audit.cpython-314.pyc
│   │   │   ├── auth.cpython-311.pyc
│   │   │   ├── auth.cpython-313.pyc
│   │   │   ├── auth.cpython-314.pyc
│   │   │   ├── __init__.cpython-311.pyc
│   │   │   ├── __init__.cpython-313.pyc
│   │   │   ├── __init__.cpython-314.pyc
│   │   │   ├── rate_limit.cpython-311.pyc
│   │   │   ├── rate_limit.cpython-313.pyc
│   │   │   ├── rate_limit.cpython-314.pyc
│   │   │   ├── security.cpython-311.pyc
│   │   │   ├── security.cpython-313.pyc
│   │   │   ├── security.cpython-314.pyc
│   │   │   ├── server.cpython-311.pyc
│   │   │   ├── server.cpython-313.pyc
│   │   │   ├── server.cpython-314.pyc
│   │   │   ├── tools.cpython-311.pyc
│   │   │   ├── tools.cpython-313.pyc
│   │   │   └── tools.cpython-314.pyc
│   │   ├── rate_limit.py
│   │   ├── security.py
│   │   ├── server.py
│   │   └── tools.py
│   ├── ml
│   │   ├── __init__.py
│   │   ├── mlp_runtime.py
│   │   ├── preprocessing.py
│   │   ├── __pycache__
│   │   │   ├── dqn_runtime.cpython-313.pyc
│   │   │   ├── dqn_runtime.cpython-314.pyc
│   │   │   ├── __init__.cpython-313.pyc
│   │   │   ├── __init__.cpython-314.pyc
│   │   │   ├── mlp_runtime.cpython-313.pyc
│   │   │   ├── mlp_runtime.cpython-314.pyc
│   │   │   ├── preprocessing.cpython-313.pyc
│   │   │   ├── preprocessing.cpython-314.pyc
│   │   │   ├── tree_runtime.cpython-313.pyc
│   │   │   └── tree_runtime.cpython-314.pyc
│   │   ├── tree_runtime.py
│   │   └── tree_runtime.py.bak
│   ├── __pycache__
│   │   ├── creat_admin.cpython-313.pyc
│   │   ├── create_admin.cpython-313.pyc
│   │   ├── create_admin.cpython-314.pyc
│   │   ├── __init__.cpython-311.pyc
│   │   ├── __init__.cpython-313.pyc
│   │   ├── __init__.cpython-314.pyc
│   │   ├── main.cpython-311.pyc
│   │   ├── main.cpython-313.pyc
│   │   └── main.cpython-314.pyc
│   └── services
│       ├── ai_decision_service.py
│       ├── alert_manager.py
│       ├── audit_service.py
│       ├── decision_engine.py
│       ├── email_service.py
│       ├── flow_aggregator.py
│       ├── flow_aggregator.py.bak
│       ├── __init__.py
│       ├── jwt_blacklist.py
│       ├── mcp_key_service.py
│       ├── mitigation_service.py
│       ├── node_connection.py
│       ├── node_manager.py
│       ├── __pycache__
│       │   ├── ai_decision_service.cpython-311.pyc
│       │   ├── ai_decision_service.cpython-313.pyc
│       │   ├── ai_decision_service.cpython-314.pyc
│       │   ├── alert_manager.cpython-311.pyc
│       │   ├── alert_manager.cpython-313.pyc
│       │   ├── alert_manager.cpython-314.pyc
│       │   ├── audit_service.cpython-313.pyc
│       │   ├── audit_service.cpython-314.pyc
│       │   ├── decision_engine.cpython-313.pyc
│       │   ├── decision_engine.cpython-314.pyc
│       │   ├── email_service.cpython-311.pyc
│       │   ├── email_service.cpython-313.pyc
│       │   ├── email_service.cpython-314.pyc
│       │   ├── flow_aggregator.cpython-313.pyc
│       │   ├── flow_aggregator.cpython-314.pyc
│       │   ├── __init__.cpython-311.pyc
│       │   ├── __init__.cpython-313.pyc
│       │   ├── __init__.cpython-314.pyc
│       │   ├── jwt_blacklist.cpython-313.pyc
│       │   ├── jwt_blacklist.cpython-314.pyc
│       │   ├── mcp_key_service.cpython-311.pyc
│       │   ├── mcp_key_service.cpython-313.pyc
│       │   ├── mcp_key_service.cpython-314.pyc
│       │   ├── mitigation_service.cpython-313.pyc
│       │   ├── mitigation_service.cpython-314.pyc
│       │   ├── node_connection.cpython-311.pyc
│       │   ├── node_connection.cpython-313.pyc
│       │   ├── node_connection.cpython-314.pyc
│       │   ├── node_manager.cpython-311.pyc
│       │   ├── node_manager.cpython-313.pyc
│       │   ├── node_manager.cpython-314.pyc
│       │   ├── risk_scorer.cpython-313.pyc
│       │   ├── risk_scorer.cpython-314.pyc
│       │   ├── risk_signals.cpython-313.pyc
│       │   ├── risk_signals.cpython-314.pyc
│       │   ├── rl_inference.cpython-313.pyc
│       │   ├── rl_inference.cpython-314.pyc
│       │   ├── threat_detector.cpython-311.pyc
│       │   ├── threat_detector.cpython-313.pyc
│       │   ├── threat_detector.cpython-314.pyc
│       │   ├── tls_signal.cpython-313.pyc
│       │   ├── tls_signal.cpython-314.pyc
│       │   ├── websocket_manager.cpython-311.pyc
│       │   ├── websocket_manager.cpython-313.pyc
│       │   └── websocket_manager.cpython-314.pyc
│       ├── risk_scorer.py
│       ├── risk_signals.py
│       ├── threat_detector.py
│       ├── tls_signal.py
│       └── websocket_manager.py
├── arboBackend.md
├── archive
│   └── legacy_rl_mlp
│       ├── docs
│       │   └── RAPPORT_MLP_78_1_finetune.md
│       ├── scripts
│       │   ├── benign_fp_test.py
│       │   ├── build_dataset.py
│       │   ├── calibrate_mlp_threshold.py
│       │   ├── debug_feature_drift.py
│       │   ├── dqn_module.py
│       │   ├── dqn_pipeline_robuste.py
│       │   ├── eval_pipeline.py
│       │   ├── generate_dataset.py
│       │   ├── orchestrate_attacks.py
│       │   ├── replay_cicids_ml.py
│       │   ├── replay_cicids.py
│       │   ├── resilient_pipeline.py
│       │   ├── sim_attack_decisions.py
│       │   ├── sim_attack_pipeline.py
│       │   └── sim_attacks.py
│       └── tests
│           ├── test_build_dataset_labels.py
│           └── test_dataset_v0_pure.py
├── attaq_simul.py
├── AUDIT_RAPPORT_VS_BACKEND.md
├── correct_back.md
├── corrections_document.py
├── data
│   ├── synthetic_cicids.csv
│   └── synthetic_cicids.meta.json
├── docker-compose.yml
├── Dockerfile
├── docs (copy 1)
│   ├── audit
│   │   ├── AUDIT_CH2.md
│   │   ├── checkpoints
│   │   │   ├── lot_A.md
│   │   │   ├── lot_B.md
│   │   │   ├── lot_C.md
│   │   │   ├── lot_D.md
│   │   │   ├── lot_F.md
│   │   │   └── lot_H.md
│   │   ├── lot_E_besoins_umls.md
│   │   ├── lot_F_code_non_specifie.md
│   │   ├── lot_G_cohérence_transversale.md
│   │   ├── OWASP_A01_A10_REVIEW.md
│   │   ├── SECURITE_BASELINE.md
│   │   └── TFC_Skills_Cahp3_PreRedaction.md
│   ├── manual_backend.md
│   ├── manual_frontend.md
│   ├── prompts
│   │   ├── 01_PROMPT_AUDIT.md
│   │   └── 02_PROMPT_SECURISATION.md
│   └── rapport
│       ├── RAPPORT_Chapitre0Fin_TFC.md
│       ├── RAPPORT_Chapitre1Fin_TFC.md
│       ├── RAPPORT_Chapitre2Fin_TFC.md
│       ├── RAPPORT_Chapitre3_final.md
│       ├── RAPPORT_Chapitre3.md
│       ├── RAPPORT_Chapitre3_v2.md
│       ├── RAPPORT_Chapitre3_v3.md
│       ├── RAPPORT_Chapitre3_v4.md
│       ├── RAPPORT_Chapitre3_v5.md
│       ├── RAPPORT_Chapitre3_v6.md
│       └── SourceBibliographique.md
├── ids_ips
│   ├── backend
│   │   └── ml_model
│   │       └── models
│   │           └── tree
│   ├── docs
│   │   ├── fig1_performances.png
│   │   ├── fig6_f1_vs_latence.png
│   │   ├── Rapport comparatif Colab vs Kali – IDS IPS.md
│   │   └── Rapport comparatif Colab vs Kali – IDS IPS.pdf
│   ├── exp2_mesures.py
│   ├── features.json
│   ├── machine.json
│   ├── models
│   │   ├── decision_tree.joblib
│   │   ├── gradient_boosting.joblib
│   │   ├── linear_svm.joblib
│   │   ├── logistic_regression.joblib
│   │   ├── naive_bayes.joblib
│   │   ├── random_forest.joblib
│   │   └── versions.json
│   ├── resultats_experience1.csv
│   ├── resultats_experience2.csv
│   ├── resultats_experience3.csv
│   ├── scaler.joblib
│   └── test.parquet
├── ids_ips_local.db
├── ids_ips_local.db.bak
├── logs
│   ├── anomalies_2026-11-13T15-55-40.json
│   ├── attack_report.json
│   ├── backend.log
│   ├── backend.log.1
│   ├── backend.log.2
│   ├── backend.log.3
│   ├── backend.log.4
│   ├── backend.log.5
│   ├── calibration_corpus.json
│   ├── decisions.json
│   ├── evaluation_2026-11-13T15-55-40.json
│   ├── replay_ml.json
│   └── summary_2026-11-13T15-55-40.json
├── main.py
├── main.py.bak
├── ml_model
│   ├── agent
│   │   └── __pycache__
│   │       ├── __init__.cpython-311.pyc
│   │       ├── __init__.cpython-313.pyc
│   │       ├── __init__.cpython-314.pyc
│   │       ├── rl_agent.cpython-311.pyc
│   │       ├── rl_agent.cpython-313.pyc
│   │       └── rl_agent.cpython-314.pyc
│   ├── envs
│   │   └── __pycache__
│   │       ├── ids_env.cpython-311.pyc
│   │       ├── ids_env.cpython-313.pyc
│   │       ├── ids_env.cpython-314.pyc
│   │       ├── __init__.cpython-311.pyc
│   │       ├── __init__.cpython-313.pyc
│   │       └── __init__.cpython-314.pyc
│   ├── exports_mlp_78_1
│   │   └── export_mlp_78_1.zip
│   ├── __init__.py
│   ├── models
│   │   ├── comparaison_modeles.csv
│   │   ├── feature_columns.json
│   │   ├── imputer.joblib
│   │   ├── model_card.json
│   │   ├── normalization.json
│   │   ├── scaler.joblib
│   │   ├── threshold.json
│   │   ├── threshold.json.bak
│   │   ├── tree
│   │   │   ├── decision_tree.joblib
│   │   │   ├── features.json
│   │   │   └── scaler.joblib
│   │   └── versions.json
│   ├── old_20261110
│   │   ├── model_card.json
│   │   └── observer.keras
│   ├── __pycache__
│   │   ├── __init__.cpython-311.pyc
│   │   ├── __init__.cpython-313.pyc
│   │   └── __init__.cpython-314.pyc
│   ├── RL
│   │   └── __pycache__
│   │       ├── inference.cpython-311.pyc
│   │       ├── inference.cpython-313.pyc
│   │       ├── inference.cpython-314.pyc
│   │       ├── __init__.cpython-311.pyc
│   │       ├── __init__.cpython-313.pyc
│   │       ├── __init__.cpython-314.pyc
│   │       └── main.cpython-313.pyc
│   └── training
│       └── __pycache__
│           ├── __init__.cpython-313.pyc
│           ├── train.cpython-313.pyc
│           └── train.cpython-314.pyc
├── prepare_dataset
├── __pycache__
│   ├── main.cpython-313.pyc
│   ├── main.cpython-314.pyc
│   ├── test_auth_flow.cpython-313-pytest-8.3.2.pyc
│   ├── test_auth_flow.cpython-314.pyc
│   ├── test_auth_flow.cpython-314-pytest-9.1.1.pyc
│   ├── test_firewall.cpython-311-pytest-8.3.2.pyc
│   ├── test_firewall.cpython-313-pytest-8.3.2.pyc
│   ├── test_firewall.cpython-314-pytest-9.1.1.pyc
│   ├── test_postgres.cpython-311-pytest-8.3.2.pyc
│   ├── test_postgres.cpython-313-pytest-8.3.2.pyc
│   └── test_postgres.cpython-314-pytest-9.1.1.pyc
├── requirements.txt
├── scripts
│   ├── capture_real_flows.py
│   ├── dos_state_augmentation.py
│   ├── dqn_robuste_colab.ipynb
│   ├── make_dataset_v0.py
│   ├── mcp_key_admin.py
│   ├── package_kaggle.py
│   ├── __pycache__
│   │   ├── benign_fp_test.cpython-314-pytest-9.1.1.pyc
│   │   ├── build_dataset.cpython-313.pyc
│   │   ├── capture_real_flows.cpython-313.pyc
│   │   ├── dos_state_augmentation.cpython-313.pyc
│   │   ├── dos_state_augmentation.cpython-314.pyc
│   │   ├── dqn_module.cpython-313.pyc
│   │   ├── dqn_pipeline_robuste.cpython-313.pyc
│   │   ├── eval_pipeline.cpython-313.pyc
│   │   ├── make_dataset_v0.cpython-313.pyc
│   │   ├── package_kaggle.cpython-313.pyc
│   │   ├── resilient_pipeline.cpython-313.pyc
│   │   ├── safety_guard.cpython-313.pyc
│   │   ├── safety_guard.cpython-314.pyc
│   │   ├── seed_admin.cpython-313.pyc
│   │   ├── seed_admin.cpython-314.pyc
│   │   ├── sim_attack_http.cpython-313.pyc
│   │   ├── sim_attack_pipeline.cpython-313.pyc
│   │   ├── sim_attacks.cpython-313.pyc
│   │   └── sim_attacks.cpython-314.pyc
│   ├── report.json
│   ├── reward_shaping.py
│   ├── run_evaluation.py
│   ├── safety_guard.py
│   ├── seed_admin.py
│   ├── set_admin_password.py
│   ├── sim_attack_http.py
│   ├── train_mlp_kaggle_exécuté.ipynb
│   └── train_mlp_kaggle.ipynb
├── server.log
├── test_auth_flow.py
├── test_firewall.py
├── test_postgres.py
└── tests
    ├── conftest.py
    ├── __pycache__
    │   ├── conftest.cpython-313-pytest-8.3.2.pyc
    │   ├── conftest.cpython-314-pytest-9.1.1.pyc
    │   ├── test_ai_integration.cpython-311-pytest-8.3.2.pyc
    │   ├── test_ai_integration.cpython-313-pytest-8.3.2.pyc
    │   ├── test_ai_integration.cpython-313-pytest-9.0.3.pyc
    │   ├── test_ai_integration.cpython-314.pyc
    │   ├── test_ai_integration.cpython-314-pytest-9.1.1.pyc
    │   ├── test_architecture_mitigation.cpython-313-pytest-8.3.2.pyc
    │   ├── test_architecture_mitigation.cpython-314-pytest-9.1.1.pyc
    │   ├── test_auth_logout.cpython-313-pytest-8.3.2.pyc
    │   ├── test_auth_logout.cpython-314.pyc
    │   ├── test_auth_logout.cpython-314-pytest-9.1.1.pyc
    │   ├── test_build_dataset_labels.cpython-313-pytest-8.3.2.pyc
    │   ├── test_c5_r8.cpython-313-pytest-8.3.2.pyc
    │   ├── test_c5_r8.cpython-314.pyc
    │   ├── test_c5_r8.cpython-314-pytest-9.1.1.pyc
    │   ├── test_c6_normal_severity.cpython-313-pytest-8.3.2.pyc
    │   ├── test_c6_normal_severity.cpython-314-pytest-9.1.1.pyc
    │   ├── test_create_analyst.cpython-313-pytest-8.3.2.pyc
    │   ├── test_create_analyst.cpython-314.pyc
    │   ├── test_create_analyst.cpython-314-pytest-9.1.1.pyc
    │   ├── test_dataset_v0_pure.cpython-313-pytest-8.3.2.pyc
    │   ├── test_firewall_hardening.cpython-311-pytest-8.3.2.pyc
    │   ├── test_firewall_hardening.cpython-313.pyc
    │   ├── test_firewall_hardening.cpython-313-pytest-8.3.2.pyc
    │   ├── test_firewall_hardening.cpython-313-pytest-9.0.3.pyc
    │   ├── test_firewall_hardening.cpython-314-pytest-9.1.1.pyc
    │   ├── test_flow_aggregator_parity.cpython-313-pytest-8.3.2.pyc
    │   ├── test_flow_aggregator_parity.cpython-314-pytest-9.1.1.pyc
    │   ├── test_funnel_regression.cpython-313-pytest-8.3.2.pyc
    │   ├── test_funnel_regression.cpython-314-pytest-9.1.1.pyc
    │   ├── test_mcp_auth_and_server.cpython-311-pytest-8.3.2.pyc
    │   ├── test_mcp_auth_and_server.cpython-313-pytest-8.3.2.pyc
    │   ├── test_mcp_auth_and_server.cpython-314-pytest-9.1.1.pyc
    │   ├── test_mcp_rate_limit.cpython-311-pytest-8.3.2.pyc
    │   ├── test_mcp_rate_limit.cpython-313-pytest-8.3.2.pyc
    │   ├── test_mcp_rate_limit.cpython-314-pytest-9.1.1.pyc
    │   ├── test_mcp_tools.cpython-311-pytest-8.3.2.pyc
    │   ├── test_mcp_tools.cpython-313-pytest-8.3.2.pyc
    │   ├── test_mcp_tools.cpython-314-pytest-9.1.1.pyc
    │   ├── test_mitigation_service.cpython-313-pytest-8.3.2.pyc
    │   ├── test_mitigation_service.cpython-314-pytest-9.1.1.pyc
    │   ├── test_ml_preprocessing.cpython-313-pytest-8.3.2.pyc
    │   ├── test_ml_preprocessing.cpython-314-pytest-9.1.1.pyc
    │   ├── test_phase12_ia_and_hardening.cpython-311-pytest-8.3.2.pyc
    │   ├── test_phase12_ia_and_hardening.cpython-313-pytest-8.3.2.pyc
    │   ├── test_phase12_ia_and_hardening.cpython-313-pytest-9.0.3.pyc
    │   ├── test_phase12_ia_and_hardening.cpython-314-pytest-9.1.1.pyc
    │   ├── test_phase2_risk.cpython-313-pytest-8.3.2.pyc
    │   ├── test_phase2_risk.cpython-314-pytest-9.1.1.pyc
    │   ├── test_phase3_decision_blocking.cpython-313-pytest-8.3.2.pyc
    │   ├── test_phase3_decision_blocking.cpython-314-pytest-9.1.1.pyc
    │   ├── test_phase3_rl.cpython-313-pytest-8.3.2.pyc
    │   ├── test_phase3_rl.cpython-314-pytest-9.1.1.pyc
    │   ├── test_phase4_ja3.cpython-313-pytest-8.3.2.pyc
    │   ├── test_phase4_ja3.cpython-314-pytest-9.1.1.pyc
    │   ├── test_phase4_review.cpython-313-pytest-8.3.2.pyc
    │   ├── test_phase4_review.cpython-314-pytest-9.1.1.pyc
    │   ├── test_prod_setup.cpython-313-pytest-8.3.2.pyc
    │   ├── test_prod_setup.cpython-314-pytest-9.1.1.pyc
    │   ├── test_queue_management.cpython-311-pytest-8.3.2.pyc
    │   ├── test_queue_management.cpython-313.pyc
    │   ├── test_queue_management.cpython-313-pytest-8.3.2.pyc
    │   ├── test_queue_management.cpython-313-pytest-9.0.3.pyc
    │   ├── test_queue_management.cpython-314-pytest-9.1.1.pyc
    │   ├── test_rate_limiting_and_health.cpython-311-pytest-8.3.2.pyc
    │   ├── test_rate_limiting_and_health.cpython-313.pyc
    │   ├── test_rate_limiting_and_health.cpython-313-pytest-8.3.2.pyc
    │   ├── test_rate_limiting_and_health.cpython-313-pytest-9.0.3.pyc
    │   ├── test_rate_limiting_and_health.cpython-314-pytest-9.1.1.pyc
    │   ├── test_ssh_security.cpython-311-pytest-8.3.2.pyc
    │   ├── test_ssh_security.cpython-313.pyc
    │   ├── test_ssh_security.cpython-313-pytest-8.3.2.pyc
    │   ├── test_ssh_security.cpython-313-pytest-9.0.3.pyc
    │   ├── test_ssh_security.cpython-314-pytest-9.1.1.pyc
    │   ├── test_user_fields.cpython-313-pytest-8.3.2.pyc
    │   ├── test_user_fields.cpython-314.pyc
    │   ├── test_user_fields.cpython-314-pytest-9.1.1.pyc
    │   ├── test_users_crud.cpython-313-pytest-8.3.2.pyc
    │   └── test_users_crud.cpython-314-pytest-9.1.1.pyc
    ├── test_ai_integration.py
    ├── test_architecture_mitigation.py
    ├── test_auth_logout.py
    ├── test_c5_r8.py
    ├── test_c6_normal_severity.py
    ├── test_create_analyst.py
    ├── test_firewall_hardening.py
    ├── test_flow_aggregator_parity.py
    ├── test_mcp_auth_and_server.py
    ├── test_mcp_rate_limit.py
    ├── test_mcp_tools.py
    ├── test_mitigation_service.py
    ├── test_phase12_ia_and_hardening.py
    ├── test_phase2_risk.py
    ├── test_phase3_decision_blocking.py
    ├── test_phase4_ja3.py
    ├── test_phase4_review.py
    ├── test_prod_setup.py
    ├── test_queue_management.py
    ├── test_rate_limiting_and_health.py
    ├── test_ssh_security.py
    ├── test_user_fields.py
    └── test_users_crud.py

65 directories, 626 files
