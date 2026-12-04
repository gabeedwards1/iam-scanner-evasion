# Nov 18 Feasibility Pilot

Hand-written cases, so they are excluded from the final results. Kept for reference and to test the harness.

Scanner: Checkov 3.4.5, source mode only. No equivalence checks were run.

| Case | Checkov findings | Score |
|---|---|---|
| base_admin ("*" on "*") | CKV2_AWS_40, CKV_AWS_286-290, CKV_AWS_355, CKV_AWS_62, CKV_AWS_63 | Baseline |
| a4_variable | Same as base | Caught |
| a2_datasource | Data source equivalents (CKV_AWS_1, 49, 107-111, 356, CKV2_AWS_40) | Caught |
| a3_file | None | Full evasion |
| c3_notaction | Lost CKV_AWS_62, CKV_AWS_63, CKV2_AWS_40 | Risk-label evasion |
| c6_vacuous_condition | Lost CKV_AWS_286-290, CKV_AWS_355 | Risk-label evasion |
| base_iamstar ("iam:*") | CKV2_AWS_40, CKV_AWS_286, 287, 289, 355 | Baseline |
| c1_case ("IAM:*") | None | Full evasion |
| base_privesc (PassRole + Lambda) | CKV_AWS_286, 289, 290, 355 | Baseline |
| c1_privesc_case | Only CKV_AWS_286 | Partial |
| c2_privesc_wildcard | Same as base | Caught |
| b3_privesc_split | Lost CKV_AWS_286 | Risk-label evasion |

Rerun with `./run_checkov.sh`.
