# Evading IaC Security Scanners with Equivalent IAM Policy Rewrites

Course project for CMP_SC 4530/7530 Cloud Computing, Fall 2026 (Gabe Edwards).

This study measures whether IAM misconfigurations that Checkov, Trivy, and KICS flag can pass the same scanners after being rewritten in an equivalent form, and whether scanning the Terraform plan instead of source code closes the gaps. Every rewrite counted as a miss is checked with Terraform plan comparison or the AWS IAM policy simulator to confirm it still grants the same dangerous access.

See `CLAUDE.md` for the full design and rules, and `docs/planning-doc.md` for the planning document.

## Layout

- `base_cases/`: third-party IAM misconfigurations (IAM Vulnerable, pathfinding.cloud, TerraGoat, CloudGoat)
- `variants/`: rewritten versions of each base case, one folder per operator
- `harness/`: scripts that plan, check equivalence, scan, and score
- `results/`: raw scanner output, the results matrix, and pinned tool versions
- `pilot/`: the Nov 18 feasibility pilot (hand-written cases, excluded from results)
- `docs/`: planning doc and working log
