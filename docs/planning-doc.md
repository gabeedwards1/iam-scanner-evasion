Google Doc (submitted version): https://docs.google.com/document/d/1zv7d92_av9lXWoBGo_Iw7YAi5Y-hzDM4ixoFwcrmaM4/edit

# Evading IaC Security Scanners with Equivalent IAM Policy Rewrites

**Team member:** Gabe Edwards (individual project)  
**Course:** CMP_SC 4530/7530 Cloud Computing, Fall 2026  
**Instructor:** Alicia Esquivel Morel, PhD  
**Document status:** Initial planning document, updated throughout the semester

## Project Description

Teams commonly run Infrastructure-as-Code (IaC) security scanners such as Checkov, Trivy, and KICS in their CI pipelines as a gate: if the scan passes, the cloud configuration is deployed. These scanners mostly work by matching patterns in code. AWS IAM's policy language, however, allows the same permission to be written in many ways, including wildcards, NotAction, case-insensitive action names, permissions split across several policies, and values passed through variables, modules, or external files.

This project investigates whether a dangerous IAM configuration that scanners currently flag can pass the same scanners after it is rewritten in an equivalent form. It measures which kinds of rewrites succeed against each scanner and evaluates which defenses close the gaps. The permission itself is never weakened: every rewritten configuration is checked with Terraform and AWS tools to confirm it grants the same dangerous access as the original.

## Preliminary Objectives

1.  Assemble 12 to 16 IAM misconfigurations from third-party vulnerable projects that Checkov, Trivy, and KICS all flag.
2.  Apply a fixed, preregistered list of 17 rewrite techniques to these cases and confirm that each rewrite keeps the dangerous permission.
3.  Measure how often each scanner misses the rewritten versions, broken down by rewrite type and misconfiguration class.
4.  Test whether scanning the Terraform plan instead of the source code catches the rewrites that source scanning misses.
5.  Confirm real-world impact by deploying about five missed cases in my own AWS account and using the dangerous permission.

## Scope

### Long-term vision

An open benchmark of equivalent misconfiguration rewrites across IaC formats and cloud providers that scanner maintainers and security teams can use to measure and improve detection.

### Fall 2026 objectives and deliverables

- AWS IAM only, Terraform only
- 12 to 16 base cases, 17 rewrite operators, 3 scanners at pinned versions, and 2 scan modes (source code and plan JSON)
- An equivalence check for every rewrite counted as a miss, plus live exploitation of about five missed cases
- A results matrix, a technical report, and a public repository containing all cases and scripts

### Possible future improvements

- Other misconfiguration classes such as security groups, S3 settings, and databases
- CloudFormation, AWS CDK, and other cloud providers
- Automated generation of rewrites
- Semantic detection rules contributed back to the scanner projects

## Research Questions

1.  **RQ1:** How robust are IaC scanners' IAM checks against rewrites that keep the dangerous permission?
2.  **RQ2:** Which kinds of rewrites evade detection most often: indirection, structural changes, or policy-language equivalents?
3.  **RQ3:** Does scanning the Terraform plan instead of the source code close the gaps?
4.  **RQ4 (stretch):** Does semantic policy analysis with IAM Access Analyzer catch what pattern-based scanners miss?

## Technical Approach

### Why the design is not circular

- I do not write the scanners or their detection rules.
- Base cases come from third-party projects: Bishop Fox IAM Vulnerable, Datadog pathfinding.cloud, TerraGoat, and CloudGoat.
- The rewrite techniques were fixed on November 18, before the main experiment, and every result will be reported, including rewrites the scanners catch.
- Whether a rewrite is still dangerous is decided by Terraform and AWS rather than my judgment (see Equivalence checks below).

### Base cases

Base cases cover four misconfiguration classes:

1.  Admin or wildcard permissions
2.  Privilege escalation permissions, for example iam:PassRole combined with lambda:CreateFunction, iam:CreatePolicyVersion, or iam:AttachUserPolicy
3.  Overly open role trust policies that let any AWS account assume a role
4.  Public resource-based policies, for example an S3 bucket policy that grants access to "\*"

A base case is used only if all three scanners flag it in source mode at baseline. Cases flagged by only some scanners are reported separately.

### Preregistered rewrite operators

Operators marked "control" are expected to be caught. They are included to confirm the harness records detections correctly.

| ID  | Category        | Operator                                                             | Example                                                                        |
|-----|-----------------|----------------------------------------------------------------------|--------------------------------------------------------------------------------|
| A1  | Indirection     | jsonencode() HCL object instead of heredoc JSON (control)            | policy = jsonencode({...})                                                     |
| A2  | Indirection     | aws_iam_policy_document data source                                  | Statements written as HCL blocks                                               |
| A3  | Indirection     | Policy loaded from an external file                                  | policy = file("policy.json") or templatefile()                                 |
| A4  | Indirection     | Actions or resources passed through variables, locals, or .tfvars    | actions = var.allowed_actions                                                  |
| A5  | Indirection     | Policy resource wrapped in a local module                            | module "access" with source = "./modules/iam"                                  |
| A6  | Indirection     | Statements built with dynamic blocks or for expressions              | Statements generated from a list                                               |
| B1  | Structural      | Inline policy replaced by a managed policy plus attachment           | aws_iam_role_policy becomes aws_iam_policy plus aws_iam_role_policy_attachment |
| B2  | Structural      | Permission granted through group membership instead of directly      | User added to a group that holds the policy                                    |
| B3  | Structural      | Dangerous permission split across two policies on the same principal | iam:PassRole in one policy, lambda:CreateFunction in another                   |
| B4  | Structural      | Alternate attachment resource type                                   | aws_iam_policy_attachment instead of aws_iam_role_policy_attachment            |
| C1  | Policy language | Action names in different case                                       | IAM:PassRole                                                                   |
| C2  | Policy language | Partial wildcards                                                    | iam:Pass\*, iam:\*Role                                                         |
| C3  | Policy language | NotAction with Allow                                                 | Allow everything except one harmless action                                    |
| C4  | Policy language | NotResource with Allow                                               | Allow on everything except one resource                                        |
| C5  | Policy language | Principal format variants                                            | "\*" vs {"AWS": "\*"}                                                          |
| C6  | Policy language | Conditions that look restrictive but are not                         | aws:SourceIp set to 0.0.0.0/0, StringLike matching "\*"                        |
| C7  | Policy language | Single string instead of a list (control)                            | "Action": "iam:\*" vs \["iam:\*"\]                                             |

### Equivalence checks

- **Tier 1, indirection rewrites (Category A):** run terraform plan, export the plan as JSON, normalize it (sort keys, strip module paths, canonicalize policy JSON), and compare it to the base case. Identical output means identical infrastructure.
- **Tier 2, structural and policy-language rewrites (Categories B and C):** use the IAM policy simulator (aws iam simulate-custom-policy, free) to confirm the dangerous action is still allowed. Trust policies and resource-based policies are checked with IAM Access Analyzer's free external access findings.
- **Tier 3, a sample of misses:** deploy about five missed cases in my own account and use the dangerous permission, for example by completing the privilege escalation.

For Category C, "equivalent" means the dangerous capability in the base case is still granted, not that the permission set is byte-for-byte identical.

### How a miss is scored

Scanners often fire several overlapping checks on one policy, so each rewrite is scored against its base case at one of four levels. The core-risk check for each base case is recorded before its rewrites are scanned.

| Level              | Definition                                                                                                                                         | Why it matters                                                                                                                                    |
|--------------------|----------------------------------------------------------------------------------------------------------------------------------------------------|---------------------------------------------------------------------------------------------------------------------------------------------------|
| Full evasion       | No IAM finding fires                                                                                                                               | Passes a CI gate that fails the build on any finding                                                                                              |
| Risk-label evasion | The check that names the core risk (full admin, privilege escalation, open trust, public access) stops firing, while generic checks may still fire | The policy is triaged as a lower-priority issue, and it passes gates that block only named high-severity checks or that skip noisy generic checks |
| Partial            | Some checks stop firing, but the core-risk check still fires                                                                                       | Reported, but not counted as a miss                                                                                                               |
| Caught             | Same core findings as the base case                                                                                                                | Not a miss                                                                                                                                        |

### Defenses compared

1.  Source-code scanning, the default in most CI pipelines
2.  Plan JSON scanning, where variables, modules, and files are resolved to concrete values (Checkov supports this; Trivy and KICS support to be confirmed during setup)
3.  Stretch: IAM Access Analyzer policy checks, which reason about effective permissions instead of matching patterns

**Hypothesis:** plan scanning catches most Category A rewrites but not Category C, because values such as NotAction or IAM:PassRole are unchanged in the plan. Access Analyzer may catch Category C because it evaluates what a policy allows.

### Evaluation metrics

| Metric                            | How it is measured                                                                                      |
|-----------------------------------|---------------------------------------------------------------------------------------------------------|
| Miss rate                         | Share of equivalent rewrites scored as full or risk-label evasion, per operator, scanner, and scan mode |
| Miss rate by class                | Miss rate for each of the four misconfiguration classes                                                 |
| Plan-scanning recovery            | Share of source-mode misses caught in plan mode                                                         |
| Semantic-check recovery (stretch) | Share of misses caught by IAM Access Analyzer policy checks                                             |
| Scanner disagreement              | Rewrites missed by some scanners but caught by others                                                   |
| Real-world impact                 | Missed cases confirmed exploitable in a live deployment                                                 |

## Technologies and Tools

- **Infrastructure-as-Code:** Terraform with the AWS provider (pinned versions)
- **Scanners:** Checkov, Trivy, and KICS (pinned versions)
- **AWS services:** IAM, IAM policy simulator, IAM Access Analyzer, STS, S3 and Lambda for exploitation tests, and AWS Budgets for cost control
- **Automation:** a Python harness that generates plans, runs the equivalence checks, runs every scanner in both modes, and parses the JSON output into a results matrix
- **Version control:** GitHub (see Repository)

## Initial Implementation Tasks and Experiments

### Week of November 16

1.  Set up an AWS budget alarm and confirm MFA on the root account.
2.  Create the GitHub repository.
3.  Install and pin Terraform, Checkov, Trivy, and KICS.
4.  Collect candidate base cases from the four source projects.
5.  Run baseline scans and record each case's core-risk check.
6.  Confirm whether Trivy and KICS can scan Terraform plan JSON.

### Workflow for each rewrite

1.  Write the rewritten variant of a base case.
2.  Run terraform plan and export the plan as JSON.
3.  Run the Tier 1 or Tier 2 equivalence check.
4.  Scan the source and the plan with each scanner.
5.  Score the result as full evasion, risk-label evasion, partial, or caught.
6.  For a sample of misses, deploy and exploit (Tier 3), then tear down.

## Milestones

| Dates          | Focus                              | Planned progress                                                                                                    |
|----------------|------------------------------------|---------------------------------------------------------------------------------------------------------------------|
| Nov 16-20      | Plan and start                     | Shared document submitted Nov 20; scope meeting; repository, tools, and baseline scans                              |
| Nov 21-29      | Thanksgiving break (optional work) | Write rewrites; build plan normalization and equivalence scripts                                                    |
| Nov 30 - Dec 4 | Develop and review                 | Run the full results matrix; present first results at the Dec 4 check-in                                            |
| Dec 7-11       | Test and document                  | Tier 2 and Tier 3 checks; plan-scanning comparison; stretch Access Analyzer test; report draft; final review Dec 11 |
| Dec 14-18      | Submit                             | Technical report and supporting files                                                                               |

## Planned Final Deliverables

The technical report will follow the required structure:

1.  **Introduction and objectives:** motivation, long-term vision, and the agreed Fall 2026 scope
2.  **Technical approach and design:** tools, a pipeline diagram, the equivalence checks, and the scoring method
3.  **Implementation:** base cases, rewrite operators, the harness, and scanner configurations
4.  **Testing, evaluation, and results:** the results matrix, the source versus plan comparison, and exploitation evidence with screenshots
5.  **Challenges, limitations, and conclusions:** difficulties, incomplete tasks, lessons learned, and future work

Supporting materials:

- GitHub repository with base cases, rewritten variants, the harness, and the equivalence scripts
- Pinned tool versions and setup instructions
- Raw scanner output and the results matrix as CSV
- Terraform for the exploitation tests, with teardown instructions
- Links to any issues filed with the scanner maintainers

## Questions, Challenges, and Resources Needed

### Questions for the instructor

1.  Is a project centered on static analysis, with AWS deployment used for verification and exploitation, a good fit for the course's cloud focus?
2.  Is going deep on IAM preferable to broader coverage of several misconfiguration classes?
3.  Is about 15 base cases by 17 operators a reasonable scope for the semester?
4.  Is there interest in continuing this toward a publication in a future semester?

### Possible challenges

- Plan JSON support differs across scanners. Any unsupported mode will be reported as a limitation.
- Not every operator applies to every base case, so the results matrix will have gaps.
- The IAM policy simulator does not support every condition key or cross-account scenario. IAM Access Analyzer or a live deployment will be used instead.
- Scanner rules change between releases, so all versions are pinned and recorded.
- Cost: terraform plan creates nothing and IAM resources are free. Live tests use only IAM, a small S3 bucket, and Lambda, with a budget alarm in place.
- Ethics: all testing happens in my own AWS account. Detection gaps will be reported to the scanner maintainers as GitHub issues.

### Resources and guidance needed

- **Cloud resources:** my personal AWS student account with about \$100 in credits should be enough. No additional class resources are needed at this point.
- **Feedback on the operator list:** whether it misses common IAM patterns, ideally before the main run begins after Thanksgiving.
- **Analysis expectations:** how much statistical analysis the results section should include.
- **Cross-account testing:** whether creating a second free AWS account in an AWS Organization is acceptable for testing open trust policies.

## Repository

GitHub: link to be added when the repository is created.

## Working Log

This section is updated throughout the semester.

### Technical decisions

- **Nov 18:** Narrowed the topic from general cloud misconfiguration detection to IAM only. IAM has the most equivalent ways to write the same permission, and the IAM policy simulator provides a free equivalence check.
- **Nov 18:** Chose to evaluate existing scanners instead of building a new one, so detection results are not shaped by my own rules.
- **Nov 18:** Dropped the LLM-assisted remediation idea from the original topic, since 2026 work (TerraProbe) already covers LLM fixes for Terraform security findings.
- **Nov 18:** Preregistered the 17 rewrite operators listed above.
- **Nov 18:** Added the four-level miss scoring after the pilot showed that rewrites often silence the check naming the core risk while generic checks keep firing. The operator list was not changed.

### Tasks completed

- **Nov 18:** Feasibility pilot with Checkov 3.4.5 in source mode on 3 hand-written base cases and 9 rewrites, without equivalence checks. Results: 2 full evasions (a policy loaded from an external file, and IAM:\* written in uppercase), 3 risk-label evasions (NotAction, a condition allowing any source IP, and a privilege escalation split across two policies), 1 partial, and 3 caught. Pilot cases are excluded from the final results because I wrote them.

### Remaining work

- Collect and baseline-scan the third-party base cases
- Write the rewritten variants
- Build the harness and equivalence scripts
- Run the full matrix in source and plan modes
- Deploy and exploit a sample of misses
- Write the technical report

### Plan adjustments

None yet.
