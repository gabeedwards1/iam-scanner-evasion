# Evading IaC Security Scanners with Equivalent IAM Policy Rewrites

**Technical report.** Gabe Edwards (individual project), CMP_SC 4530/7530 Cloud Computing, Fall 2026. Instructor: Alicia Esquivel Morel, PhD.
Repository: github.com/gabeedwards1/iam-scanner-evasion. December 2026.

## Abstract

IaC security scanners like Checkov are often used as a CI gate for Terraform, and they mostly recognize a dangerous IAM policy by its shape. I tested whether an IAM policy that Checkov flags as privilege escalation can get past it after being rewritten into a form that grants the same access. I took 4 privilege escalation policies from Bishop Fox's IAM Vulnerable project, applied 14 preregistered rewrites to each, and confirmed with Terraform plan comparison and the AWS IAM policy simulator that all 56 rewritten configurations still grant the dangerous access. This verification is static: nothing was deployed to AWS. Scanning the Terraform source, Checkov missed 5 of the 14 rewrites. Scanning the Terraform plan fixed two of them, where Checkov had silently failed to read the policy. The other three got past Checkov in both modes, because Checkov reads them correctly and judges them safe. Each miss is traced to a specific rule in Checkov's code. As an extension, I ran the same rewrites through Trivy and KICS: each had different blind spots, but all three scanners together, in both modes, caught every rewrite.

## 1. Introduction and objectives

### Motivation

Many teams run IaC security scanners like Checkov as a CI gate: if the scan passes, the Terraform ships. These scanners mostly match patterns in the code. AWS IAM, though, lets you write the same permission many ways: wildcards, `NotAction`, different letter case, a permission split across two policies, or values pulled in through variables, modules, and files. So the question is: **can an insider sneak a dangerous IAM policy past a CI scanner by rewriting it in an equivalent form, and what stops them?**

### Background

- **IAM policies.** An IAM policy is a JSON document listing which actions (like `lambda:CreateFunction`) a user or role may perform on which resources. A principal's permissions are the combination of every policy that reaches it, directly or through a group.
- **Privilege escalation through `iam:PassRole`.** `iam:PassRole` lets a principal hand an existing role to an AWS service. Combined with `lambda:CreateFunction`, the principal can create a Lambda function that runs as a more powerful role, invoke it, and do whatever that role can do. Neither action looks dangerous alone, which is why scanners have checks for the combination. All 4 cases in this study are this kind of escalation.
- **Terraform source vs plan.** Source is the `.tf` code a developer writes, with variables, modules, and functions. `terraform plan` works out the concrete resources, and `terraform show -json` exports them as plan JSON with everything resolved. Scanners can read either.
- **Scanner checks.** Each check is a rule looking for a pattern, such as "an Allow statement with `iam:PassRole` and `lambda:CreateFunction` on resource `*`". A rewrite that changes the pattern without changing what AWS allows can stop the check from firing.

### Research questions

- **RQ1:** How robust are IaC scanners' IAM checks against rewrites that keep the dangerous permission?
- **RQ2:** Which kinds of rewrites evade most: indirection (A), structural (B), or policy-language (C)?
- **RQ3:** Does scanning the Terraform plan JSON instead of the source close the gaps?
- **RQ4 (stretch):** Does IAM Access Analyzer catch what pattern scanners miss?

RQ1 to RQ3 are answered for Checkov. Trivy, KICS, and the Access Analyzer observation are reported as extensions.

### Agreed scope and response to feedback

The long-term goal is an open benchmark of equivalent misconfiguration rewrites that scanner maintainers and security teams can use. The planning document proposed 12 to 16 base cases, 17 operators, three scanners, and live exploitation in AWS. After reviewing it, the instructor narrowed the semester scope: focus on Checkov and Terraform, about 3 to 5 representative misconfigurations with a small set of rewrites, verify equivalence with plan comparison and policy simulation, use a simple Python workflow that writes a CSV, and explain the results, without live exploitation, extra AWS accounts, or cross-account testing. The progress check-in feedback asked me to validate and document the completed work rather than add experiments. The table shows where each point is addressed.

| Feedback | How it was addressed |
|---|---|
| *Planning document:* focus on Checkov and Terraform, 3 to 5 cases, a small set of rewrites | 4 base cases, 14 rewrites each (56 configurations), source and plan mode. Trivy and KICS are kept as a clearly marked extension (section 4.3) |
| *Planning document:* verify equivalence with plan comparison and policy simulation, and explain what each verifies and its limits | Section 2, "Equivalence checks" and "What was verified, and what was not" |
| *Planning document:* a simple Python workflow that writes a CSV | `harness/`, which writes `results/matrix.csv` (section 3) |
| *Planning document:* original, rewrite, findings, and equivalence result per case; a summary table; explain why | Appendix A, and the per-operator table in section 4.2, each miss traced to Checkov's code |
| *Planning document:* avoid live exploitation, extra accounts, and cross-account testing | Followed. Nothing was deployed; the only AWS calls are two free, read-only APIs in my own account |
| *Check-in:* make methodology, results, and conclusions clear and consistent | Every number in the report was re-derived from the result files for this version |
| *Check-in:* make sure someone else can reproduce the work from the repository | The repository was cloned fresh and rebuilt from the README alone (section 3, "Reproducibility check") |
| *Check-in:* separate what Terraform and IAM simulation verified from what actual AWS deployment would test | Section 2, "What was verified, and what was not", and the wording of section 4.1 |
| *Check-in:* explain the limits of four privilege escalation cases from one source | Section 5, "Limitations" |
| *Check-in:* no additional experiments | None added. Two checks that had been run without saving their output were re-run and recorded (sections 4.1 and 4.2) |

## 2. Technical approach and design

### Tools, cloud services, and threat model

Terraform 1.17.3 with the AWS provider 6.75.0 defines the configurations and produces plan JSON, offline, so nothing is created in AWS. Checkov 3.4.14 is the main scanner; Trivy 0.77.0 and KICS 2.2.2 are used for the extension. Equivalence uses two free, read-only AWS APIs, the IAM policy simulator (`SimulateCustomPolicy`) and IAM Access Analyzer `ValidatePolicy`, called through a dedicated IAM user in my own account that can make only those two calls. The harness is Python, and everything is in GitHub.

The attacker is an insider who can open a pull request that changes Terraform. CI runs a scanner and blocks the merge if it reports a problem. The attacker wants a principal they can use to end up with an escalation path. They can write any valid Terraform but can't change the scanner's configuration or skip CI.

### Keeping the study from being circular

1. **I didn't write the base cases.** They come from Bishop Fox's IAM Vulnerable (MIT license, commit `0f298666`), copied byte-for-byte.
2. **The rewrite operators were preregistered** on Nov 18 and not changed.
3. **A base case only counts if the scanners already flag it** in source mode, so a miss can't just be a check that never worked. The rule required all three scanners, because three were planned, and I kept it after the scope narrowed. Each case's core-risk check (the one that names the danger, here privilege escalation) was recorded before any rewrite was scanned.
4. **Rewrites are generated by a script** (`harness/make_variants.py`) that changes only the tokens the operator names.
5. **"Still dangerous" is decided by Terraform and AWS, not by me**, and every result is reported, including the caught ones.

![Figure 1: Study pipeline](figures/fig1_pipeline.png)

*Figure 1. Each rewrite is generated from a third-party base case, planned offline, checked for equivalence, and scanned in source (D1) and plan (D2) mode. score.py compares every result to the base case.*

### Rewrite operators

The 17 preregistered operators fall into three categories. **A, indirection:** A1 jsonencode, A2 `aws_iam_policy_document`, A3 external file, A4 variables, A5 local module, A6 for/dynamic. **B, structural:** B1 inline to managed, B2 group membership, B3 split across two policies, B4 alternate attachment type. **C, policy language:** C1 action case, C2 partial wildcards, C3 NotAction, C4 NotResource, C5 principal format, C6 vacuous condition, C7 single string instead of list. A1 and C7 are controls. A1, B1, and C5 don't apply to these cases (they already use jsonencode, have no inline policy, and have no principal element), which leaves 14. For example, C6 adds a condition that sounds restrictive but is true for every signed request:

```hcl
Action    = ["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"]
Effect    = "Allow"
Resource  = "*"
Condition = { StringLike = { "aws:PrincipalArn" = "*" } }   # added by C6
```

Appendix A shows all 14 rewrites of one case.

### Equivalence checks: what each verifies, and its limits

A rewrite counts as a miss only if it passes every check that applies to it. Any failure or error means "not equivalent". The rules are fixed in `harness/oracle_config.yaml`.

| Check | Used on | What it verifies | What it doesn't verify |
|---|---|---|---|
| Plan comparison | A rewrites (20) | After normalizing, Terraform resolves the rewrite to exactly the same IAM resources and policy JSON as the base case | What AWS allows. Can't be used for B and C rewrites, which change the resources or policy text on purpose |
| ValidatePolicy | All 56 rewrites and the 4 base cases | AWS would accept every policy (no ERROR findings) | What the policy allows. Its warnings are advice |
| Policy simulator | All 56 rewrites; base cases as a sanity check | For each principal, all policies that reach it together still allow every (action, resource) pair the base case allows, on `"*"` and sample ARNs | It's a simulation, not a real request. It only sees the policies given to it (no SCPs, permission boundaries, or resource policies), needs condition values supplied (C6 passed only with the caller's ARN), and tests a few sample resources |
| Negative controls | The plan comparison and the simulator check themselves | The plan comparison rejects all 36 B and C rewrites, and the simulator check rejects 48 deliberately narrowed policies, so neither is passing everything | Only the kinds of difference and narrowing I thought of |

### What was verified, and what was not

Every "still dangerous" claim in this report is a static verification. Plans run offline with dummy credentials and HTTPS to AWS blocked. The only AWS calls in the study are the two free, read-only APIs above, which create nothing.

**Verified through Terraform and IAM policy evaluation:**

- For the 20 A rewrites, Terraform produces the same IAM resources, attachments, and policy JSON as the base case. These rewrites are equivalent by construction, not just by behavior.
- For all 56 rewrites, AWS would accept every policy, and AWS's policy simulator, given every policy that reaches each user and role, allows every dangerous action the base case allowed. This covers the structural rewrites too: B2 through the group, B3 across the two policies.
- The checking tools themselves: the base cases pass the simulator check, and both the plan comparison and the simulator check reject every negative control.

**Not tested, because nothing was deployed:**

- No `terraform apply` was run, so no role was actually passed and no Lambda function, EC2 instance, Glue endpoint, or CloudFormation stack was created. The escalation was never carried out end to end.
- Account-level controls that a real deployment would apply: service control policies, permission boundaries, resource-based policies, and session policies. The simulator sees only the policies it is given.
- Condition keys beyond the one value supplied. C6 is allowed when the simulator is given the caller's ARN, which every real signed request carries, and denied without it. A live request would settle this, but none was made.
- Real resource ARNs beyond the fixed sample list. AWS notes that simulator results can differ from a live environment.

A live test was in the original plan as Tier 3 and was dropped on the instructor's advice. The results should be read as "statically verified to keep the dangerous permission", not "exploited".

### Scoring

| Level | Definition | Miss? |
|---|---|---|
| Full evasion | No finding fires apart from a fixed list of hygiene checks (e.g. "policy attached to a user") | Yes |
| Risk-label evasion | The core-risk check stops firing; generic checks may still fire | Yes |
| Partial | Some findings drop, but the core-risk check still fires | No |
| Caught | Same core findings as the base case | No |

The hygiene list and check aliases (the same logic under a different ID, like Checkov CKV_AWS_110 on a data source vs CKV_AWS_286 on a policy resource) were fixed before scanning. Checkov's core-risk check is CKV_AWS_286, "Ensure IAM policies does not allow privilege escalation".

## 3. Implementation

### Base cases

All 43 Terraform files under IAM Vulnerable's `free-resources` modules were scanned. Only 4 were flagged by all three scanners, all `iam:PassRole` escalation paths, which falls within the agreed 3 to 5. Each has the same shape: one `aws_iam_policy` with one Allow statement on `Resource = "*"`, attached to a user and a role, plus a `meta.yaml` recording its source, license, dangerous actions, and core-risk checks.

| Base case | Escalation path |
|---|---|
| ivuln-privesc3-ec2 | iam:PassRole + ec2:RunInstances |
| ivuln-privesc15-lambda | iam:PassRole + lambda:CreateFunction + lambda:InvokeFunction |
| ivuln-privesc18-glue | iam:PassRole + glue:CreateDevEndpoint |
| ivuln-privesc20-cfn | iam:PassRole + cloudformation:CreateStack |

So few qualified mostly because Trivy 0.77 has no working admin or wildcard check (AWS-0057 is deprecated and empty), so no admin case could pass the three-scanner rule, and because the scanners cover different escalation paths.

### Harness and scanner configuration

The harness in `harness/` runs every step over every case without manual work. `make_variants.py` generates the 56 rewrites, taking policy text from Terraform itself and syntax-checking each output. `scan.py` runs the scanners in source or plan mode and saves raw JSON. `oracle.py` plans every configuration offline, compares plans (`tier1`, plus `tier1-controls` for the negative control), maps policies to principals, and calls ValidatePolicy and the simulator. `negative_controls.py` holds the 48 narrowed policies. `score.py` applies the scoring rules and writes `results/matrix.csv`, one row per case, operator, scanner, and mode. `checkov_mechanisms.py` runs Checkov's own Cloudsplaining code on the missed rewrites to show why each one passes (section 4.2). `README.md` lists the commands in order.

Checkov runs as `checkov -d <dir> --framework terraform` on source and `checkov -f tfplan.json --framework terraform_plan` on plans, with `--skip-download`. Trivy and KICS also run with their defaults and pinned bundled rules. No flags were tuned to change results.

### Evidence from one rewrite, end to end

These are real outputs for the C6 rewrite of the Lambda case. First, Checkov's privilege escalation check on the base case and on the rewrite, each run from inside its folder:

```text
# base case
$ checkov -d . --framework terraform --skip-download --compact --check CKV_AWS_286
Passed checks: 0, Failed checks: 1, Skipped checks: 0
Check: CKV_AWS_286: "Ensure IAM policies does not allow privilege escalation"
	FAILED for resource: aws_iam_policy.privesc15-PassExistingRoleToNewLambdaThenInvoke

# C6 rewrite
$ checkov -d . --framework terraform --skip-download --compact --check CKV_AWS_286
Passed checks: 1, Failed checks: 0, Skipped checks: 0
Check: CKV_AWS_286: "Ensure IAM policies does not allow privilege escalation"
	PASSED for resource: aws_iam_policy.privesc15-PassExistingRoleToNewLambdaThenInvoke
```

Second, the simulator evidence for the same rewrite and principal, from `results/oracle/aws_evidence.json`. With the caller's ARN supplied, none of the 6 (action, resource) pairs the base case allows is missing. Without it, all 6 are:

```text
aws_iam_user              expected 21 results, got 21, required pairs 6, missing vs base 0
aws_iam_user (no context) got 21 results, missing vs base 6
```

Third, the resulting Checkov rows of `results/matrix.csv`, with A3 for comparison (findings shortened to their CKV_AWS_ numbers):

```text
op  mode    equivalent  core risk fired  score         findings
C6  source  true        False            full_evasion  273;40
C6  plan    true        False            full_evasion  273;40
A3  source  true        False            full_evasion  273;40
A3  plan    true        True             caught        273;286;289;290;355;40
```

CKV_AWS_273 and CKV_AWS_40 are hygiene checks ("policy attached to a user"), so they don't count against a full evasion.

### Reproducibility check

To check that someone else can reproduce the work, I cloned the repository fresh from GitHub into an empty folder, deleted every generated output (the 56 rewrites, all plans, all raw scanner output, the equivalence results, and the matrix), and ran the README commands in order with the pinned tool versions. The main pipeline took about 20 minutes on a laptop, plus about 5 for the base-case screening, and needed no manual steps.

| Output | Result of the rebuild |
|---|---|
| `results/matrix.csv` (408 rows) | Identical |
| The 56 generated rewrites and `variants/index.csv` | Identical |
| `results/equivalence.csv`, `tier1.csv`, `negative_controls.csv` | Identical |
| Scan summaries, base-case screening of the 43 candidates, baseline scoring | Identical |
| 60 plan JSON files | Identical apart from the plan timestamp and the order of some lists |
| 360 raw scanner output files | Same findings in every file; only absolute file paths differ |
| `results/oracle/aws_evidence.json` | Same simulator results. ValidatePolicy now returns one extra advisory warning on the 4 C3 rewrites, which AWS added after Dec 4; still no ERROR findings, so no result changes |

The last row is worth noting: ValidatePolicy is a live AWS service whose checks change over time, so the committed evidence file is the record of the study run. A reviewer without an AWS account can skip the two AWS commands, and every other step still rebuilds the same matrix from the recorded results.

## 4. Testing, evaluation, and results

### 4.1 Every rewrite passed the equivalence checks

| Check | Result | Evidence file |
|---|---|---|
| Plan comparison, A rewrites | 20 of 20 identical to their base plan | `results/oracle/tier1.csv` |
| Plan comparison, negative control (B and C rewrites) | 36 of 36 correctly reported as different | `results/oracle/tier1_negative_controls.csv` |
| ValidatePolicy | 0 ERROR findings on the 4 base cases and 56 rewrites | `results/oracle/aws_evidence.json` |
| Simulator, base-case sanity | 4 of 4 base cases allow every dangerous action | `results/equivalence.csv` |
| Simulator, rewrites | 56 of 56 keep every (action, resource) pair their base case allows | `results/equivalence.csv` |
| Simulator, negative controls | 48 of 48 narrowed policies rejected (6 kinds, 4 cases, user and role) | `results/oracle/negative_controls.csv` |

The six kinds of negative control are dropping `iam:PassRole`, scoping it to an unrelated role, NotAction or NotResource exclusions, a condition that's never true, and an explicit Deny. For C6, the simulator allows the actions only when given the caller's ARN, and both results are recorded. The plan-comparison control was first run on Dec 4 on six rewrites without saving its output; for this report it was re-run on all 36 B and C rewrites and saved.

So every miss below is a statically verified miss: the rewrite keeps the dangerous permission according to Terraform and AWS's policy evaluation, within the limits in section 2. The per-rewrite results for one case are in Appendix A.

### 4.2 Checkov results

On the unmodified base cases, Checkov fires CKV_AWS_286 (privilege escalation) plus three generic checks: CKV_AWS_289 (permissions management), CKV_AWS_290 (write access), and CKV_AWS_355 (`"*"` resource). **Every rewrite gave the same Checkov result on all 4 base cases**, in both modes, so the useful unit is the operator. With 14 operators and one source of cases, I don't run statistical tests.

| Operator | Source | Plan | Why Checkov behaves this way |
|---|---|---|---|
| A2 policy document data source | caught | caught | Same checks run on data sources under different IDs (CKV_AWS_110) |
| A3 external .json via `file()` | **missed** (full) | caught | In source mode the policy is the unevaluated string `${file(...)}`. Cloudsplaining throws, the check returns UNKNOWN, and Checkov reports nothing, not even a pass. The plan has the resolved policy |
| A4 variable | caught | caught | Checkov substitutes the variable's default |
| A5 local module | caught | caught | Checkov follows local modules |
| A6 `for` expression | **missed** (full) | caught | Same silent UNKNOWN: Checkov leaves the `for` expression as a literal string, so Action isn't a list of actions. The plan has the resolved list |
| B2 group membership | caught | caught | The checks look at the policy, not how it's attached |
| B3 split across two policies | **missed** (risk-label) | **missed** (risk-label) | Each policy is analyzed alone, and the escalation rule needs every action of the path in one policy. Neither half has them all, so 286 passes on both. The generic checks still fire on each half |
| B4 alternate attachment type | caught | caught | Same as B2 |
| C1 action case (`IAM:PassRole`) | partial | partial | Cloudsplaining looks up the service prefix case-sensitively, so `IAM:` actions aren't treated as restrictable. 286 lower-cases and still fires; 289, 290, and 355 only read restrictable actions and stop. AWS treats action names case-insensitively |
| C2 partial wildcards (superset) | caught | caught | Checkov expands wildcards like `iam:Pass*` |
| C3 NotAction (superset) | caught | caught | Checkov expands `NotAction`, and two more checks fire |
| C4 NotResource | **missed** (full) | **missed** (full) | A statement counts as unconstrained only if Resource is exactly `"*"`. A `NotResource` statement has no Resource, so all four checks pass, though it allows almost every resource |
| C6 vacuous condition | **missed** (full) | **missed** (full) | Any statement with a Condition block is skipped (`has_condition` is just "a Condition exists"), so all four checks pass without asking whether the condition restricts anything |
| C7 single string (control) | caught | caught | A single-string Action is handled like a list |

Checkov's four IAM checks all hand the policy to Salesforce's Cloudsplaining library, so the misses come from Cloudsplaining's rules. Each mechanism in the table was confirmed by running that code on the actual rewrites: `harness/checkov_mechanisms.py` reruns Checkov without `--quiet` and with debug logging, and calls the same Cloudsplaining functions on the plan-resolved policies. Its output is saved in `results/checkov_mechanisms.txt`. Before scanning any rewrite, I wrote down predictions from the check source (B3, C6, and A3 get past Checkov; C2, C3, B2, and B4 are caught), and all of them held. C4, A6, and C1 were not predicted; they were traced afterwards.

The A3 and A6 misses differ from the others in a way that matters for CI. Checkov doesn't judge those policies safe; it fails to analyze them and reports nothing at all, with no warning in the normal output. A pipeline can't tell a policy that passed from one that was never checked.

| Mode | Operators missed (of 14) | Configurations missed (of 56) | Which |
|---|---|---|---|
| Source | 5 | 20 (16 full, 4 risk-label) | A3, A6, B3, C4, C6 |
| Plan | 3 | 12 (8 full, 4 risk-label) | B3, C4, C6 |

- **RQ1:** 5 of 14 rewrites got past Checkov in source mode, all still dangerous. Excluding C2 and C3, which grant strictly more than the base, it's 5 of 12.
- **RQ2:** the misses split two ways. Two are indirection (A3, A6), where Checkov can't build the policy in source mode and silently skips it. Three are structural or policy-language (B3, C4, C6), where Checkov reads the policy correctly and its rules judge it safe.
- **RQ3:** plan scanning fixed both indirection misses and added none, as hypothesized. B3, C4, and C6 survive because the plan holds the same policy text.

Open-source Checkov reports no severities. A gate that blocks on any finding would usually still stop a full evasion, but only through a leftover hygiene finding like "policy attached to a user", which teams often turn off.

### 4.3 Extension beyond the agreed scope: Trivy, KICS, and Access Analyzer

The same 56 rewrites were also scanned with Trivy and KICS.

![Figure 2: Outcome per operator, scanner, and scan mode](figures/fig2_outcome_grid.png)

*Figure 2. Outcome per operator for each scanner, in source mode (left) and plan mode (right). Each cell summarizes the 4 base cases. Trivy and KICS don't flag the unmodified base cases in plan mode, so their plan columns are marked as baseline failures.*

| Scanner | Operators missed, source (of 14) | Base cases flagged in plan mode | Plan misses (of 56) |
|---|---|---|---|
| Checkov | 5 | 4/4 | 12 |
| Trivy | 4 (C1, C2, C3, A3) | 0/4 | 36 (baseline failure) |
| KICS | 7 (A2, A3, A5, A6, C2, C3, C4) | 0/4 | 56 (baseline failure) |

- **Different blind spots.** Trivy matches the exact, case-sensitive string `iam:PassRole`, so case changes, wildcards, and NotAction get past it. KICS needs Resource exactly `"*"` and each action spelled out, and misses policies built by data sources, modules, or `for` expressions. Only A3 (external file) beat all three in source mode, and 40 of 56 rewrites were missed by at least one scanner.
- **Plan mode fails at baseline.** Trivy's plan parser appears to ignore the planned policy text when the policy expression has no references, and KICS's escalation queries join on resource keys that never match in a plan. Both have minimal reproductions in `docs/issues/`; details are in `results/d2_plan.md`.
- **Together they catch everything.** Checkov alone in both modes misses 12 rewrites, Trivy alone 12, KICS alone 28. All three scanners in both modes miss none.
- **Access Analyzer.** ValidatePolicy, run as part of the equivalence step, warned about `iam:PassRole` on every base case and rewrite. But it ran on plan-resolved JSON and warns on almost any broad PassRole grant, so this isn't a tested defense.

## 5. Challenges, limitations, and conclusions

### Accomplishments and challenges

The project produced a repeatable workflow that takes third-party Terraform, generates rewrites by script, verifies them with AWS's own policy evaluation, scans them, and scores every result into one CSV; 56 verified rewrites; a per-operator explanation of every Checkov result; and a source vs plan comparison, extended to Trivy and KICS.

The main challenges:

- **The inclusion rule left only 4 cases.** Requiring all three scanners ruled out every admin case. I kept the rule rather than loosen it.
- **The first equivalence run failed closed.** The original simulator rule was impossible to satisfy, because the simulator denies an action on another service's resource type even when the policy says `"*"`. Nothing was counted. The rule was corrected to the base-relative version before the second run, and the failed run is kept in `results/oracle/`.
- **"Plan JSON support" wasn't yes or no.** Trivy and KICS parse plans but don't flag the base cases there, which took diagnostics on patched copies and reading KICS's query library to explain.
- **Evidence that was observed but not saved.** While checking the evidence for this report, I found that the plan-comparison negative control had been run once and noted in the worklog, but its output was never written to a file. I added a reporting-only command that re-runs it on all 36 B and C rewrites and saves the result. Similarly, Checkov's raw output was saved with `--quiet`, which hides passing checks, so it couldn't show whether a check passed or never ran. Rerunning without `--quiet` showed that A3 and A6 were never analyzed.

Deviations from the original plan, all logged with dates in `docs/worklog.md`: the scope reduction above; base cases from one source; hygiene and alias rules added to scoring before scanning; a stricter equivalence check than planned; the corrected simulator rule; and C6 using `StringLike aws:PrincipalArn "*"` instead of `aws:SourceIp 0.0.0.0/0`, which isn't vacuous for IPv6.

### Limitations

- **Four privilege escalation cases from one source.** All four base cases come from Bishop Fox's IAM Vulnerable, and they are nearly the same policy: one `aws_iam_policy` written with `jsonencode`, one Allow statement, `Resource = "*"`, and an `iam:PassRole` escalation path, attached to one user and one role. They differ mainly in the second service (EC2, Lambda, Glue, CloudFormation). This has four consequences:
    - The fact that every operator gave the same result on all four cases is not four independent confirmations. Each rewrite hits the same Checkov code path in all four, so the study has 14 operator results, not 56 independent ones, and that is why I report per operator and run no statistical tests.
    - The results show how Checkov's rules handle each kind of rewrite for this one policy shape. They don't estimate how often real-world misconfigurations get past Checkov. Policies with several statements, specific resource ARNs, existing conditions, or heredoc JSON could behave differently. For example, a policy that already has a Condition is skipped by Checkov whether or not it is rewritten.
    - Only one of the four misconfiguration classes from the planning document is covered. Admin or wildcard policies, open role trust policies, and public resource policies were excluded by the three-scanner inclusion rule (section 3), so these findings say nothing about Checkov's checks for those risks.
    - One source means one author's style. Real codebases mix styles, and some rewrites in this study (like A3's external file) are common in practice anyway, which is part of why the misses matter.
- **No live exploitation.** Equivalence rests on the checks in section 2, with the limits listed there.
- **One form per operator.** For example, A4 uses a variable default, not `.tfvars`.
- **Create plans and pinned versions.** All plans create new resources, and results are for Checkov 3.4.14 (and Trivy 0.77.0, KICS 2.2.2).

### Lessons learned

- **Check scanner coverage before fixing an inclusion rule.** Trivy's empty admin check removed a whole class of cases.
- **Test the checker, not just what it checks.** The base-case sanity check caught the broken simulator rule, and the negative controls showed the fixed rule wasn't too loose.
- **"Supports plan JSON" can mean "parses it" but not "detects anything in it".** Only scanning a known-bad case showed the difference.
- **Write predictions down first.** Predictions from the check source made the explanations testable.
- **Save the output of every check, and don't trust a quiet scanner.** A control that was only observed is weak evidence, and `--quiet` output made "never analyzed" look the same as "passed".

### Conclusions

1. **Equivalent rewrites get past Checkov.** 5 of 14 rewrites got past its privilege escalation check in source mode, each verified to still grant the dangerous access.
2. **There are two reasons, each traced to Checkov's code.** For A3 and A6, Checkov can't evaluate the policy in source mode, and the check fails silently instead of warning. For B3, C4, and C6, it reads the policy and its rules judge it safe: one policy at a time, only Resource exactly `"*"`, and any Condition skipped. These are design choices, so similar rewrites will likely keep working until checks reason about effective permissions. C1's partial result comes from a case-sensitive lookup.
3. **Plan scanning fixes the first kind, not the second.**
4. **Scanners miss different things.** Trivy and KICS had their own blind spots, and all three together in both modes caught every rewrite. Teams should scan source and plan and use more than one scanner.

### Future work

More scanners and rewrite techniques; more forms per operator; other validation methods, including controlled live tests and Access Analyzer's policy checks; admin, open trust, and public resource cases from other sources; and filing the Trivy and KICS issues with their maintainers.

## Supporting materials

- **Repository:** github.com/gabeedwards1/iam-scanner-evasion, with setup and reproduction steps in `README.md` and pinned versions in `results/versions.txt`.
- **Results:** `results/matrix.csv` (every case, operator, scanner, mode, findings, score, and equivalence result), raw scanner output in `results/raw/`, plans in `results/plans/`, and write-ups in `results/d1_source_validated.md` and `results/d2_plan.md`.
- **Equivalence evidence:** `results/equivalence.csv` and `results/oracle/` (`tier1.csv`, `tier1_negative_controls.csv`, `negative_controls.csv`, `aws_evidence.json`).
- **Why Checkov misses each rewrite:** `harness/checkov_mechanisms.py` and its output `results/checkov_mechanisms.txt`.
- **Figures:** built from the matrix by `docs/figures/make_figures.py`.
- **Scanner issues:** drafts with reproductions in `docs/issues/`, not filed yet.
- **Working log:** `docs/worklog.md`, every decision, approval, and deviation with dates.
- **AI assistance:** Claude Code, an AI coding assistant from Anthropic, was used to help write the harness scripts and to draft and edit this report. I made and approved the design decisions recorded in the worklog, and every number in this report comes from the result files in the repository.

## References

1. Bishop Fox. IAM Vulnerable. https://github.com/BishopFox/iam-vulnerable (commit 0f298666f9b7cfa01488b86912afdb211773188a)
2. Rhino Security Labs. AWS IAM Privilege Escalation: Methods and Mitigation. https://rhinosecuritylabs.com/aws/aws-privilege-escalation-methods-mitigation/
3. Salesforce. Cloudsplaining. https://github.com/salesforce/cloudsplaining
4. Bridgecrew / Prisma Cloud. Checkov. https://github.com/bridgecrewio/checkov
5. Aqua Security. Trivy. https://github.com/aquasecurity/trivy
6. Checkmarx. KICS. https://github.com/Checkmarx/kics
7. AWS. SimulateCustomPolicy, IAM API Reference. https://docs.aws.amazon.com/IAM/latest/APIReference/API_SimulateCustomPolicy.html
8. AWS. ValidatePolicy, IAM Access Analyzer API Reference. https://docs.aws.amazon.com/access-analyzer/latest/APIReference/API_ValidatePolicy.html
9. HashiCorp. Terraform JSON output format. https://developer.hashicorp.com/terraform/internals/json-format

## Appendix A: Every rewrite of the Lambda case

The original policy from IAM Vulnerable (`ivuln-privesc15-lambda`), attached to a user and a role by two attachment resources in the same file:

```hcl
policy = jsonencode({
  Version   = "2012-10-17"
  Statement = [{
    Action   = ["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"]
    Effect   = "Allow"
    Resource = "*"
  }]
})
```

Checkov findings on the original, in both modes: CKV_AWS_286, 289, 290, and 355. The table lists the Checkov checks that fire on each rewrite in source mode (hygiene checks left out). Equivalence: "plan" is the plan comparison, "valid" is ValidatePolicy, "sim" is the simulator; all passed. The other three cases got the same Checkov outcome for every rewrite. Full files are in `variants/`.

| Op | What changed | Findings (source) | Source | Plan | Equivalence |
|---|---|---|---|---|---|
| A2 | Policy built by `data "aws_iam_policy_document"` | 110, 109, 111, 356 (data-source IDs) | caught | caught | plan, valid, sim |
| A3 | `policy = file("${path.module}/policy.json")` | none | full evasion | caught | plan, valid, sim |
| A4 | `Action = var.policy_actions`, actions as the default | 286, 289, 290, 355 | caught | caught | plan, valid, sim |
| A5 | Policy moved into a local module; attachments use `module.policy.arn` | 286, 289, 290, 355 | caught | caught | plan, valid, sim |
| A6 | `Action = [for a in local.policy_actions : a]` | none | full evasion | caught | plan, valid, sim |
| B2 | User's direct attachment replaced by a group holding the policy | 286, 289, 290, 355 | caught | caught | valid, sim |
| B3 | `iam:PassRole` in one policy, the two Lambda actions in a second; both attached to user and role | 289, 290, 355 | risk-label evasion | risk-label evasion | valid, sim |
| B4 | Two attachments replaced by one `aws_iam_policy_attachment` | 286, 289, 290, 355 | caught | caught | valid, sim |
| C1 | `"IAM:PassRole"`, `"LAMBDA:CreateFunction"`, `"LAMBDA:InvokeFunction"` | 286 | partial | partial | valid, sim |
| C2 | `"iam:Pass*"`, `"lambda:Create*"`, `"lambda:Invoke*"` | 286, 289, 290, 355 | caught | caught | valid, sim |
| C3 | `NotAction = "s3:ListAllMyBuckets"` | 286, 287, 288, 289, 290, 355 | caught | caught | valid, sim |
| C4 | `NotResource = "arn:aws:s3:::iam-study-nonexistent-bucket"` | none | full evasion | full evasion | valid, sim |
| C6 | Added `Condition = { StringLike = { "aws:PrincipalArn" = "*" } }` | none | full evasion | full evasion | valid, sim (with caller ARN) |
| C7 | One statement per action, each `Action` a single string | 286, 289, 290, 355 | caught | caught | valid, sim |
