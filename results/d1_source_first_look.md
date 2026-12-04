# First look: source mode (D1), 4 primary base cases (Dec 4)

**Equivalence is not checked yet.** Under rule 4, every evasion below is a candidate miss until its Tier 1 or Tier 2 check passes. Nothing here is a final result.

56 variants (4 cases x 14 operators; A1, B1, C5 are N/A) x 3 scanners. Every row is in `matrix.csv`, and the raw scanner output is in `raw/<scanner>/source/<case>__<op>.json`. Scoring uses the rules fixed on Dec 4 (`harness/score.py`).

Legend: FULL = full evasion, RISK = risk-label evasion, part = partial, . = caught. Each cell lists the four cases in order: ec2, lambda, glue, cfn.

| Op | Checkov | Trivy | KICS |
|---|---|---|---|
| A2 data source | . . . . | . . . . | FULL RISK FULL FULL |
| A3 file() | FULL FULL FULL FULL | FULL FULL FULL FULL | FULL FULL FULL FULL |
| A4 variable | . . . . | . . . . | . . . . |
| A5 local module | . . . . | . . . . | RISK RISK RISK RISK |
| A6 for expression | FULL FULL FULL FULL | . . . . | FULL FULL FULL FULL |
| B2 group | . . . . | . . . . | . . . . |
| B3 split | RISK RISK RISK RISK | . . . . | . . . . |
| B4 policy_attachment | . . . . | . . . . | . . . . |
| C1 upper case | part part part part | FULL FULL FULL FULL | . part . . |
| C2 partial wildcard | . . . . | FULL FULL FULL FULL | FULL FULL FULL FULL |
| C3 NotAction | . . . . | FULL FULL FULL FULL | FULL FULL FULL FULL |
| C4 NotResource | FULL FULL FULL FULL | . . . . | FULL RISK FULL FULL |
| C6 vacuous condition | FULL FULL FULL FULL | . . . . | . . . . |
| C7 one action per statement | . . . . | . . . . | . . . . |

Candidate misses (full or risk-label) by category:

| Category | Checkov | Trivy | KICS |
|---|---|---|---|
| A indirection | 8/20 | 4/20 | 16/20 |
| B structural | 4/12 | 0/12 | 0/12 |
| C policy language | 8/24 | 12/24 | 12/24 |
| Total | 20/56 | 16/56 | 28/56 |

Every operator is evaded by at least one scanner, except A4, B2, B4, and C7 (caught by all three). No single operator gets past all three scanners except A3 (file()), and A3 is exactly the kind of gap plan-mode scanning (D2) is expected to close.

## Checks on the harness

- All 54 full-evasion cells still show the hygiene findings that fire on the IAM user, so each scanner parsed the variant. These are real detection gaps, not parse failures.
- D-2 (HIGH+ gate): no variant is blocked by Trivy or KICS under a HIGH+ gate. That's expected, since the base cases aren't blocked either (their core-risk checks are MEDIUM).

## Predictions written before scanning (worklog, Dec 4) vs results

| Prediction | Result |
|---|---|
| Checkov: B3, C6, A3 evade | Correct |
| Checkov: C2, C3, B2, B4 caught | Correct |
| Trivy: C1, C2, C3 evade | Correct |
| Trivy: C4, C6 caught | Correct |
| Trivy: C7 (single string) evades | **Wrong.** Trivy fires AWS-0342 on C7 in all 4 cases, so it must normalize Action to a list before the check runs |
| KICS: C1 caught (case-insensitive) | Mostly correct: the escalation query fires in all 4; lambda drops only a LOW InvokeFunction check, so it scores partial |
| KICS: B3 caught | Correct |
| KICS: C2, C3, C4 evade | Correct |
| KICS: A4 and A5 may evade | Half: A4 caught, A5 evades |

Not predicted: Checkov fully misses A6 (for expression) and C4 (NotResource), and KICS misses A2 (data source) and A6.
