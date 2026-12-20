# Triage accuracy

Ground truth comes from the generator (`data/synthetic/planted_incidents.json`), not from the detection rules.

## 1. Detection rules vs planted incidents

| ID | Incident | Truth | Rules fired | Result |
|---|---|---|---|---|
| INC-01 | Brute force then successful login | TRUE_POSITIVE | AUTH-001, AUTH-002 | detected |
| INC-02 | New local admin account created | TRUE_POSITIVE | PRIV-001 | detected |
| INC-03 | Encoded hidden PowerShell from Word | TRUE_POSITIVE | PS-001 | detected |
| INC-04 | Decoy: forgotten password | FALSE_POSITIVE | AUTH-001, AUTH-002 | rule false positive |
| INC-05 | Decoy: scheduled patch download | FALSE_POSITIVE | PS-001 | rule false positive |
| INC-06 | Brute force then successful login | TRUE_POSITIVE | AUTH-001, AUTH-002 | detected |
| INC-07 | Encoded hidden PowerShell from Word | TRUE_POSITIVE | PS-001 | detected |
| INC-08 | New local admin account created | TRUE_POSITIVE | PRIV-001 | detected |
| INC-09 | Decoy: kiosk login | FALSE_POSITIVE | AUTH-001, AUTH-002 | rule false positive |
| INC-10 | Brute force then successful login | TRUE_POSITIVE | AUTH-001, AUTH-002 | detected |
| INC-11 | Encoded hidden PowerShell from Word | TRUE_POSITIVE | PS-001 | detected |

Rule alerts on non-planted events: 0.

All 8 real incidents were detected by the rules. The 3 decoys (INC-04, INC-05, INC-09) also fired, because the rules match on patterns (a failure burst followed by a success, an Invoke-WebRequest command) and cannot see intent.

## 2. Agent verdicts (one alert per incident)

Matches: 3/6. Untriaged: 1. Only the first 6 incidents were run through the agent.

| ID | Rule | Truth | Agent verdict | Result | Status | Time |
|---|---|---|---|---|---|---|
| INC-01 | AUTH-002 | TRUE_POSITIVE | TRUE_POSITIVE (85%) | match | completed | 125s |
| INC-02 | PRIV-001 | TRUE_POSITIVE | TRUE_POSITIVE (85%) | match | completed | 146s |
| INC-03 | PS-001 | TRUE_POSITIVE | UNTRIAGED (0%) | MISS | untriaged | 182s |
| INC-04 | AUTH-002 | FALSE_POSITIVE | NEEDS_REVIEW (60%) | MISS | completed | 118s |
| INC-05 | PS-001 | FALSE_POSITIVE | FALSE_POSITIVE (75%) | match | completed | 120s |
| INC-06 | AUTH-002 | TRUE_POSITIVE | NEEDS_REVIEW (60%) | MISS | completed | 134s |

## 3. Misses and false positives explained

- INC-03 (Encoded hidden PowerShell from Word): expected TRUE_POSITIVE, the case was saved as untriaged with no verdict. The AI step did not return a valid final answer after 182 s on CPU, so the case kept the log lines collected by the automatic lookups and was left for an analyst, as designed. The exact error is recorded in the case's trace. No attack was missed silently: the rule alert and its evidence are in the case.
- INC-04 (Decoy: forgotten password): expected FALSE_POSITIVE, agent said NEEDS_REVIEW (60%). The logs show 6 failures then a success from an internal IP (192.168.1.44). The agent did not call it an attack but could not rule one out from logs alone, so it asked for review. This is a safe miss: it costs analyst time, not a missed attack.
- INC-06 (Brute force then successful login): expected TRUE_POSITIVE, agent said NEEDS_REVIEW (60%). The logs show 15 failures from external IP 91.240.118.33 followed by a success. That IP is not on the local known-bad list, so the agent had no reputation evidence and lowered its confidence. The rule fired correctly; the weak step is the agent's verdict. It errs toward human review rather than dismissing the alert.
- Rule false positives are the decoy rows in section 1 (internal-IP failed-login bursts, a patch download using Invoke-WebRequest). The rules cannot tell these from attacks. The agent downgraded INC-05 correctly and sent INC-04 to review.
- The sample is small (6 of 11 incidents) because the model runs on CPU at about 2 minutes per alert. INC-07 to INC-11 were not run through the agent, so no accuracy claim is made for them. Ground truth for the process-based incidents comes from the generator, so the table shows how well the system finds planted incidents, not how it would perform on real client logs.