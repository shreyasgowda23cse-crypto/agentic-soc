# Changelog

## 1.7.0
- Analyst login (PBKDF2 passwords, sessions); real usernames in case history
- SQLite storage with a case_history table; closed cases are locked
- Agent: automatic lookups, verdict and confidence, cited log lines, stored traces, `untriaged` status on model failure
- Tools: log search around the alert, IP reputation (local list), process tree, past-case lookup
- Traces and System Health page
- Detection: brute-force bursts and success-after-brute-force; command-based PowerShell and privilege rules
- Synthetic generator with 11 planted incidents (8 real, 3 decoys) and a ground-truth file
- Accuracy table in docs/accuracy.md
