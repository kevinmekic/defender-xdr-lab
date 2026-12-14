# Defender XDR Lab

Hands-on evaluation of **Microsoft Defender for Endpoint** and the **Defender XDR portal** on an owned, disposable Windows 11 test VM: controlled attack techniques from Atomic Red Team, the resulting alerts and telemetry, ASR rules in audit mode, and a KQL port of the brute-force detection from [soc-detection-lab](https://github.com/kevinmekic/soc-detection-lab).

The guiding question is the same as in the earlier lab: can every observed alert or non-alert be traced to concrete events, and was the outcome written down **before** the test ran?

**Status (2026-12-14):** executed on 2026-12-13/14. Expected outcomes were committed before each test (see [project status](docs/project-status.md)); results, deviations and confounds are in [`plan/expected-outcomes.md`](plan/expected-outcomes.md). Screenshots and raw exports stay private; the queries in `queries/kql/` reproduce them while the trial tenant exists.

## What the project covers

- **Onboarding:** one Windows 11 VM onboarded to Defender for Endpoint through the local script in a Microsoft 365 E5 trial tenant; Microsoft's official detection test as the first check.
- **Pre-registered tests:** each technique, its Atomic Red Team test number and the expected telemetry and alert outcome are fixed in [`plan/expected-outcomes.md`](plan/expected-outcomes.md) and committed before execution.
- **Investigation:** alerts, incidents and evidence reviewed in the Defender portal; advanced hunting queries in [`queries/kql/`](queries/kql/) document what the sensor recorded.
- **Attack surface reduction:** selected ASR rules in audit mode; audit events read back through `DeviceEvents`.
- **Detection port:** the rule *at least five failed logons, then a success for the same key within 300 seconds* translated from Python/SPL to KQL and checked against a native SMB logon sequence.

## Results

| Test | Technique | Expected (fixed before run) | Observed |
| --- | --- | --- | --- |
| DT-01 | Official MDE detection test | Alert within about 10 minutes | Run 2: test alert after about 3 minutes. Run 1 invalid (started from PowerShell, command split) |
| BF-01 | Failed SMB logons, then success | One KQL row with 5 failures, no alert | One row with 6 failures (six were sent), no alert for the volume. Run 2 blocked: account contained by attack disruption |
| AT-01 | T1059.001 encoded PowerShell | Telemetry, no alert | Telemetry. No alert at run time; part of later correlated alerts |
| AT-02 | T1053.005 scheduled task | Telemetry, no alert | Telemetry. Low alert "Masqueraded task or service" |
| AT-03 | T1547.001 Run key | Telemetry, no alert | Telemetry. Medium alert "Anomaly detected in ASEP registry" |
| AT-04 | T1003.001 LSASS via comsvcs.dll | Block and/or alert | Blocked before the process started; Low antivirus alert and High "Compromised account conducting hands-on-keyboard attack"; account contained automatically |
| AT-05 | T1087.001 local account discovery | Telemetry, no alert | Telemetry. Medium alert "Possible theft of passwords ..." with `cmdkey /list` as evidence |

## Key findings

- Defender raised far more alerts than predicted: three of the four "no alert" hypotheses failed, and all alerts of the evening were correlated into one high-severity incident.
- Main confound: every Atomic Red Team test ran from a hidden PowerShell with execution policy bypass, left over from a failed first detection test run. Defender saw every test in that context, so the per-test results are not independent.
- Automatic attack disruption contained the test account after the LSASS attempt and later contained a new account created by it.
- ASR rules in audit mode logged a single event of the evening, raised by a Windows service, not by a test.
- The KQL port of the brute-force rule found the SMB sequence with the correct failure count.
- Lessons: run tests from a fresh shell, run the logon test before attack simulations, expect noise from Windows and Defender's own processes in hunting queries.

## Repository layout

| Path | Content |
| --- | --- |
| `plan/` | Test plan with expected outcomes, committed before execution |
| `queries/kql/` | Advanced hunting queries: schema check, device health, detection port, per-technique telemetry, alerts |
| `scripts/windows/` | Read-only Defender state check and ASR audit-mode configuration for the test VM |
| `docs/` | Runbook, limitations, sources, development-tool disclosure, project status |

## Scope and limits

Everything runs on one owned, disposable VM in a trial tenant. Atomic Red Team tests imitate single techniques; they are not an adversary emulation, and an absent alert is not proof of a blind spot. Tenant IDs, device IDs, onboarding packages and raw exports stay private and out of Git. Details: [limitations](docs/limitations.md).

No employer affiliation, production SOC experience, certification or production Defender deployment is claimed.

## Documentation

- [Runbook](docs/runbook.md), [test plan](plan/expected-outcomes.md), [limitations](docs/limitations.md)
- [Sources](docs/sources.md), [development-tool disclosure](docs/ai-assistance.md), [project status](docs/project-status.md)
