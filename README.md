# Defender XDR Lab

Hands-on evaluation of **Microsoft Defender for Endpoint** and the **Defender XDR portal** on an owned, disposable Windows 11 test VM: controlled attack techniques from Atomic Red Team, the resulting alerts and telemetry, ASR rules in audit mode, and a KQL port of the brute-force detection from [soc-detection-lab](https://github.com/kevinmekic/soc-detection-lab).

The guiding question is the same as in the earlier lab: can every observed alert or non-alert be traced to concrete events, and was the outcome written down **before** the test ran?

**Status (2026-12-12):** plan and expected outcomes drafted; tenant, onboarding and test execution pending. No results are claimed yet. See [project status](docs/project-status.md).

## What the project covers

- **Onboarding:** one Windows 11 VM onboarded to Defender for Endpoint through the local script in a Microsoft 365 E5 trial tenant; Microsoft's official detection test as the first check.
- **Pre-registered tests:** each technique, its Atomic Red Team test number and the expected telemetry and alert outcome are fixed in [`plan/expected-outcomes.md`](plan/expected-outcomes.md) and committed before execution.
- **Investigation:** alerts, incidents and evidence reviewed in the Defender portal; advanced hunting queries in [`queries/kql/`](queries/kql/) document what the sensor recorded.
- **Attack surface reduction:** selected ASR rules in audit mode; audit events read back through `DeviceEvents`.
- **Detection port:** the rule *at least five failed logons, then a success for the same key within 300 seconds* translated from Python/SPL to KQL and checked against a native SMB logon sequence.

## Results

| Test | Technique | Expected (fixed before run) | Observed |
| --- | --- | --- | --- |
| DT-01 | Official MDE detection test | see plan | pending |
| BF-01 | Failed SMB logons, then success | see plan | pending |
| AT-01 – AT-05 | Atomic Red Team techniques | see plan | pending |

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
