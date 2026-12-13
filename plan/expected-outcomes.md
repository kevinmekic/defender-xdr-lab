# Test plan and expected outcomes

**Rule:** this file is completed and committed **before** a test runs. The commit hash and time of the version used are recorded in [project status](../docs/project-status.md). Observed results are written only to the results section further down and never change the expectation column.

**State:** expectations confirmed by the owner on 2026-12-13, before any test ran. Expectations are hypotheses and are not edited after a run. Atomic Red Team test numbers are chosen in the VM with `Invoke-AtomicTest <Technique> -ShowDetailsBrief` and committed here before each run. If a candidate test does not exist under the listed name, the substitute and the reason are committed before the run.

## Environment

| Item | Value |
| --- | --- |
| Tenant | Microsoft 365 E5 EEA (no Teams) trial, added to a Microsoft 365 E3 EEA (no Teams) trial tenant created for this lab only; automatic renewal turned off |
| Device | Owned, disposable Windows 11 Pro VM (version 26H2, OS build 26300.10253) on VMware Workstation Pro (Windows host); local account only, not Entra-joined |
| Network | NAT (VMnet8); not bridged into the home network |
| SMB client for BF-01 | The Windows host via its VMnet8 adapter |
| Account lockout | Windows default, recorded with `net accounts` before BF-01 |
| LSA protection, VBS / Credential Guard | Recorded by `Get-LabDefenderState.ps1` before AT-04 |
| Atomic Red Team | Test definitions installed with `-noPayloads`; no Defender exclusions; atomics from the master branch, downloaded 2026-12-13 21:45-21:49Z |
| Onboarding | Local script, standard connectivity |
| Defender AV | Active mode, real-time protection on, no exclusions |
| ASR rules | Audit mode only (see `scripts/windows/Set-LabAsrAuditMode.ps1`) |
| Observation window | At least 30 minutes after each test before the result is recorded |

## Tests

| ID | Technique | Procedure | ART test no. | Expected telemetry | Expected alert or block |
| --- | --- | --- | --- | --- | --- |
| DT-01 | – | Official MDE detection test command | – | `cmd.exe` starting `powershell.exe` in `DeviceProcessEvents` | Alert in the portal within about 10 minutes (Microsoft documentation) |
| BF-01 | T1110 (pattern only) | Pre-check: one wrong-password attempt produces exactly one 4625 in the VM; then at least 10 min pause. Run: five SMB logons (`net use` to IPC$) with a wrong password from the Windows host, then one with the correct password | – | 5 × `LogonFailed`, 1 × `LogonSuccess`, `LogonType` Network, `RemoteIP` = host VMnet8 address | `02-failed-logons-then-success.kql` returns exactly one row with 5 failures. No Defender alert expected for this volume |
| AT-01 | T1059.001 PowerShell | Encoded PowerShell command without download (candidate: "PowerShell Command Execution") | 17 | `DeviceProcessEvents` with the command line | Hypothesis: no alert (benign payload). ASR audit event for obfuscated scripts possible |
| AT-02 | T1053.005 Scheduled Task | Create a scheduled task with schtasks.exe (candidate: "Scheduled task Local") | 2 | `DeviceEvents` `ScheduledTaskCreated` and `schtasks.exe` in `DeviceProcessEvents` | Hypothesis: no alert |
| AT-03 | T1547.001 Run key | Write a value under `...\CurrentVersion\Run` (candidate: "Reg Key Run") | 1 | `DeviceRegistryEvents` `RegistryValueSet` | Hypothesis: no alert |
| AT-04 | T1003.001 LSASS memory | Dump LSASS with comsvcs.dll MiniDump (candidate: "Dump LSASS.exe Memory using comsvcs.dll") | 2 | `rundll32.exe` with `comsvcs` / `MiniDump` in `DeviceProcessEvents`; ASR audit event `AsrLsassCredentialTheftAudited` possible | Hypothesis: block and/or alert. If LSA protection is active, the dump fails regardless of Defender; state taken from `Get-LabDefenderState.ps1` before the run |
| AT-05 | T1087.001 Local account discovery | Enumerate local accounts (test 8, current name "Enumerate all accounts on Windows (Local)"; listed in the plan as "Enumerate all accounts (Local)") | 8 | `DeviceProcessEvents` | Hypothesis: no alert; telemetry only |

## Results

Filled in after execution. One line per test: time window (UTC), alert titles and IDs (redacted), ASR events, query used, screenshot reference, deviation from expectation and its explanation.

| ID | Executed (UTC) | Observed telemetry | Observed alert / block | Matches expectation |
| --- | --- | --- | --- | --- |
| DT-01 | Run 1: 2026-12-13 21:07:41Z (invalid, see telemetry column). Run 2: 2026-12-13 21:18:26Z | Run 1: started from PowerShell instead of cmd.exe; the calling shell expanded `$ErrorActionPreference` and split the line at `;`, so the child `powershell.exe` received only `-NoExit -ExecutionPolicy Bypass -WindowStyle Hidden Continue = silentlycontinue`; no event contains the test string. Run 2: `cmd.exe` (PID 1840) started `powershell.exe` (PID 9288) with the full test command (`DeviceProcessEvents` ProcessCreated), followed by `DeviceEvents` ProcessPrimaryTokenModified and PowerShellCommand. Query: `09-detection-test-evidence.kql` | Run 1: none. Run 2: "[Test Alert] Suspicious Powershell commandline", severity Informational, category Execution, T1059.001, detection source EDR (Behavior); first activity 21:18:26Z, generated 21:21:20Z (about 3 minutes); grouped into incident 1 | Run 2: yes. Run 1: not a valid execution of the procedure |
| BF-01 | | | | |
| AT-01 | | | | |
| AT-02 | | | | |
| AT-03 | | | | |
| AT-04 | | | | |
| AT-05 | | | | |

## Observations

- Onboarding (local script, standard connectivity) reported success; the device was listed in the portal with last update 16:42Z; `Get-LabDefenderState.ps1` at 16:44:05Z showed Sense Running and OnboardingState 1. Device health query `01-device-health.kql`: Onboarded, Active.
- Tamper protection: `IsTamperProtected` was True before onboarding and False at 16:44:05Z after onboarding. The tenant setting was already On; the owner switched it off and on and saved it at about 16:51Z. At 21:18Z the VM reported True with source ATP.
- The portal showed "First device detection test: completed" before run 2 (checked at about 21:17Z), although no run 1 event contains the test string. The cause was not determined.
- The detection test command on the portal onboarding page uses `C:\\test-WDATP-test`, the Microsoft Learn page uses `C:\\test-MDATP-test`. Run 2 used the Learn page version, as the runbook specifies.
- `00-schema-check.kql` returned no rows at about 21:30Z: no `DeviceLogonEvents` since onboarding yet. ActionType and LogonType literals are not yet confirmed.
- `00-schema-check.kql` after a lock and unlock of the VM: `LogonSuccess` / `Interactive` (3 events) and `LogonAttempted` / `Unknown` (1 event) at 21:37:18Z. `LogonSuccess` is confirmed; `LogonFailed` and `Network` are confirmed by the BF-01 pre-check before BF-01 is evaluated.
- `Set-LabAsrAuditMode.ps1`: four ASR rules in audit mode, readback passed (all action 2), before 21:45:35Z.
- Atomic Red Team was installed between 21:45:35Z and 21:49:40Z with `-getAtomics -noPayloads`. Windows Security reported "Threats found" twice at about 21:49Z; threat names and actions are recorded in a later entry.
- Atomic Red Team installation: Windows Security quarantined two files at 21:49Z, both severity Severe, category Trojan: `C:\AtomicRedTeam\atomics\T1059.002\T1059.002.yaml` (embedded Python Base64) and `C:\AtomicRedTeam\atomics\T1553.005\T1553.005.yaml`. Neither belongs to the five selected tests. The portal raised two Antivirus alerts at 21:49Z: "'Empyre' malware was prevented" and "'PShellBr' malware was prevented" (severity Informational, category Malware); which alert belongs to which file was not checked. Defender grouped them with the DT-01 test alert into incident 1, renamed "Multiple threat families detected on one endpoint" (3 alerts, priority score 26).
- Commands of all five selected tests were checked with `-ShowDetails` at 21:57Z before execution. None lists dependencies, so `-GetPrereqs` was not run. AT-02 schedules `cmd.exe` for 20:10 local time, which is earlier than the run time, so the task is created but not triggered. While checking, `04-powershell-encoded.kql` was found not to match the `-e` short form used by AT-01 and was fixed before execution (commit "Fix encoded-command match ...").
- Execution schedule: tests start about 10 minutes apart in the order AT-01, AT-02, AT-03, AT-05, AT-04 (AT-04 last because the strongest response is expected there). Each result is recorded at least 30 minutes after its own start. This differs from the one-test-at-a-time order in the runbook; the plan's observation window is unchanged.
