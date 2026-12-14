# Runbook

Order of work for one lab run. Times are rough estimates. Steps marked **(user)** need the owner's own accounts, verification codes or approval and are never done by a tool.

## Safety rules

- Only the owned, disposable test VM is onboarded and used for tests. Never the Windows host PC.
- No Defender exclusions. If Defender quarantines an Atomic Red Team payload, that is a result and is recorded, not worked around.
- The onboarding package, offboarding package, tenant ID, device IDs, user principal names and raw exports never go into Git (`.gitignore` covers the usual paths). Screenshots are redacted before they are committed.
- Expected outcomes in `plan/expected-outcomes.md` are committed before each test.

## Phase 0: fix the plan (30 min)

1. Review `plan/expected-outcomes.md`, change expectations where needed.
2. Commit it. Record commit hash and time in `docs/project-status.md`.

## Phase 1: trial tenant (45–60 min, user)

Follow Microsoft's guide *Set up your Microsoft Defender XDR trial in a lab environment* (see [sources](sources.md)). The Microsoft 365 E5 trial provides 25 user licenses for one month.

1. Create the tenant and start the Microsoft 365 E5 trial in the Microsoft 365 admin center (**Billing → Purchase services → Microsoft 365 E5 → Start free trial**).
2. If a payment method is requested, check the renewal settings and turn off automatic renewal right away.
3. Assign the E5 license to the admin account. Enable MFA for the admin account.
4. Open the Defender portal (`security.microsoft.com`) and complete the first-run setup for endpoints. Choose an EU data storage location.

## Phase 2: VM build and onboarding (2–3 h)

VM build on the Windows host with VMware Workstation Pro:

1. Create a new VM from a Windows 11 ISO (this run: Windows 11 Pro; the Enterprise Evaluation from the Microsoft Evaluation Center also works): 8 GB RAM, 4 vCPUs, 80 GB disk. Workstation needs VM encryption for the virtual TPM; choose the option that encrypts only the files needed to support a TPM.
2. Network adapter: NAT (VMnet8). Not bridged: the VM must not join the home network. NAT gives the sensor the internet access it needs for the Defender cloud.
3. During setup create a local account only (this run: network adapter disconnected during setup; on Enterprise editions Sign-in options → Domain join instead also works). No Microsoft account, no OneDrive or settings sync, no Entra join. Reason: AT-04 dumps LSASS memory, so no personal account material may be present on the VM.
4. Install Windows updates and VMware Tools. In the VM settings disable shared folders, drag and drop and copy/paste.
5. Snapshot 1: clean and updated.
6. File transfer: a read-only shared folder that contains only the files needed (onboarding package, `scripts/windows/`), enabled only while copying and disabled again right after. It stays disabled from Phase 4 on.
7. Note the VM's IPv4 address and the host's address on the adapter "VMware Network Adapter VMnet8" (`ipconfig` on the host). Both stay private.
8. Baseline before onboarding, elevated Windows PowerShell in the VM:
   `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Get-LabDefenderState.ps1 -OutFile .\state-before.json`
   Keep the JSON private. The snapshot also records OS build, LSA protection and VBS / Credential Guard state, which matter for AT-04.
9. Snapshot 2: before onboarding.
10. Portal: **Settings → Endpoints → Onboarding**, select the Windows 10/11 group (not the generic "Windows" entry), deployment method **Local script (for up to 10 devices)**, download `GatewayWindowsDefenderATPOnboardingPackage.zip`. Copy it into the VM only.
11. In the VM, extract it and run `WindowsDefenderATPLocalOnboardingScript.cmd` from an elevated Command Prompt. Press a key when asked.
12. Check the device in **Assets → Devices**: onboarded, sensor health active. This typically takes several minutes.
13. Run `Get-LabDefenderState.ps1` again with `-OutFile .\state-after.json` and keep the output privately. Compare `IsTamperProtected` with the baseline; after onboarding it follows the tenant setting.
14. **DT-01:** run Microsoft's documented detection test command, copied unchanged from the *Run a detection test* page, from an elevated Command Prompt in the VM. Note UTC start time. An alert should appear within about 10 minutes. Run it in cmd.exe, not in PowerShell: PowerShell expands `$...` and splits the line at `;` before the child process starts.

## Phase 3: baseline queries (20 min)

1. Run `queries/kql/00-schema-check.kql`. Confirm the actual `ActionType` and `LogonType` values. If they differ from the literals in `02-failed-logons-then-success.kql`, fix the query **before** BF-01 and note the change. If it returns no rows, lock and unlock the VM once (Win+L), wait about 15 minutes and run it again.
2. Run `01-device-health.kql`.

## Phase 4: ASR audit mode and Atomic Red Team (2–3 h)

1. Open a fresh elevated Windows PowerShell for the tests and check it with `(Get-CimInstance Win32_Process -Filter "ProcessId=$PID").CommandLine`; the output must be the plain PowerShell path. Never reuse a window in which a test or detection command ran.
2. In the VM, elevated PowerShell: run `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Set-LabAsrAuditMode.ps1 -ExpectedComputerName <VM name>`. It adds four ASR rules in audit mode and reads all configured rules back.
3. Install the framework and the test definitions without payloads (no Defender exclusions):
   `IEX (IWR 'https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicredteam.ps1' -UseBasicParsing); Install-AtomicRedTeam -getAtomics -noPayloads`
   Any Defender reaction during installation is recorded with its time window as a setup observation and is not attributed to a test.
4. For each technique: `Invoke-AtomicTest <Technique> -ShowDetailsBrief`, choose one test, enter its number in the plan and commit.
5. Per test: `Invoke-AtomicTest <Technique> -TestNumbers <n> -GetPrereqs`, then `-CheckPrereqs`, then run `Invoke-AtomicTest <Technique> -TestNumbers <n>`. Note the UTC start and end time.
6. Wait at least 30 minutes. Run the matching KQL query and `07-alerts-and-evidence.kql`. Take redacted screenshots of alert, incident and process tree.
7. Clean up: `Invoke-AtomicTest <Technique> -TestNumbers <n> -Cleanup`.
8. Record the result in the plan. Deviations are explained, not removed.

## Phase 5: SMB failed logons (BF-01, 60 min)

Run this phase before Phase 4: if attack disruption contains the account that creates the test user, the new user is contained as well.

Same detection rule as in soc-detection-lab; the SMB client is now the Windows host on VMnet8.

1. In the VM, elevated PowerShell: create the local test user and allow SMB only from the host's VMnet8 address:
   `$pw = Read-Host -AsSecureString 'Test password'`
   `New-LocalUser -Name 'lab-auth01' -Password $pw -PasswordNeverExpires -Description 'BF-01 test user'`
   `New-NetFirewallRule -Name 'Lab-SMB-Allow-Host' -DisplayName 'Lab SMB from host (BF-01)' -Direction Inbound -Protocol TCP -LocalPort 445 -RemoteAddress <host VMnet8 IP> -Action Allow -Profile Any`
   `Get-NetFirewallRule -Name 'Lab-SMB-Allow-Host' | Get-NetFirewallAddressFilter`
   The password exists only in the VM and is never committed. No other sharing is enabled.
2. Record `net accounts` (lockout threshold, window, duration) and `auditpol /get /subcategory:"Logon"` privately.
3. Pre-check from the host, in cmd.exe (not PowerShell, so no password lands in PSReadLine history): `net use` must show no connection to the VM. Run one attempt with a wrong password:
   `net use \\<VM IP>\IPC$ /user:<VM name>\lab-auth01 *`
   Enter the password at the prompt.
   In the VM confirm that exactly one new event 4625 was written:
   `(Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625; StartTime=(Get-Date).AddMinutes(-5)} -ErrorAction SilentlyContinue).Count`
   If the count is not 1, stop and adjust the procedure before BF-01.
4. Wait at least 10 minutes. This resets the lockout counter (Windows 11 default: 10 failures within 10 minutes) and keeps the pre-check outside the 300-second window.
5. From the host in cmd.exe: five attempts with a wrong password, then one with the correct password, each as `net use \\<VM IP>\IPC$ /user:<VM name>\lab-auth01 *` with the password typed at the prompt. After each attempt run `net use \\<VM IP>\IPC$ /delete` if a connection exists. Note UTC start and end time. Count the attempts; an aborted prompt (Ctrl+C) produces no event.
6. Wait 30 minutes, run `02-failed-logons-then-success.kql` and compare with the expectation.
7. Afterwards remove the firewall rule and disable the test user.

## Phase 6: write-up (1–2 h)

1. Fill the results table in the plan and the README.
2. Update `docs/project-status.md`, `docs/limitations.md` and the disclosure.
3. Keep the device onboarded until the trial ends; offboard with the offboarding script before the trial expires. The offboarding package is valid for seven days after download.

## Optional: Defender for Office 365 (3–5 h)

Anti-phishing and Safe Links policies for test users, plus one attack simulation against the tenant's own test users. Only in the lab tenant.
