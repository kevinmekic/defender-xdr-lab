# Runbook

Order of work for one lab run. Times are rough estimates. Steps marked **(user)** need the owner's own accounts, verification codes or approval and are never done by a tool.

## Safety rules

- Only the owned, disposable test VM is onboarded and used for tests. Never the main Windows PC or the Mac.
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

## Phase 2: VM onboarding (60–90 min)

1. In VMware Fusion, switch the VM network from *Private to my Mac* to *Share with my Mac* (NAT). Defender for Endpoint needs internet access to the Defender cloud; the earlier host-only setup has none.
2. Start the VM, note its new IPv4 address and the Mac's address on the NAT network.
3. Run `scripts/windows/Get-LabDefenderState.ps1` once **before** onboarding and save the output privately as the baseline.
4. Portal: **Settings → Endpoints → Onboarding**, select the Windows 10/11 group (not the generic "Windows" entry), deployment method **Local script (for up to 10 devices)**, download `GatewayWindowsDefenderATPOnboardingPackage.zip`. Copy it into the VM only.
5. In the VM, extract it and run `WindowsDefenderATPLocalOnboardingScript.cmd` from an elevated Command Prompt. Press a key when asked.
6. Check the device in **Assets → Devices**: onboarded, sensor health active. This typically takes several minutes.
7. Run `Get-LabDefenderState.ps1` again and keep the output privately.
8. **DT-01:** run Microsoft's documented detection test command from an elevated Command Prompt in the VM (exact command on the *Run a detection test* page). An alert should appear within about 10 minutes.

## Phase 3: baseline queries (20 min)

1. Run `queries/kql/00-schema-check.kql`. Confirm the actual `ActionType` and `LogonType` values. If they differ from the literals in `02-failed-logons-then-success.kql`, fix the query **before** BF-01 and note the change.
2. Run `01-device-health.kql`.

## Phase 4: ASR audit mode and Atomic Red Team (2–3 h)

1. In the VM, elevated PowerShell: run `scripts/windows/Set-LabAsrAuditMode.ps1`. It adds four ASR rules in audit mode and reads all configured rules back.
2. Install the framework only: `Install-Module -Name invoke-atomicredteam,powershell-yaml -Scope CurrentUser`.
3. For each technique: `Invoke-AtomicTest <Technique> -ShowDetailsBrief`, choose one test, enter its number in the plan and commit.
4. Per test: `Invoke-AtomicTest <Technique> -TestNumbers <n> -GetPrereqs`, then `-CheckPrereqs`, then run `Invoke-AtomicTest <Technique> -TestNumbers <n>`. Note the UTC start and end time.
5. Wait at least 30 minutes. Run the matching KQL query and `07-alerts-and-evidence.kql`. Take redacted screenshots of alert, incident and process tree.
6. Clean up: `Invoke-AtomicTest <Technique> -TestNumbers <n> -Cleanup`.
7. Record the result in the plan. Deviations are explained, not removed.

## Phase 5: SMB failed logons (BF-01, 45 min)

Same procedure as in soc-detection-lab, now on the NAT network.

1. The VM firewall rule `SOC-Lab-SMB-Allow-Mac` still allows only the old host-only Mac address. Update its remote address to the Mac's NAT address and read it back:
   `Get-NetFirewallRule -Name 'SOC-Lab-SMB-Allow-Mac' | Get-NetFirewallAddressFilter | Set-NetFirewallAddressFilter -RemoteAddress <Mac NAT IP>`
2. From the Mac: five `smbutil view -f //lab-auth01@<VM IP>` runs with a wrong password, then one with the correct password. One invocation produced one 4625 in the earlier lab.
3. Wait 30 minutes, run `02-failed-logons-then-success.kql` and compare with the expectation.

## Phase 6: write-up (1–2 h)

1. Fill the results table in the plan and the README.
2. Update `docs/project-status.md`, `docs/limitations.md` and the disclosure.
3. Keep the device onboarded until the trial ends; offboard with the offboarding script before the trial expires. The offboarding package is valid for seven days after download.

## Optional: Defender for Office 365 (3–5 h)

Anti-phishing and Safe Links policies for test users, plus one attack simulation against the tenant's own test users. Only in the lab tenant.
