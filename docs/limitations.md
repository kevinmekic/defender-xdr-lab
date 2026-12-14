# Limitations

- **One device, one tenant.** A single disposable Windows 11 VM in a Microsoft 365 E5 trial tenant. No domain, no Intune, no production policies.
- **Single techniques, not adversaries.** Atomic Red Team tests imitate one technique at a time with known artifacts. They do not show how Defender behaves against a real intrusion chain.
- **An absent alert is not a blind spot.** Defender may record telemetry without raising an alert, correlate later, or behave differently with other cloud settings, versions or signals. Every "no alert" is reported together with the telemetry that was present.
- **Versions change.** Detection content, product versions and portal behavior change over time. Results hold for the recorded dates and versions only.
- **KQL port of the brute-force rule.** The Python rule breaks ties between failures and a success at the same microsecond by Windows RecordID. Defender's `ReportId` is a per-device counter with different semantics, so that tie-break is not ported. Deduplication is left to the service.
- **Threshold and window** (5 failures, 300 seconds) are didactic lab settings, not recommendations.
- **Network.** The VM runs on VMware NAT (VMnet8) because the sensor needs the Defender cloud. It has internet access during the lab but is not bridged into the home network.
- **Windows edition.** Windows 11 Pro 26H2 (OS build 26300.10253) instead of the Enterprise Evaluation planned first. Default security features (for example LSA protection, VBS) depend on edition, build and virtual hardware; their state is recorded before AT-04.
- **Host as SMB client.** BF-01 uses the Windows host as the SMB client over VMnet8. The source address is the host's virtual adapter, not a remote machine on another network.
- **Test definitions without payloads.** Atomic Red Team is installed with `-noPayloads`; tests that need payloads download them only via `-GetPrereqs`, and Defender may block that. Such blocks are results.
- **File transfer.** Files reach the VM through a read-only shared folder that is enabled only while copying and disabled before the Atomic Red Team tests.
- **Shared hidden parent shell.** All Atomic Red Team tests ran from the hidden PowerShell left over from the failed first detection test run. Defender saw every test in that context, so the alerts are not independent per test and the "no alert" hypotheses were not tested in isolation.
- **Account containment.** Attack disruption contained both local accounts during the lab; later steps on the same VM ran under these conditions.
- **Raw evidence private.** Screenshots and CSV exports contain IP addresses, SIDs and device IDs and stay outside the repository.
