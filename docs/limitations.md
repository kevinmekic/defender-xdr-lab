# Limitations

- **One device, one tenant.** A single disposable Windows 11 VM in a Microsoft 365 E5 trial tenant. No domain, no Intune, no production policies.
- **Single techniques, not adversaries.** Atomic Red Team tests imitate one technique at a time with known artifacts. They do not show how Defender behaves against a real intrusion chain.
- **An absent alert is not a blind spot.** Defender may record telemetry without raising an alert, correlate later, or behave differently with other cloud settings, versions or signals. Every "no alert" is reported together with the telemetry that was present.
- **Versions change.** Detection content, product versions and portal behavior change over time. Results hold for the recorded dates and versions only.
- **KQL port of the brute-force rule.** The Python rule breaks ties between failures and a success at the same microsecond by Windows RecordID. Defender's `ReportId` is a per-device counter with different semantics, so that tie-break is not ported. Deduplication is left to the service.
- **Threshold and window** (5 failures, 300 seconds) are didactic lab settings, not recommendations.
- **Network change.** The VM runs on NAT instead of the earlier host-only network because the sensor needs the Defender cloud. The VM is therefore no longer isolated from the internet during the lab.
- **Windows activation.** The test VM's Windows license showed a notification state in the earlier lab. Its effect on onboarding was not tested beforehand.
