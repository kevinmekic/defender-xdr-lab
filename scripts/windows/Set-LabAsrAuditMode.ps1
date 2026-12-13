# Adds four ASR rules in audit mode on the test VM and reads all configured rules back.
# Uses Add-MpPreference so existing rules are not overwritten (Set-MpPreference would replace them).
# Run in an elevated Windows PowerShell on the onboarded test VM only.
param(
    [Parameter(Mandatory = $true)]
    [string]$ExpectedComputerName
)

& {
    $ErrorActionPreference = 'Stop'

    if ($env:COMPUTERNAME -ne $ExpectedComputerName) { throw 'Wrong computer. Run this only on the test VM.' }
    $principal = [System.Security.Principal.WindowsPrincipal]::new(
        [System.Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Open Windows PowerShell as Administrator.'
    }

    # GUIDs from Microsoft's ASR rules reference (see docs/sources.md).
    $rules = [ordered]@{
        '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2' = 'Block credential stealing from LSASS'
        '5beb7efe-fd9a-4556-801d-275e5ffc04cc' = 'Block execution of potentially obfuscated scripts'
        'd1e49aac-8f56-4280-b9ba-993a6d77406c' = 'Block process creations originating from PSExec and WMI commands'
        'e6db77e5-3df2-4cf1-b95a-636979351e5b' = 'Block persistence through WMI event subscription'
    }

    foreach ($id in $rules.Keys) {
        Add-MpPreference -AttackSurfaceReductionRules_Ids $id -AttackSurfaceReductionRules_Actions AuditMode
    }

    # Read back. Action 2 = audit mode.
    $pref = Get-MpPreference
    $count = [math]::Min($pref.AttackSurfaceReductionRules_Ids.Count, $pref.AttackSurfaceReductionRules_Actions.Count)
    $configured = @(0..($count - 1) | ForEach-Object {
        [pscustomobject]@{
            Id     = [string]$pref.AttackSurfaceReductionRules_Ids[$_]
            Action = [int]$pref.AttackSurfaceReductionRules_Actions[$_]
            Name   = $rules[[string]$pref.AttackSurfaceReductionRules_Ids[$_]]
        }
    })
    $configured | Format-Table -AutoSize

    $missing = @($rules.Keys | Where-Object { $id = $_; -not ($configured | Where-Object { $_.Id -eq $id -and $_.Action -eq 2 }) })
    if ($missing.Count -gt 0) {
        throw "Readback failed, not in audit mode: $($missing -join ', ')"
    }
    Write-Host 'AsrAuditReadback Passed'
}
