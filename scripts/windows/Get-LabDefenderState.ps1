# Read-only snapshot of the Defender state on the test VM.
# Changes nothing. Run in an elevated Windows PowerShell before and after onboarding.
# Optional: -OutFile writes the snapshot as JSON. Keep that file private; it is not committed.
param(
    [string]$OutFile
)

& {
    $ErrorActionPreference = 'Stop'

    $status = Get-MpComputerStatus
    $sense = Get-Service -Name 'Sense' -ErrorAction SilentlyContinue

    $onboardingState = $null
    $statusKey = 'HKLM:\SOFTWARE\Microsoft\Windows Advanced Threat Protection\Status'
    if (Test-Path $statusKey) {
        $onboardingState = (Get-ItemProperty -Path $statusKey -ErrorAction SilentlyContinue).OnboardingState
    }

    $pref = Get-MpPreference
    $asr = @()
    if ($pref.AttackSurfaceReductionRules_Ids) {
        $count = [math]::Min($pref.AttackSurfaceReductionRules_Ids.Count, $pref.AttackSurfaceReductionRules_Actions.Count)
        $asr = 0..($count - 1) | ForEach-Object {
            [pscustomobject]@{
                Id     = [string]$pref.AttackSurfaceReductionRules_Ids[$_]
                Action = [int]$pref.AttackSurfaceReductionRules_Actions[$_]
            }
        }
    }

    $snapshot = [pscustomobject]@{
        CapturedUtc               = (Get-Date).ToUniversalTime().ToString('o')
        ComputerName              = $env:COMPUTERNAME
        AMRunningMode             = [string]$status.AMRunningMode
        AMProductVersion          = [string]$status.AMProductVersion
        RealTimeProtectionEnabled = [bool]$status.RealTimeProtectionEnabled
        IsTamperProtected         = [bool]$status.IsTamperProtected
        SenseServiceStatus        = if ($sense) { [string]$sense.Status } else { 'NotInstalled' }
        OnboardingState           = $onboardingState
        AsrRules                  = $asr
        ExclusionPathCount        = @($pref.ExclusionPath | Where-Object { $_ }).Count
    }

    $snapshot | Format-List
    if ($snapshot.AsrRules.Count -gt 0) { $snapshot.AsrRules | Format-Table -AutoSize }

    if ($OutFile) {
        $snapshot | ConvertTo-Json -Depth 4 | Set-Content -Path $OutFile -Encoding UTF8
        Write-Host "Snapshot written to $OutFile"
    }
}
