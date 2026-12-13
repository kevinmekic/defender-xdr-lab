# Read-only snapshot of the Defender state on the test VM.
# Changes nothing. Run in an elevated Windows PowerShell before and after onboarding.
# Optional: -OutFile writes the snapshot as JSON. Keep that file private; it is not committed.
#
# Besides the Defender fields, the snapshot records (each field is $null if it cannot be read):
#   OsCaption                Win32_OperatingSystem.Caption
#   OsDisplayVersion         DisplayVersion under HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion
#   OsBuild                  CurrentBuild.UBR from the same key
#   LsaRunAsPPL              RunAsPPL under HKLM:\SYSTEM\CurrentControlSet\Control\Lsa ($null if absent)
#   LsassPplEventTime        Time (UTC) of the newest System event Microsoft-Windows-Wininit Id 12
#   LsassPplEventMessage     Message of that event ($null if none)
#   LastBootUtc              Last boot time (UTC)
#   VbsStatus                Win32_DeviceGuard.VirtualizationBasedSecurityStatus
#                            (0 off, 1 enabled but not running, 2 running)
#   SecurityServicesRunning  Win32_DeviceGuard.SecurityServicesRunning joined with ","
#                            (1 = Credential Guard, 2 = HVCI)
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
    $asrIds = @($pref.AttackSurfaceReductionRules_Ids | Where-Object { $null -ne $_ })
    $asrActions = @($pref.AttackSurfaceReductionRules_Actions | Where-Object { $null -ne $_ })
    if ($asrIds.Count -gt 0 -and $asrActions.Count -gt 0) {
        $count = [math]::Min($asrIds.Count, $asrActions.Count)
        $asr = @(0..($count - 1) | ForEach-Object {
            [pscustomobject]@{
                Id     = [string]$asrIds[$_]
                Action = [int]$asrActions[$_]
            }
        })
    }

    # Additional read-only fields. A failed read yields $null instead of aborting.
    function Get-ValueOrNull([scriptblock]$Block) {
        try { & $Block } catch { $null }
    }

    $os = Get-ValueOrNull { Get-CimInstance -ClassName Win32_OperatingSystem }
    $cv = Get-ValueOrNull { Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' }
    $dg = Get-ValueOrNull { Get-CimInstance -Namespace 'root\Microsoft\Windows\DeviceGuard' -ClassName Win32_DeviceGuard }
    $pplEvent = Get-ValueOrNull {
        Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Wininit'; Id = 12 } -MaxEvents 1
    }

    $osCaption = Get-ValueOrNull { if ($os) { [string]$os.Caption } else { $null } }
    $osDisplayVersion = Get-ValueOrNull { if ($cv -and $cv.DisplayVersion) { [string]$cv.DisplayVersion } else { $null } }
    $osBuild = Get-ValueOrNull { if ($cv -and $cv.CurrentBuild) { '{0}.{1}' -f $cv.CurrentBuild, $cv.UBR } else { $null } }
    $lsaRunAsPpl = Get-ValueOrNull {
        [int](Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name 'RunAsPPL').RunAsPPL
    }
    $lsassPplEventTime = Get-ValueOrNull { if ($pplEvent) { $pplEvent.TimeCreated.ToUniversalTime().ToString('o') } else { $null } }
    $lsassPplEventMessage = Get-ValueOrNull { if ($pplEvent) { [string]$pplEvent.Message } else { $null } }
    $lastBootUtc = Get-ValueOrNull { if ($os) { $os.LastBootUpTime.ToUniversalTime().ToString('o') } else { $null } }
    $vbsStatus = Get-ValueOrNull { if ($dg) { [int]$dg.VirtualizationBasedSecurityStatus } else { $null } }
    $securityServicesRunning = Get-ValueOrNull { if ($dg) { (@($dg.SecurityServicesRunning) -join ',') } else { $null } }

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
        OsCaption                 = $osCaption
        OsDisplayVersion          = $osDisplayVersion
        OsBuild                   = $osBuild
        LsaRunAsPPL               = $lsaRunAsPpl
        LsassPplEventTime         = $lsassPplEventTime
        LsassPplEventMessage      = $lsassPplEventMessage
        LastBootUtc               = $lastBootUtc
        VbsStatus                 = $vbsStatus
        SecurityServicesRunning   = $securityServicesRunning
    }

    $snapshot | Format-List
    if ($snapshot.AsrRules.Count -gt 0) { $snapshot.AsrRules | Format-Table -AutoSize }

    if ($OutFile) {
        $snapshot | ConvertTo-Json -Depth 4 | Set-Content -Path $OutFile -Encoding UTF8
        Write-Host "Snapshot written to $OutFile"
    }
}
