# Turns Microsoft Defender real-time protection on and removes the exclusions of the runner image,
# so that chDB's files are scanned the way they are on an ordinary Windows machine. Needs admin.
# The image (actions/runner-images, images/windows/scripts/build/Configure-WindowsDefender.ps1)
# sets DisableRealtimeMonitoring, excludes C:\ and D:\ and may force passive mode; this undoes that.
# Prints the state before and after; exits 0 even when Defender cannot be enabled (the state is
# then visible in the log, and the test still runs), and writes RISK_DEFENDER_RTP=True/False to
# $env:GITHUB_ENV.
$ErrorActionPreference = 'Continue'

function Show-State([string]$Label) {
    Write-Host "== Defender state $Label"
    try {
        Get-MpComputerStatus | Select-Object AMServiceEnabled, AntivirusEnabled, RealTimeProtectionEnabled, OnAccessProtectionEnabled, IoavProtectionEnabled, BehaviorMonitorEnabled, IsTamperProtected, AMRunningMode | Format-List | Out-String | Write-Host
        $p = Get-MpPreference
        Write-Host "DisableRealtimeMonitoring=$($p.DisableRealtimeMonitoring) ExclusionPath=$($p.ExclusionPath -join ';') ExclusionProcess=$($p.ExclusionProcess -join ';') ExclusionExtension=$($p.ExclusionExtension -join ';')"
    } catch {
        Write-Host "Get-MpComputerStatus failed: $_"
    }
    Get-Service WinDefend -ErrorAction SilentlyContinue | Format-List Name, Status, StartType | Out-String | Write-Host
}

Show-State 'before'
try {
    $svc = Get-Service WinDefend -ErrorAction Stop
    if ($svc.Status -ne 'Running') {
        Set-Service WinDefend -StartupType Automatic -ErrorAction SilentlyContinue
        Start-Service WinDefend -ErrorAction SilentlyContinue
    }
} catch {
    Write-Host "WinDefend service: $_"
}
foreach ($key in 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender', 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection') {
    if (Test-Path $key) {
        Get-ItemProperty $key | Out-String | Write-Host
        foreach ($name in 'DisableAntiSpyware', 'DisableRealtimeMonitoring', 'DisableOnAccessProtection', 'DisableIOAVProtection', 'DisableBehaviorMonitoring') {
            Remove-ItemProperty -Path $key -Name $name -ErrorAction SilentlyContinue
        }
    }
}
$atp = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Advanced Threat Protection'
if (Test-Path $atp) { Remove-ItemProperty -Path $atp -Name 'ForceDefenderPassiveMode' -ErrorAction SilentlyContinue }
try {
    Set-MpPreference -DisableArchiveScanning $false -DisableScanningNetworkFiles $false -DisableAutoExclusions $false -ErrorAction SilentlyContinue
    Set-MpPreference -DisableRealtimeMonitoring $false -DisableIOAVProtection $false -DisableBehaviorMonitoring $false -DisableScriptScanning $false -ErrorAction Stop
    $p = Get-MpPreference
    foreach ($x in @($p.ExclusionPath)) { if ($x) { Remove-MpPreference -ExclusionPath $x } }
    foreach ($x in @($p.ExclusionProcess)) { if ($x) { Remove-MpPreference -ExclusionProcess $x } }
    foreach ($x in @($p.ExclusionExtension)) { if ($x) { Remove-MpPreference -ExclusionExtension $x } }
} catch {
    Write-Host "Set-MpPreference failed: $_"
}
Start-Sleep -Seconds 5
Show-State 'after'
$rtp = $false
try { $rtp = [bool](Get-MpComputerStatus).RealTimeProtectionEnabled } catch {}
Write-Host "RealTimeProtectionEnabled=$rtp"
if ($env:GITHUB_ENV) { "RISK_DEFENDER_RTP=$rtp" | Out-File -Append -Encoding utf8 $env:GITHUB_ENV }
exit 0
