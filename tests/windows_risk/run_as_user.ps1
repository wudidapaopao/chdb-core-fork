# Runs win_risk_check.py as a freshly created, non-administrator local user and relays its output.
#
#   pwsh run_as_user.ps1 -Python C:\...\python.exe -Wheel C:\...\chdb_core-...-win_amd64.whl -Script C:\...\win_risk_check.py
#
# The user is a plain member of "Users": no admin token, no SeCreateSymbolicLinkPrivilege (unless
# Developer Mode is on, which the script reports). The test runs from a scheduled task with a stored
# password (a real logon of that user, with its own profile and %TEMP%); if the task cannot be used,
# it falls back to Start-Process -Credential. Exit code: the exit code of the test, 3 if it never ran.
param(
    [Parameter(Mandatory = $true)][string]$Python,
    [Parameter(Mandatory = $true)][string]$Wheel,
    [Parameter(Mandatory = $true)][string]$Script,
    [string]$UserName = 'chdbrisk',
    [string]$WorkDir = 'C:\Users\Public\chdbrisk',
    [string]$CheckArgs = 'all',
    [int]$TimeoutMinutes = 50
)
$ErrorActionPreference = 'Stop'

Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Security.Principal;
public static class ChdbLsa {
    [StructLayout(LayoutKind.Sequential)]
    struct LSA_UNICODE_STRING { public ushort Length; public ushort MaximumLength; public IntPtr Buffer; }
    [StructLayout(LayoutKind.Sequential)]
    struct LSA_OBJECT_ATTRIBUTES { public int Length; public IntPtr RootDirectory; public IntPtr ObjectName; public uint Attributes; public IntPtr SecurityDescriptor; public IntPtr SecurityQualityOfService; }
    [DllImport("advapi32.dll")] static extern uint LsaOpenPolicy(IntPtr systemName, ref LSA_OBJECT_ATTRIBUTES attributes, uint access, out IntPtr handle);
    [DllImport("advapi32.dll")] static extern uint LsaAddAccountRights(IntPtr handle, byte[] sid, LSA_UNICODE_STRING[] rights, uint count);
    [DllImport("advapi32.dll")] static extern uint LsaClose(IntPtr handle);
    [DllImport("advapi32.dll")] static extern uint LsaNtStatusToWinError(uint status);
    public static void Grant(string account, string right) {
        var sid = (SecurityIdentifier)new NTAccount(account).Translate(typeof(SecurityIdentifier));
        var bytes = new byte[sid.BinaryLength];
        sid.GetBinaryForm(bytes, 0);
        var attributes = new LSA_OBJECT_ATTRIBUTES();
        IntPtr handle;
        uint status = LsaOpenPolicy(IntPtr.Zero, ref attributes, 0x00000810, out handle); // POLICY_CREATE_ACCOUNT | POLICY_LOOKUP_NAMES
        if (status != 0) throw new Exception("LsaOpenPolicy failed: " + LsaNtStatusToWinError(status));
        var rights = new LSA_UNICODE_STRING[1];
        rights[0].Buffer = Marshal.StringToHGlobalUni(right);
        rights[0].Length = (ushort)(right.Length * 2);
        rights[0].MaximumLength = (ushort)((right.Length + 1) * 2);
        status = LsaAddAccountRights(handle, bytes, rights, 1);
        LsaClose(handle);
        Marshal.FreeHGlobal(rights[0].Buffer);
        if (status != 0) throw new Exception("LsaAddAccountRights failed: " + LsaNtStatusToWinError(status));
    }
}
'@

# 1. The user: random password, only in "Users".
$password = 'Ck' + [guid]::NewGuid().ToString('N').Substring(0, 18) + '!7z'
$secure = ConvertTo-SecureString $password -AsPlainText -Force
if (-not (Get-LocalUser -Name $UserName -ErrorAction SilentlyContinue)) {
    New-LocalUser -Name $UserName -Password $secure -PasswordNeverExpires -AccountNeverExpires | Out-Null
} else {
    Set-LocalUser -Name $UserName -Password $secure
}
Add-LocalGroupMember -Group 'Users' -Member $UserName -ErrorAction SilentlyContinue
$account = "$env:COMPUTERNAME\$UserName"
# A scheduled task with a stored password logs on as a batch job; plain users lack that right by default.
[ChdbLsa]::Grant($account, 'SeBatchLogonRight')
Write-Host "Groups of ${account}:"
Get-LocalGroup | Where-Object { (Get-LocalGroupMember $_ -ErrorAction SilentlyContinue).Name -contains $account } | ForEach-Object { Write-Host "  $($_.Name)" }

# 2. A work directory the user can write, holding copies of the wheel and the script.
New-Item -ItemType Directory -Force -Path $WorkDir, "$WorkDir\out" | Out-Null
Copy-Item -Force $Wheel $WorkDir
Copy-Item -Force $Script $WorkDir
$wheelCopy = Join-Path $WorkDir (Split-Path $Wheel -Leaf)
$scriptCopy = Join-Path $WorkDir (Split-Path $Script -Leaf)
& icacls $WorkDir /grant "${account}:(OI)(CI)F" /T /Q | Out-Null
# The interpreter (e.g. under C:\hostedtoolcache) must be readable by the user.
& icacls (Split-Path $Python -Parent) /grant "${account}:(OI)(CI)RX" /T /Q | Out-Null

$out = "$WorkDir\out"
Remove-Item -Force -ErrorAction SilentlyContinue "$out\*"
$venv = "$WorkDir\venv-$UserName"
$cmdFile = "$WorkDir\run.cmd"
@"
@echo off
chcp 65001 >nul
set PYTHONIOENCODING=utf-8
set PYTHONUTF8=1
set RISK_RESULTS_JSON=$out\results.json
whoami /all > "$out\whoami.txt" 2>&1
echo USERPROFILE=%USERPROFILE% TEMP=%TEMP% TMP=%TMP% > "$out\env.txt"
"$Python" -m venv "$venv" > "$out\setup.txt" 2>&1 || (echo 3 > "$out\rc.txt" & exit /b 3)
"$venv\Scripts\python.exe" -m pip install --disable-pip-version-check --quiet "$wheelCopy" >> "$out\setup.txt" 2>&1 || (echo 3 > "$out\rc.txt" & exit /b 3)
"$venv\Scripts\python.exe" "$scriptCopy" $CheckArgs > "$out\check.txt" 2>&1
echo %ERRORLEVEL% > "$out\rc.txt"
"@ | Set-Content -Encoding ascii $cmdFile
& icacls $cmdFile /grant "${account}:RX" /Q | Out-Null

function Wait-ForFile([string]$Path, [int]$Minutes) {
    $deadline = (Get-Date).AddMinutes($Minutes)
    while ((Get-Date) -lt $deadline) {
        if (Test-Path $Path) { return $true }
        Start-Sleep -Seconds 5
    }
    return $false
}

# 3. Run it as the user: a scheduled task first, Start-Process -Credential as the fallback.
$ran = $false
try {
    $action = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument "/c `"$cmdFile`""
    $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes $TimeoutMinutes) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    Register-ScheduledTask -Force -TaskName 'chdbrisk' -Action $action -Settings $settings -User $account -Password $password -RunLevel Limited | Out-Null
    Start-ScheduledTask -TaskName 'chdbrisk'
    Write-Host "Started the scheduled task as $account"
    $ran = Wait-ForFile "$out\rc.txt" $TimeoutMinutes
    $info = Get-ScheduledTaskInfo -TaskName 'chdbrisk'
    Write-Host "Task LastTaskResult: $($info.LastTaskResult)"
    Unregister-ScheduledTask -TaskName 'chdbrisk' -Confirm:$false
} catch {
    Write-Host "Scheduled task failed: $_"
}
if (-not $ran) {
    Write-Host "Falling back to Start-Process -Credential"
    $credential = New-Object System.Management.Automation.PSCredential($account, $secure)
    try {
        $p = Start-Process -FilePath 'cmd.exe' -ArgumentList "/c `"$cmdFile`"" -Credential $credential -LoadUserProfile -WorkingDirectory $WorkDir -PassThru -WindowStyle Hidden
        $p.WaitForExit($TimeoutMinutes * 60 * 1000) | Out-Null
        $ran = Test-Path "$out\rc.txt"
    } catch {
        Write-Host "Start-Process -Credential failed: $_"
    }
}

foreach ($f in 'env.txt', 'whoami.txt', 'setup.txt', 'check.txt') {
    if (Test-Path "$out\$f") {
        Write-Host "===== $f"
        Get-Content -Encoding utf8 "$out\$f" | ForEach-Object { Write-Host $_ }
    }
}
if (-not $ran) { Write-Host 'The test did not run as the non-admin user'; exit 3 }
$rc = [int]((Get-Content "$out\rc.txt" -Raw).Trim())
Write-Host "Exit code of the check as ${account}: $rc"
exit $rc
