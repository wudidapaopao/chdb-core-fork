# Prepares a drive letter backed by the requested kind of storage, for running chDB on it.
#
#   pwsh make_volume.ps1 -Kind exfat|fat32|refs|ntfs|smb|subst [-Letter X]
#
# exfat, fat32, refs, ntfs: a 4 GiB VHDX formatted with that file system (diskpart, needs admin).
# smb: a local SMB share of C:\chdbrisk-share mapped as the drive (the path a network drive takes).
# subst: a SUBST drive onto a directory with spaces in its name.
# Prints the volume information and writes the root to $env:GITHUB_ENV as RISK_VOLUME_ROOT.
param(
    [Parameter(Mandatory = $true)][ValidateSet('exfat', 'fat32', 'refs', 'ntfs', 'smb', 'subst')][string]$Kind,
    [string]$Letter = 'X'
)
$ErrorActionPreference = 'Stop'
$root = "${Letter}:\"

switch ($Kind) {
    { $_ -in 'exfat', 'fat32', 'refs', 'ntfs' } {
        New-Item -ItemType Directory -Force -Path 'C:\chdbrisk-vols' | Out-Null
        $vhd = "C:\chdbrisk-vols\$Kind.vhdx"
        Remove-Item -Force -ErrorAction SilentlyContinue $vhd
        $script = @"
create vdisk file="$vhd" maximum=4096 type=expandable
select vdisk file="$vhd"
attach vdisk
create partition primary
format fs=$Kind quick label=CHDBRISK
assign letter=$Letter
"@
        $script | Set-Content -Encoding ascii 'C:\chdbrisk-vols\diskpart.txt'
        & diskpart /s 'C:\chdbrisk-vols\diskpart.txt'
        if ($LASTEXITCODE -ne 0) { throw "diskpart failed with $LASTEXITCODE" }
    }
    'smb' {
        $share = 'C:\chdbrisk-share'
        New-Item -ItemType Directory -Force -Path $share | Out-Null
        if (-not (Get-SmbShare -Name chdbrisk -ErrorAction SilentlyContinue)) {
            New-SmbShare -Name chdbrisk -Path $share -FullAccess 'Everyone' | Out-Null
        }
        & icacls $share /grant 'Everyone:(OI)(CI)F' /Q | Out-Null
        & net use "${Letter}:" '\\localhost\chdbrisk' /persistent:no
        if ($LASTEXITCODE -ne 0) { throw "net use failed with $LASTEXITCODE" }
    }
    'subst' {
        $target = 'C:\chdbrisk subst target\with spaces'
        New-Item -ItemType Directory -Force -Path $target | Out-Null
        & subst "${Letter}:" $target
        if ($LASTEXITCODE -ne 0) { throw "subst failed with $LASTEXITCODE" }
    }
}

for ($i = 0; $i -lt 30 -and -not (Test-Path $root); $i++) { Start-Sleep -Seconds 1 }
if (-not (Test-Path $root)) { throw "$root did not appear" }
& fsutil fsinfo volumeinfo "${Letter}:" 2>&1 | Write-Host
Get-PSDrive -Name $Letter | Format-List | Out-String | Write-Host
if ($env:GITHUB_ENV) { "RISK_VOLUME_ROOT=$root" | Out-File -Append -Encoding utf8 $env:GITHUB_ENV }
