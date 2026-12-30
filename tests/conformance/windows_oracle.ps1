#requires -Version 5.1
<#
.SYNOPSIS
  Windows conformance oracle for rust-ntfs-recover.

.DESCRIPTION
  Wraps a raw NTFS partition image (no partition table) inside a temporary
  fixed VHD with a single MBR partition, attaches it, runs `chkdsk /F /X` on
  the assigned drive letter, verifies every golden file (and alternate data
  stream) named in the manifest by SHA-256, then detaches and deletes the VHD.
  The structured result is written to -OutJson; the script exits 0 when the
  oracle ran (regardless of chkdsk outcome) and 1 on internal failure.
#>
param(
    [Parameter(Mandatory = $true)][string]$Image,
    [Parameter(Mandatory = $true)][string]$Manifest,
    [Parameter(Mandatory = $true)][string]$OutJson,
    [int]$SizeMB = 0,
    [switch]$ExpectClean
)

$ErrorActionPreference = "Stop"
$result = [ordered]@{
    image         = $Image
    chkdsk_exit   = $null
    chkdsk_output = ""
    dirty_before  = $false
    files_ok      = $false
    streams_ok    = $true
    checked       = 0
    streams       = 0
    missing       = @()
    mismatched    = @()
    streams_bad   = @()
    error         = $null
}

$work = Join-Path $env:TEMP ("ntfs-oracle-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $work | Out-Null
$vhd = Join-Path $work "oracle.vhd"
$letter = $null
$attached = $false

function Save-Result {
    $json = $result | ConvertTo-Json -Depth 6
    [System.IO.File]::WriteAllText($OutJson, $json, (New-Object System.Text.UTF8Encoding($false)))
}


function Get-Sha256File {
    param([string]$Path)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $stream = [System.IO.File]::OpenRead($Path)
        try { $digest = $sha.ComputeHash($stream) } finally { $stream.Dispose() }
        return ([BitConverter]::ToString($digest) -replace '-', '').ToLowerInvariant()
    }
    finally { $sha.Dispose() }
}

function Invoke-DiskPart {
    param([string]$ScriptText, [string]$Name)
    $scriptPath = Join-Path $work "$Name.txt"
    $outPath = Join-Path $work "$Name.out"
    $errPath = Join-Path $work "$Name.err"
    [System.IO.File]::WriteAllText($scriptPath, $ScriptText, (New-Object System.Text.ASCIIEncoding))
    $proc = Start-Process -FilePath "$env:SystemRoot\System32\diskpart.exe" `
        -ArgumentList @("/s", $scriptPath) -Wait -PassThru -NoNewWindow `
        -RedirectStandardOutput $outPath -RedirectStandardError $errPath
    $text = ""
    if (Test-Path $outPath) { $text += (Get-Content -LiteralPath $outPath -Raw -ErrorAction SilentlyContinue) }
    if (Test-Path $errPath) { $text += (Get-Content -LiteralPath $errPath -Raw -ErrorAction SilentlyContinue) }
    if ($proc.ExitCode -ne 0) { throw "diskpart $Name failed ($($proc.ExitCode)): $text" }
    return $text
}


function Detach-Vhd {
    param([string]$Path, [string]$Tag)
    try {
        $__script = @"
select vdisk file="$Path"
detach vdisk
"@
        [void](Invoke-DiskPart $__script $Tag)
    }
    catch {
        if ($_.Exception.Message -notmatch "already detached") { throw }
    }
}


function Dismount-Vhd {
    param([string]$Path, [string]$Tag)
    try { Dismount-DiskImage -ImagePath $Path -ErrorAction Stop | Out-Null } catch { }
    Detach-Vhd -Path $Path -Tag $Tag
}

function Get-FreeLetter {
    $used = @()
    foreach ($drive in [System.IO.DriveInfo]::GetDrives()) {
        if ($drive.Name) { $used += $drive.Name.Substring(0, 1).ToUpper() }
    }
    foreach ($code in (90..77)) {
        $candidate = [string][char]$code
        if ($used -notcontains $candidate) { return $candidate }
    }
    throw "no free drive letter available"
}

try {
    $imagePath = (Resolve-Path -LiteralPath $Image).Path
    $imageLen = (Get-Item -LiteralPath $imagePath).Length
    if ($SizeMB -le 0) {
        $SizeMB = [int][math]::Ceiling($imageLen / 1MB)
    }
    # Let diskpart create a maximum-size partition; two extra MiB cover the
    # 1 MiB alignment gap and MBR/CHS rounding so the partition always fits the
    # image. The runner checks the partition byte length before copying.
    $diskMB = $SizeMB + 2

    $letter = Get-FreeLetter

    $__script = @"
create vdisk file="$vhd" maximum=$diskMB type=fixed
select vdisk file="$vhd"
attach vdisk
create partition primary
detach vdisk
"@
    $dpOut = Invoke-DiskPart $__script "create"

    # Patch the raw partition image into the fixed VHD's partition region.
    $stream = [System.IO.File]::Open($vhd, [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite)
    try {
        $mbr = New-Object byte[] 512
        $read = $stream.Read($mbr, 0, 512)
        if ($read -ne 512 -or $mbr[510] -ne 0x55 -or $mbr[511] -ne 0xAA) {
            throw "VHD MBR signature is missing"
        }
        $startLba = [BitConverter]::ToUInt32($mbr, 446 + 8)
        $sectorCount = [BitConverter]::ToUInt32($mbr, 446 + 12)
        $regionBytes = [int64]$sectorCount * 512
        if ($regionBytes -lt $imageLen) {
            throw "partition region ($regionBytes bytes) is smaller than image ($imageLen bytes)"
        }
        [void]$stream.Seek([int64]$startLba * 512, [System.IO.SeekOrigin]::Begin)
        $source = [System.IO.File]::OpenRead($imagePath)
        try { $source.CopyTo($stream) } finally { $source.Dispose() }
    }
    finally { $stream.Dispose() }

    $__script = @"
select vdisk file="$vhd"
attach vdisk
select partition 1
assign letter=$letter
"@
    $dpOut = Invoke-DiskPart $__script "attach"
    $attached = $true
    Start-Sleep -Seconds 1

    $drive = "${letter}:"
    $ready = $false
    for ($attempt = 0; $attempt -lt 20; $attempt++) {
        if ([System.IO.Directory]::Exists("$drive\")) { $ready = $true; break }
        Start-Sleep -Milliseconds 500
    }
    if (-not $ready) {
        if ($ExpectClean) { throw "attached volume $drive did not become available" }
        $result.chkdsk_exit = 1
        $result.chkdsk_output = "volume $drive did not become available after attach (damaged image rejected by mount)"
        return
    }
    try {
        $dirtyText = (& "$env:SystemRoot\System32\fsutil.exe" dirty query "$drive" 2>&1 | Out-String)
        $result.dirty_before = [bool]($dirtyText -match '(?i)\bis Dirty\b')
    }
    catch { $result.dirty_before = $false }

    $chkOut = Join-Path $work "chkdsk.out"
    $chkErr = Join-Path $work "chkdsk.err"
    $chk = Start-Process -FilePath "$env:SystemRoot\System32\chkdsk.exe" `
        -ArgumentList @("$drive", "/F", "/X") -Wait -PassThru -NoNewWindow `
        -RedirectStandardOutput $chkOut -RedirectStandardError $chkErr
    $result.chkdsk_exit = $chk.ExitCode
    $chkText = ""
    if (Test-Path $chkOut) { $chkText += (Get-Content -LiteralPath $chkOut -Raw -ErrorAction SilentlyContinue) }
    if (Test-Path $chkErr) { $chkText += "`n" + (Get-Content -LiteralPath $chkErr -Raw -ErrorAction SilentlyContinue) }
    $result.chkdsk_output = $chkText

    # Verify golden files and streams directly through the Windows file system.
    $manifestObj = Get-Content -LiteralPath $Manifest -Raw | ConvertFrom-Json
    $root = "${letter}:\"
    $missing = @()
    $mismatched = @()
    $checked = 0
    foreach ($prop in $manifestObj.files.PSObject.Properties) {
        $rel = $prop.Name
        $expected = ([string]$prop.Value).ToLowerInvariant()
        $filePath = Join-Path $root ($rel -replace '/', '\')
        if (-not (Test-Path -LiteralPath $filePath -PathType Leaf)) {
            $missing += $rel
            continue
        }
        $actual = Get-Sha256File -Path $filePath
        if ($actual -ne $expected) {
            $mismatched += [ordered]@{ path = $rel; expected = $expected; actual = $actual }
        }
        $checked++
    }

    $streamsBad = @()
    $streamCount = 0
    if ($manifestObj.streams) {
        foreach ($entry in @($manifestObj.streams)) {
            $filePath = Join-Path $root ($entry.file -replace '/', '\')
            $label = "$($entry.file):$($entry.stream)"
            try {
                $bytes = Get-Content -LiteralPath $filePath -Stream $entry.stream -Encoding Byte -Raw -ErrorAction Stop
                $byteArray = [byte[]]@($bytes)
                $sha = [System.Security.Cryptography.SHA256]::Create()
                try {
                    $digest = $sha.ComputeHash($byteArray)
                }
                finally { $sha.Dispose() }
                $actual = ([BitConverter]::ToString($digest) -replace '-', '').ToLowerInvariant()
                if ($actual -ne ([string]$entry.sha256).ToLowerInvariant()) {
                    $streamsBad += [ordered]@{
                        stream = $label; expected = $entry.sha256; actual = $actual
                    }
                }
                $streamCount++
            }
            catch {
                $streamsBad += [ordered]@{ stream = $label; error = $_.Exception.Message }
            }
        }
    }

    $result.checked = $checked
    $result.streams = $streamCount
    $result.missing = $missing
    $result.mismatched = $mismatched
    $result.streams_bad = $streamsBad
    $result.files_ok = ($missing.Count -eq 0 -and $mismatched.Count -eq 0)
    $result.streams_ok = ($streamsBad.Count -eq 0)
}
catch {
    $result.error = $_.Exception.Message
}
finally {
    if ($attached) {
        try { Dismount-Vhd -Path $vhd -Tag "detach" }
        catch {
            Start-Sleep -Seconds 2
            try { Dismount-Vhd -Path $vhd -Tag "detach2" } catch { }
        }
    }
    Save-Result
    try { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue } catch { }
}

if ($result.error) {
    Write-Error $result.error
    exit 1
}
exit 0
