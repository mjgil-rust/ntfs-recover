#requires -Version 5.1
<#
.SYNOPSIS
  Build a genuine Windows-created NTFS partition fixture.

.DESCRIPTION
  Creates a fixed VHD, partitions and formats it with Windows NTFS, populates
  it with deterministic files (resident/non-resident, nested directories,
  hardlink, alternate data stream, many small files), flushes it, detaches,
  and extracts the raw partition region (without a partition table) together
  with manifest-<Name>.json containing golden SHA-256 hashes.
#>
param(
    [Parameter(Mandatory = $true)][string]$OutDir,
    [string]$Name = "windows-s512-c4k",
    [int]$SizeMB = 64,
    [int]$ClusterSize = 4096
)

$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
$OutDir = (Resolve-Path -LiteralPath $OutDir).Path

$work = Join-Path $env:TEMP ("ntfs-win-fixture-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $work | Out-Null
$vhd = Join-Path $work "fixture.vhd"
$attached = $false
$letter = $null

function Invoke-DiskPart {
    param([string]$ScriptText, [string]$Tag)
    $scriptPath = Join-Path $work "$Tag.txt"
    $outPath = Join-Path $work "$Tag.out"
    $errPath = Join-Path $work "$Tag.err"
    [System.IO.File]::WriteAllText($scriptPath, $ScriptText, (New-Object System.Text.ASCIIEncoding))
    $proc = Start-Process -FilePath "$env:SystemRoot\System32\diskpart.exe" `
        -ArgumentList @("/s", $scriptPath) -Wait -PassThru -NoNewWindow `
        -RedirectStandardOutput $outPath -RedirectStandardError $errPath
    $text = ""
    if (Test-Path $outPath) { $text += (Get-Content -LiteralPath $outPath -Raw -ErrorAction SilentlyContinue) }
    if (Test-Path $errPath) { $text += (Get-Content -LiteralPath $errPath -Raw -ErrorAction SilentlyContinue) }
    if ($proc.ExitCode -ne 0) { throw "diskpart $Tag failed ($($proc.ExitCode)): $text" }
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

function New-PatternBytes {
    param([int]$Length, [int]$Seed)
    $bytes = New-Object byte[] $Length
    for ($i = 0; $i -lt $Length; $i++) {
        $bytes[$i] = [byte](($i * 31 + $Seed * 17 + 7) % 256)
    }
    return ,$bytes
}

function Hash-File {
    param([string]$Path)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $stream = [System.IO.File]::OpenRead($Path)
        try { $digest = $sha.ComputeHash($stream) } finally { $stream.Dispose() }
        return ([BitConverter]::ToString($digest) -replace '-', '').ToLowerInvariant()
    }
    finally { $sha.Dispose() }
}

try {
    $letter = Get-FreeLetter
    $diskMB = $SizeMB + 2
    $__script = @"
create vdisk file="$vhd" maximum=$diskMB type=fixed
select vdisk file="$vhd"
attach vdisk
create partition primary
assign letter=$letter
"@
    $dpOut = Invoke-DiskPart $__script "attach"
    $attached = $true
    Start-Sleep -Seconds 2
    Format-Volume -DriveLetter $letter -FileSystem NTFS -AllocationUnitSize $ClusterSize `
        -NewFileSystemLabel "CONFORM" -Confirm:$false | Out-Null

    $root = "${letter}:\"
    $files = [ordered]@{}

    [System.IO.File]::WriteAllText((Join-Path $root "Hello.txt"), "rust-ntfs-recover conformance fixture`n")
    [System.IO.File]::WriteAllBytes((Join-Path $root "Resident.txt"), (New-PatternBytes 300 3))
    [System.IO.File]::WriteAllBytes((Join-Path $root "Medium.bin"), (New-PatternBytes 65536 11))
    & fsutil.exe file createnew (Join-Path $root "BigZeros.bin") 2097152 | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "fsutil file createnew failed" }

    New-Item -ItemType Directory -Path (Join-Path $root "Docs\Reports") -Force | Out-Null
    [System.IO.File]::WriteAllText((Join-Path $root "Docs\Reports\note.txt"), "nested directory conformance`n")

    New-Item -ItemType Directory -Path (Join-Path $root "Many") -Force | Out-Null
    for ($i = 0; $i -lt 64; $i++) {
        $file = Join-Path $root ("Many\f{0:d3}.txt" -f $i)
        [System.IO.File]::WriteAllText($file, ("many file {0:d3}`n" -f $i))
    }

    # Hard link to the same MFT record and an alternate data stream.
    New-Item -ItemType HardLink -Path (Join-Path $root "Hard.txt") -Target (Join-Path $root "Hello.txt") | Out-Null
    Set-Content -LiteralPath (Join-Path $root "Hello.txt") -Stream "meta" -Value "ads-payload" -NoNewline -Encoding ASCII

    $relativePaths = @(
        "Hello.txt", "Resident.txt", "Medium.bin", "BigZeros.bin",
        "Docs/Reports/note.txt", "Hard.txt"
    )
    $relativePaths += (0..63 | ForEach-Object { "Many/f{0:d3}.txt" -f $_ })
    foreach ($rel in $relativePaths) {
        $windowsPath = Join-Path $root ($rel -replace '/', '\')
        $files[$rel] = Hash-File $windowsPath
    }

    $streamBytes = Get-Content -LiteralPath (Join-Path $root "Hello.txt") -Stream "meta" -Encoding Byte -Raw
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $digest = $sha.ComputeHash([byte[]]@($streamBytes)) } finally { $sha.Dispose() }
    $streamHash = ([BitConverter]::ToString($digest) -replace '-', '').ToLowerInvariant()
    $streams = @([ordered]@{ file = "Hello.txt"; stream = "meta"; sha256 = $streamHash })

    # Flush and detach cleanly.
    & fsutil.exe flushvolume "${letter}:" | Out-Null
    try { Write-VolumeCache -DriveLetter $letter -ErrorAction SilentlyContinue } catch { }
    Dismount-Vhd -Path $vhd -Tag "detach"
    $attached = $false
    Start-Sleep -Seconds 1

    # Extract the raw partition region from the fixed VHD.
    $imagePath = Join-Path $OutDir "$Name.img"
    $vhdStream = $null
    for ($attempt = 0; $attempt -lt 30; $attempt++) {
        try {
            $vhdStream = [System.IO.File]::OpenRead($vhd)
            break
        }
        catch {
            Start-Sleep -Milliseconds 500
        }
    }
    if ($null -eq $vhdStream) { throw "VHD file remained locked after detach: $vhd" }
    try {
        $mbr = New-Object byte[] 512
        [void]$vhdStream.Read($mbr, 0, 512)
        if ($mbr[510] -ne 0x55 -or $mbr[511] -ne 0xAA) { throw "VHD MBR signature missing" }
        $startLba = [uint32]0
        $sectorCount = [uint32]0
        for ($i = 0; $i -lt 4; $i++) {
            $entry = 446 + $i * 16
            if ($mbr[$entry + 4] -ne 0) {
                $startLba = [BitConverter]::ToUInt32($mbr, $entry + 8)
                $sectorCount = [BitConverter]::ToUInt32($mbr, $entry + 12)
                break
            }
        }
        if ($sectorCount -eq 0) { throw "no partition entry found in VHD MBR" }
        $regionBytes = [int64]$sectorCount * 512
        [void]$vhdStream.Seek([int64]$startLba * 512, [System.IO.SeekOrigin]::Begin)
        $outStream = [System.IO.File]::Open($imagePath, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write)
        try {
            $buffer = New-Object byte[] (1024 * 1024)
            $remaining = $regionBytes
            while ($remaining -gt 0) {
                $want = [int][math]::Min([int64]$buffer.Length, $remaining)
                $got = $vhdStream.Read($buffer, 0, $want)
                if ($got -le 0) { throw "unexpected end of VHD while copying partition" }
                $outStream.Write($buffer, 0, $got)
                $remaining -= $got
            }
        }
        finally { $outStream.Dispose() }
    }
    finally { $vhdStream.Dispose() }

    $manifest = [ordered]@{
        name              = $Name
        image             = "$Name.img"
        origin            = "windows"
        tool_version      = (Get-CimInstance Win32_OperatingSystem).Caption
        sector_size       = 512
        cluster_size      = $ClusterSize
        size_bytes        = (Get-Item -LiteralPath $imagePath).Length
        files             = $files
        extract_required  = @($relativePaths | Where-Object { $_ -ne "Hard.txt" -and $_ -ne "Hello.txt" })
        streams           = $streams
    }
    $manifestPath = Join-Path $OutDir "manifest-$Name.json"
    $json = $manifest | ConvertTo-Json -Depth 6
    [System.IO.File]::WriteAllText($manifestPath, $json, (New-Object System.Text.UTF8Encoding($false)))
    Write-Host "created ${Name}: $($manifest.size_bytes) bytes, cluster=$ClusterSize, files=$($files.Count), streams=$($streams.Count)"
}
finally {
    if ($attached) {
        try { Dismount-Vhd -Path $vhd -Tag "detach-finally" } catch { }
    }
    try { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue } catch { }
}
