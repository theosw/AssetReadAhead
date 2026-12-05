param(
    [string]$Version = '',
    [ValidateSet('Release', 'Debug')]
    [string]$Config = 'Release'
)

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot

$cmakePath = Join-Path $root 'CMakeLists.txt'
$cmakeText = Get-Content -LiteralPath $cmakePath -Raw
if ($cmakeText -notmatch 'project\s*\(\s*AssetReadAhead\s+VERSION\s+(\d+\.\d+\.\d+)') {
    throw "Could not parse project VERSION from $cmakePath"
}
$cmakeVersion = $Matches[1]
if ([string]::IsNullOrWhiteSpace($Version)) {
    $Version = $cmakeVersion
}
if ($Version -notmatch '^\d+\.\d+\.\d+$') {
    throw "Invalid -Version '$Version' (expected semantic version X.Y.Z)"
}
if ($Version -ne $cmakeVersion) {
    throw "Requested -Version '$Version' does not match CMakeLists.txt VERSION '$cmakeVersion'"
}

$dllSrc = Join-Path $root "build\$Config\AssetReadAhead.dll"
$pdbSrc = Join-Path $root "build\$Config\AssetReadAhead.pdb"
$iniSrc = Join-Path $root 'data\AssetReadAhead.ini'
$readmeSrc = Join-Path $root 'README.md'
$licenseSrc = Join-Path $root 'LICENSE'

# Validate every required input BEFORE staging or touching dist\
foreach ($req in @($dllSrc, $iniSrc, $readmeSrc, $licenseSrc)) {
    if (-not (Test-Path -LiteralPath $req)) {
        throw "Required packaging input missing: $req"
    }
}

$dllTime = (Get-Item -LiteralPath $dllSrc).LastWriteTimeUtc
$newerSrc = @()
$newerSrc += Get-ChildItem -LiteralPath (Join-Path $root 'src') -Recurse -File | Where-Object { $_.LastWriteTimeUtc -gt $dllTime }
if ((Get-Item -LiteralPath $cmakePath).LastWriteTimeUtc -gt $dllTime) {
    $newerSrc += Get-Item -LiteralPath $cmakePath
}
if ($newerSrc) {
    $names = ($newerSrc | Select-Object -First 5 | ForEach-Object { $_.Name }) -join ', '
    throw "Built DLL is older than source files ($names). Re-run .\build.ps1 first."
}

$parts = $Version.Split('.') | ForEach-Object { [int]$_ }
$expectedPacked = ($parts[0] -shl 24) -bor ($parts[1] -shl 16) -bor ($parts[2] -shl 8)
$pyCheck = @"
import os, pefile, struct, sys

dll_path = sys.argv[1]
expected_ver = int(sys.argv[2])
pdb_path = sys.argv[3] if len(sys.argv) > 3 else ''

pe = pefile.PE(dll_path)
exports = {exp.name: exp for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols if exp.name}
for req in (b'SKSEPlugin_Version', b'SKSEPlugin_Query', b'SKSEPlugin_Load'):
    if req not in exports:
        raise SystemExit(f'required export missing: {req!r}')

exp = exports[b'SKSEPlugin_Version']
off = pe.get_offset_from_rva(exp.address)
data = pe.__data__[off:off+0x350]
dv, pv = struct.unpack_from('<II', data, 0)
vex, vi = struct.unpack_from('<II', data, 772)
if dv != 1:
    raise SystemExit(f'bad dataVersion {dv}')
if pv != expected_ver:
    raise SystemExit(f'DLL pluginVersion 0x{pv:08X} != expected 0x{expected_ver:08X}')
if vex != 1:
    raise SystemExit(f'expected versionIndependenceEx=0x1, got 0x{vex:X}')
if vi != 2:
    raise SystemExit(f'expected versionIndependence=0x2 (Signatures), got 0x{vi:X}')

cv_entries = [d for d in getattr(pe, 'DIRECTORY_ENTRY_DEBUG', []) if d.struct.Type == 2]
if not cv_entries:
    raise SystemExit('missing CodeView debug record')
raw_cv = pe.__data__[cv_entries[0].struct.PointerToRawData:cv_entries[0].struct.PointerToRawData + cv_entries[0].struct.SizeOfData]
if raw_cv[:4] != b'RSDS':
    raise SystemExit('unexpected CodeView signature')
cv_guid = raw_cv[4:20]
cv_age = struct.unpack_from('<I', raw_cv, 20)[0]
cv_pdb_name = raw_cv[24:].split(b'\x00', 1)[0].decode('utf-8', errors='replace')
if cv_pdb_name != 'AssetReadAhead.pdb':
    raise SystemExit(f'expected exact stripped PDB basename AssetReadAhead.pdb, got {cv_pdb_name!r}')

if pdb_path and os.path.isfile(pdb_path):
    with open(pdb_path, 'rb') as f:
        pdb_bytes = f.read()
    # Parse MSF 7.0 superblock -> stream directory -> stream 1 (PDB Info Stream) to verify exact GUID & Age
    if not pdb_bytes.startswith(b'Microsoft C/C++ MSF 7.00\r\n\x1aDS\x00\x00\x00'):
        raise SystemExit('unexpected PDB MSF header')
    block_size, _, _, num_dir_bytes, _, block_map_addr = struct.unpack_from('<IIIIII', pdb_bytes, 32)
    dir_blocks_count = (num_dir_bytes + block_size - 1) // block_size
    dir_block_list = struct.unpack_from(f'<{dir_blocks_count}I', pdb_bytes, block_map_addr * block_size)
    dir_data = b''.join(pdb_bytes[b * block_size : (b + 1) * block_size] for b in dir_block_list)[:num_dir_bytes]
    num_streams = struct.unpack_from('<I', dir_data, 0)[0]
    stream_sizes = struct.unpack_from(f'<{num_streams}I', dir_data, 4)
    cursor = 4 + 4 * num_streams
    # Skip stream 0 blocks to reach stream 1 (PDB Info Stream)
    s0_blocks = (stream_sizes[0] + block_size - 1) // block_size
    cursor += 4 * s0_blocks
    s1_blocks_count = (stream_sizes[1] + block_size - 1) // block_size
    s1_blocks = struct.unpack_from(f'<{s1_blocks_count}I', dir_data, cursor)
    s1_data = b''.join(pdb_bytes[b * block_size : (b + 1) * block_size] for b in s1_blocks)[:stream_sizes[1]]
    pdb_ver, pdb_sig, pdb_age = struct.unpack_from('<III', s1_data, 0)
    pdb_guid = s1_data[12:28]
    if pdb_guid != cv_guid:
        raise SystemExit('PDB Info Stream GUID does not match DLL CodeView record')
    if pdb_age != cv_age:
        raise SystemExit(f'PDB Info Stream age {pdb_age} != DLL CodeView age {cv_age}')
print(f'Verified SKSEPlugin_Version 0x{pv:08X}, PDB {cv_pdb_name} (age={cv_age})')
"@
& python -c $pyCheck $dllSrc $expectedPacked $pdbSrc
if ($LASTEXITCODE -ne 0) { throw "DLL metadata verification failed" }

$distDir = [System.IO.Path]::GetFullPath((Join-Path $root 'dist'))
New-Item -ItemType Directory -Force $distDir | Out-Null
$stageDir = [System.IO.Path]::GetFullPath((Join-Path $distDir "stage-$Version"))
if (-not $stageDir.StartsWith($distDir + [System.IO.Path]::DirectorySeparatorChar, [System.StringComparison]::OrdinalIgnoreCase)) {
    throw "Refusing unsafe stage path outside dist: $stageDir"
}

$pluginsDir = Join-Path $stageDir 'SKSE\Plugins'
if (Test-Path -LiteralPath $stageDir) { Remove-Item -LiteralPath $stageDir -Recurse -Force }
New-Item -ItemType Directory -Force $pluginsDir | Out-Null

Copy-Item -LiteralPath $dllSrc -Destination (Join-Path $pluginsDir 'AssetReadAhead.dll')
Copy-Item -LiteralPath $iniSrc -Destination (Join-Path $pluginsDir 'AssetReadAhead.ini')
Copy-Item -LiteralPath $readmeSrc -Destination (Join-Path $pluginsDir 'AssetReadAhead_README.txt')
Copy-Item -LiteralPath $licenseSrc -Destination (Join-Path $pluginsDir 'AssetReadAhead_LICENSE.txt')

Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

function New-PosixZip {
    param(
        [Parameter(Mandatory)][string]$DestinationPath,
        [Parameter(Mandatory)][hashtable]$Entries
    )
    if (Test-Path -LiteralPath $DestinationPath) { Remove-Item -LiteralPath $DestinationPath -Force }
    $zip = [System.IO.Compression.ZipFile]::Open($DestinationPath, [System.IO.Compression.ZipArchiveMode]::Create)
    try {
        foreach ($entryName in ($Entries.Keys | Sort-Object)) {
            $posixName = $entryName -replace '\\', '/'
            if ($posixName.Contains('\')) { throw "Non-POSIX ZIP entry name: $posixName" }
            [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
                $zip,
                $Entries[$entryName],
                $posixName,
                [System.IO.Compression.CompressionLevel]::Optimal
            ) | Out-Null
        }
    } finally {
        $zip.Dispose()
    }
}

$zipPath = Join-Path $distDir "AssetReadAhead-$Version.zip"
New-PosixZip -DestinationPath $zipPath -Entries @{
    'SKSE/Plugins/AssetReadAhead.dll'         = (Join-Path $pluginsDir 'AssetReadAhead.dll')
    'SKSE/Plugins/AssetReadAhead.ini'         = (Join-Path $pluginsDir 'AssetReadAhead.ini')
    'SKSE/Plugins/AssetReadAhead_README.txt'  = (Join-Path $pluginsDir 'AssetReadAhead_README.txt')
    'SKSE/Plugins/AssetReadAhead_LICENSE.txt' = (Join-Path $pluginsDir 'AssetReadAhead_LICENSE.txt')
}

$pdbZip = Join-Path $distDir "AssetReadAhead-$Version-PDB.zip"
if (Test-Path -LiteralPath $pdbSrc) {
    New-PosixZip -DestinationPath $pdbZip -Entries @{
        'AssetReadAhead.pdb' = $pdbSrc
    }
} elseif (Test-Path -LiteralPath $pdbZip) {
    Remove-Item -LiteralPath $pdbZip -Force
}

Remove-Item -LiteralPath $stageDir -Recurse -Force

Get-Item -LiteralPath $zipPath | Select-Object Name, Length, LastWriteTime
Write-Host "ZIP SHA-256: $((Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash)"
Write-Host "DLL SHA-256: $((Get-FileHash -LiteralPath $dllSrc -Algorithm SHA256).Hash)"
