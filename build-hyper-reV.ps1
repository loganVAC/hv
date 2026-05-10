<#
.SYNOPSIS
    Multi-arch hyper-reV build + XOR encryption pipeline.

.DESCRIPTION
    Produces the three artifacts the cheat's RemoteLoader expects on the
    server, ready to upload to api.crawfishboys.com (or wherever the
    g_RemoteServerBase config points).

    Outputs land in build\dist\:
        uefi-boot.efi.bin                  (XOR'd, served as <base>/uefi-boot.efi.bin)
        hyperv-attachment-intel.dll.bin    (XOR'd, Intel CPU build)
        hyperv-attachment-amd.dll.bin      (XOR'd, AMD CPU build)
        manifest.json                      (sizes + sha256s for integrity check)

    The Intel build is produced first (default path), then we set
    CL=/D HYPER_REV_AMD and rebuild only the hyperv-attachment project to
    flip the arch.  uefi-boot.efi is arch-agnostic (one binary works on
    both), so it's only built once.

    The XOR key is read from xor_key.txt in the same directory.  If the
    file doesn't exist a random 32-byte key is generated and written, so
    the first run produces a key that the cheat's Config.h must mirror
    (the script will print the C++ literal for you to paste).

.PARAMETER SkipEdk2
    Skip the EDK-II.sln build (it produces ~25 .lib files that don't
    change between runs).  Default: skip if those .libs already exist.

.PARAMETER NoEncrypt
    Build only, don't XOR-encrypt the outputs.  Useful for local testing
    against an unencrypted local file mirror.

.EXAMPLE
    .\build-hyper-reV.ps1
        # Full pipeline: build EDK2 (if needed) -> build Intel -> build AMD
        # -> XOR all three -> emit manifest.json

.EXAMPLE
    .\build-hyper-reV.ps1 -NoEncrypt
        # Skip the encryption pass; raw artifacts land in build\dist\ unchanged
        # (useful when iterating on the cheat's RemoteLoader against
        # plain HTTP files served from a local IIS / python -m http.server).
#>

[CmdletBinding()]
param(
    [switch]$SkipEdk2,
    [switch]$NoEncrypt
)

$ErrorActionPreference = 'Stop'

$root      = $PSScriptRoot
$sln       = Join-Path $root 'hyperV.sln'
$edk2_sln  = Join-Path $root 'uefi-boot\ext\edk2\build\EDK-II.sln'
$build_out = Join-Path $root 'build\x64\Release'
$dist_dir  = Join-Path $root 'build\dist'
$key_file  = Join-Path $root 'xor_key.txt'

# Resolve MSBuild from VS18 Community first, then fall back to vswhere.
$msbuild = 'C:\Program Files\Microsoft Visual Studio\18\Community\MSBuild\Current\Bin\MSBuild.exe'
if (-not (Test-Path $msbuild)) {
    $vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
    if (Test-Path $vswhere) {
        $msbuild = & $vswhere -latest -requires Microsoft.Component.MSBuild -find "MSBuild\**\Bin\MSBuild.exe" |
                   Select-Object -First 1
    }
    if (-not $msbuild -or -not (Test-Path $msbuild)) {
        throw "MSBuild not found. Install Visual Studio with the C++ workload."
    }
}

# NASM_PREFIX must be set for EDK2's NASM-based assembly to compile.
if (-not $env:NASM_PREFIX) {
    $candidate = 'C:\Users\logan\NASM\'
    if (Test-Path (Join-Path $candidate 'nasm.exe')) {
        $env:NASM_PREFIX = $candidate
        Write-Host "NASM_PREFIX defaulted to $candidate" -ForegroundColor DarkGray
    } else {
        throw "NASM_PREFIX env var not set and no NASM at $candidate. Install NASM and re-run."
    }
}

function Invoke-MsBuild {
    param([string[]]$ExtraArgs)

    $args = @($sln, '/p:Configuration=Release', '/p:Platform=x64', '/m', '/v:m') + $ExtraArgs
    & $msbuild @args
    if ($LASTEXITCODE -ne 0) {
        throw "MSBuild failed (exit $LASTEXITCODE).  Args: $($args -join ' ')"
    }
}

# ---------------------------------------------------------------------------
# 1) EDK-II.sln  (UEFI library dependencies for uefi-boot)
# ---------------------------------------------------------------------------

$baselib_lib = Join-Path $root 'uefi-boot\ext\edk2\build\x64\Release\BaseLib.lib'
if (-not $SkipEdk2 -and -not (Test-Path $baselib_lib)) {
    Write-Host "[1/4] Building EDK-II.sln (one-time, ~2 min)..." -ForegroundColor Cyan
    & $msbuild $edk2_sln '/p:Configuration=Release' '/p:Platform=x64' '/m' '/v:m'
    if ($LASTEXITCODE -ne 0) { throw "EDK-II.sln build failed" }
} else {
    Write-Host "[1/4] EDK-II already built (BaseLib.lib present), skipping." -ForegroundColor DarkGray
}

# ---------------------------------------------------------------------------
# 2) Intel build (default; HYPER_REV_AMD not defined -> _INTELMACHINE on)
# ---------------------------------------------------------------------------

Write-Host "`n[2/4] Building Intel artifacts (uefi-boot.efi + hyperv-attachment-intel.dll)..." -ForegroundColor Cyan
Remove-Item env:CL -ErrorAction SilentlyContinue
Invoke-MsBuild -ExtraArgs @('/t:hyperv-attachment:Rebuild;uefi-boot:Rebuild')

$intel_dll_src = Join-Path $build_out 'hyperv-attachment.dll'
$efi_src       = Join-Path $build_out 'uefi-boot.efi'
if (-not (Test-Path $intel_dll_src)) { throw "Intel DLL build did not produce $intel_dll_src" }
if (-not (Test-Path $efi_src))       { throw "uefi-boot build did not produce $efi_src" }

New-Item -ItemType Directory -Path $dist_dir -Force | Out-Null

$intel_dll_staged = Join-Path $dist_dir 'hyperv-attachment-intel.dll'
$efi_staged       = Join-Path $dist_dir 'uefi-boot.efi'
Copy-Item -Force $intel_dll_src $intel_dll_staged
Copy-Item -Force $efi_src       $efi_staged

# ---------------------------------------------------------------------------
# 3) AMD build (HYPER_REV_AMD defined -> _INTELMACHINE off)
# ---------------------------------------------------------------------------
#
# We force-rebuild *only* the hyperv-attachment project here.  The CL
# env var change isn't tracked by MSBuild's incremental check, so without
# the explicit Rebuild target it would skip and we'd just copy the Intel
# binary again.  uefi-boot doesn't reference _INTELMACHINE, so we don't
# touch it on this pass.

Write-Host "`n[3/4] Building AMD artifacts (hyperv-attachment-amd.dll)..." -ForegroundColor Cyan
$env:CL = '/D HYPER_REV_AMD'
try {
    Invoke-MsBuild -ExtraArgs @('/t:hyperv-attachment:Rebuild')
} finally {
    Remove-Item env:CL -ErrorAction SilentlyContinue
}

$amd_dll_src = Join-Path $build_out 'hyperv-attachment.dll'
if (-not (Test-Path $amd_dll_src)) { throw "AMD DLL build did not produce $amd_dll_src" }

$amd_dll_staged = Join-Path $dist_dir 'hyperv-attachment-amd.dll'
Copy-Item -Force $amd_dll_src $amd_dll_staged

# Restore the Intel DLL into the build dir so a clean checkout later doesn't
# accidentally serve the AMD-tagged DLL through other paths.
Copy-Item -Force $intel_dll_staged $intel_dll_src

# ---------------------------------------------------------------------------
# 4) XOR encrypt + manifest
# ---------------------------------------------------------------------------

if ($NoEncrypt) {
    Write-Host "`n[4/4] -NoEncrypt set; skipping encryption pass." -ForegroundColor DarkGray
} else {
    Write-Host "`n[4/4] XOR-encrypting artifacts and generating manifest.json..." -ForegroundColor Cyan

    # Load (or generate) the XOR key.
    if (Test-Path $key_file) {
        $key_hex = (Get-Content $key_file -Raw).Trim()
    } else {
        $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
        $bytes = New-Object byte[] 32
        $rng.GetBytes($bytes)
        $key_hex = ($bytes | ForEach-Object { $_.ToString('x2') }) -join ''
        Set-Content -Path $key_file -Value $key_hex -NoNewline -Encoding ascii

        $cpp_literal = '0x' + ((($bytes | ForEach-Object { $_.ToString('x2') }) -join ',0x'))
        Write-Host ""
        Write-Host "Generated new XOR key (32 bytes), saved to $key_file" -ForegroundColor Yellow
        Write-Host "Paste this into Config.h -> g_RemoteXorKey:" -ForegroundColor Yellow
        Write-Host "  static constexpr uint8_t g_RemoteXorKey[32] = { $cpp_literal };" -ForegroundColor Yellow
        Write-Host ""
    }

    # Convert hex string back to byte array.
    $key_bytes = New-Object byte[] ($key_hex.Length / 2)
    for ($i = 0; $i -lt $key_bytes.Length; $i++) {
        $key_bytes[$i] = [Convert]::ToByte($key_hex.Substring($i * 2, 2), 16)
    }

    function Invoke-Xor {
        param([byte[]]$Data, [byte[]]$Key)
        $out = New-Object byte[] $Data.Length
        for ($i = 0; $i -lt $Data.Length; $i++) {
            $out[$i] = $Data[$i] -bxor $Key[$i % $Key.Length]
        }
        return ,$out
    }

    $manifest = [ordered]@{}
    $sha = [System.Security.Cryptography.SHA256]::Create()

    foreach ($name in @('uefi-boot.efi', 'hyperv-attachment-intel.dll', 'hyperv-attachment-amd.dll')) {
        $src   = Join-Path $dist_dir $name
        $dst   = "$src.bin"
        $plain = [System.IO.File]::ReadAllBytes($src)
        $crypt = Invoke-Xor -Data $plain -Key $key_bytes
        [System.IO.File]::WriteAllBytes($dst, $crypt)

        $hash = ($sha.ComputeHash($plain) | ForEach-Object { $_.ToString('x2') }) -join ''
        $manifest[$name] = @{
            plain_size  = $plain.Length
            cipher_size = $crypt.Length
            sha256      = $hash
            url_path    = "$name.bin"
        }
        Remove-Item $src   # only ship .bin upstream; raw artifacts stay in build_out
        Write-Host ("  - {0,-32} {1,8:N0} bytes -> {2}" -f $name, $plain.Length, ($name + '.bin')) -ForegroundColor Green
    }

    $manifest | ConvertTo-Json -Depth 4 |
        Set-Content -Path (Join-Path $dist_dir 'manifest.json') -Encoding utf8
}

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------

Write-Host ""
Write-Host "=== Done ===" -ForegroundColor Green
Write-Host "Distribution staged in:" -ForegroundColor Green
Write-Host "  $dist_dir" -ForegroundColor Gray
Get-ChildItem $dist_dir -File | ForEach-Object {
    Write-Host ("  {0,-36} {1,10:N0} bytes" -f $_.Name, $_.Length) -ForegroundColor Gray
}
Write-Host ""
Write-Host "Upload the .bin files to your CDN/api.crawfishboys.com so the cheat's" -ForegroundColor Green
Write-Host "RemoteLoader can fetch them at <g_RemoteServerBase>/<filename>.bin" -ForegroundColor Green
