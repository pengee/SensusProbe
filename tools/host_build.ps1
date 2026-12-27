# host_build.ps1 - build + run tools/host_test.c with desktop MSVC under ASAN
# (spec 9). Falls back to /GS /RTCs if the ASAN runtime is unavailable.
# NOTE: deliberately NOT $ErrorActionPreference Stop - cl writes warnings to stderr
# and PS would turn those into terminating errors (fake build failures).
Set-Location $PSScriptRoot

$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
if (-not (Test-Path $vswhere)) { throw "vswhere not found" }
$vs = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (-not $vs) { throw "no VS with C++ tools found" }
$vcvars = Join-Path $vs "VC\Auxiliary\Build\vcvars64.bat"

$out = Join-Path $PSScriptRoot "host_out"
New-Item -ItemType Directory -Force $out | Out-Null

$sources = @(
    "$PSScriptRoot\host_test.c",
    "$PSScriptRoot\..\src\buf.c",
    "$PSScriptRoot\..\src\report.c",
    "$PSScriptRoot\..\src\packages.c",
    "$PSScriptRoot\..\src\spstate.c",
    "$PSScriptRoot\..\src\logsieve.c",
    "$PSScriptRoot\..\src\cap32.c"
) | ForEach-Object { "`"$_`"" }
$sources = $sources -join " "

function Run-Cl([string]$flags) {
    Push-Location $out
    # Write-Host (not the output stream!) so only the exit code is the return value
    cmd /c "`"$vcvars`" >nul 2>&1 && cl /nologo /W3 /Zi $flags $sources /Fe:host_test.exe" 2>&1 | ForEach-Object { Write-Host $_ }
    $code = $LASTEXITCODE
    Pop-Location
    return $code
}

# copy ASAN runtime next to the exe if present
$asan = Get-ChildItem (Join-Path $vs "VC\Tools\MSVC") -Recurse -Filter "clang_rt.asan_dynamic-x86_64.dll" -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty FullName

Write-Host "--- ASAN build ---"
$code = Run-Cl "/fsanitize=address"
if ($code -ne 0) {
    Write-Host "ASAN build failed; falling back to /GS /RTCs"
    $code = Run-Cl "/GS /RTCs"
    if ($code -ne 0) { throw "host build failed" }
    Write-Host "--- run (RTC mode) ---"
    & "$out\host_test.exe"
} else {
    if ($asan) { Copy-Item $asan $out -Force }
    $env:PATH = "$out;$env:PATH"
    Write-Host "--- run (ASAN) ---"
    & "$out\host_test.exe"
}
exit $LASTEXITCODE
