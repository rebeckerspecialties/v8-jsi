# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

param(
  [Parameter(Mandatory)][string]$StageDir,
  [ValidateSet('x64', 'x86', 'arm64')][string]$Platform = 'x64',
  [ValidateSet('Release', 'Debug')][string]$Configuration = 'Release',
  [string]$WorkDir = 'out\legacy\uwp-smoke'
)

$ErrorActionPreference = 'Stop'

$stage = (Resolve-Path -LiteralPath $StageDir).Path
$work = Join-Path (Get-Location).Path $WorkDir
if (Test-Path -LiteralPath $work) { Remove-Item -LiteralPath $work -Recurse -Force }
New-Item -ItemType Directory -Force -Path $work | Out-Null

$isDebug = $Configuration -eq 'Debug'
$d = if ($isDebug) { 'd' } else { '' }
$marker = "vcruntime140${d}_app.dll"

# Locate Store VC runtime DLLs (*_app.dll) and copy them alongside v8jsi.dll
# inside the AppContainer smoke working directory (never into the NuGet stage).
$vclibsDir = $env:V8JSI_UWP_VCLIBS_DIR
if (-not ($vclibsDir -and (Test-Path -LiteralPath (Join-Path $vclibsDir $marker)))) {
  $pkgName = if ($isDebug) { 'Microsoft.VCLibs.140.00.Debug' } else { 'Microsoft.VCLibs.140.00' }
  $arch = if ($Platform -eq 'arm64') { 'Arm64' } else { $Platform.ToUpper() }
  $pkg = Get-AppxPackage -Name $pkgName -ErrorAction SilentlyContinue |
    Where-Object { $_.Architecture -eq $arch } |
    Sort-Object { [version]$_.Version } -Descending |
    Select-Object -First 1
  if ($pkg -and (Test-Path -LiteralPath (Join-Path $pkg.InstallLocation $marker))) {
    $vclibsDir = $pkg.InstallLocation
  } else {
    $flavor = if ($isDebug) { 'Debug' } else { 'Retail' }
    $sdkRoot = Join-Path ${env:ProgramFiles(x86)} 'Microsoft SDKs\Windows Kits\10\ExtensionSDKs'
    $appx = @(
      Join-Path $sdkRoot "Microsoft.VCLibs\14.0\Appx\$flavor\$Platform\*.appx"
      Join-Path $sdkRoot "Microsoft.VCLibs.Desktop\14.0\Appx\$flavor\$Platform\*.appx"
    ) | ForEach-Object { Get-Item $_ -ErrorAction SilentlyContinue } | Select-Object -First 1
    if ($appx) {
      Add-Type -AssemblyName System.IO.Compression.FileSystem
      $z = [IO.Compression.ZipFile]::OpenRead($appx.FullName)
      try {
        foreach ($e in $z.Entries) {
          if ($e.Name -match '_app\.dll$') {
            [IO.Compression.ZipFileExtensions]::ExtractToFile($e, (Join-Path $work $e.Name), $true)
          }
        }
      } finally { $z.Dispose() }
      $vclibsDir = $work
    }
  }
}
if (-not ($vclibsDir -and (Test-Path -LiteralPath (Join-Path $vclibsDir $marker)))) {
  throw "Could not locate $marker for UWP $Platform $Configuration AppContainer smoke test"
}
if ($vclibsDir -ne $work) {
  Get-ChildItem -LiteralPath $vclibsDir -Filter '*_app.dll' -File | ForEach-Object {
    Copy-Item -LiteralPath $_.FullName -Destination $work -Force
  }
}

$cellDir = Join-Path $stage "lib\uwp\$Configuration\$Platform"
Copy-Item -LiteralPath (Join-Path $cellDir 'v8jsi.dll') -Destination $work -Force

$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$vsPath = & $vswhere -latest -prerelease -products * -property installationPath
if (-not $vsPath) { throw 'Visual Studio installation not found' }
$vcvars = Join-Path $vsPath 'VC\Auxiliary\Build\vcvarsall.bat'
$vcvarsArch = if ($Platform -eq 'x86') { 'amd64_x86' } elseif ($Platform -eq 'arm64') { 'amd64_arm64' } else { 'x64' }
$crtFlag = if ($isDebug) { '/MDd' } else { '/MD' }

$workerSrc = Join-Path $PSScriptRoot 'uwp-appcontainer-worker.cpp'
$launcherSrc = Join-Path $PSScriptRoot 'uwp-appcontainer-launcher.cpp'
$jsiCpp = Join-Path $stage 'build\native\jsi\jsi\jsi.cpp'
$incDir = Join-Path $stage 'build\native\include'
$jsiIncDir = Join-Path $stage 'build\native\jsi'
$v8Lib = Join-Path $cellDir 'v8jsi.dll.lib'

$workerExe = Join-Path $work 'uwp-appcontainer-worker.exe'
$launcherExe = Join-Path $work 'uwp-appcontainer-launcher.exe'

$buildScript = @"
@echo off
call "$vcvars" $vcvarsArch || exit /b 1
cl /nologo /std:c++17 /EHsc /GR- $crtFlag /DWINAPI_FAMILY=WINAPI_FAMILY_APP /Fo:"$work\\" /I"$incDir" /I"$jsiIncDir" "$workerSrc" "$jsiCpp" /Fe:"$workerExe" /link /APPCONTAINER /LIBPATH:"%VCToolsInstallDir%lib\$Platform\store" "$v8Lib" WindowsApp.lib || exit /b 1
cl /nologo /std:c++17 /EHsc /MT /Fo:"$work\\" "$launcherSrc" /Fe:"$launcherExe" /link advapi32.lib userenv.lib || exit /b 1
"@
$buildBat = Join-Path $work 'build-smoke.bat'
Set-Content -LiteralPath $buildBat -Value $buildScript -Encoding Ascii
& cmd.exe /c $buildBat
if ($LASTEXITCODE -ne 0) { throw "Failed to compile UWP AppContainer smoke binaries (exit $LASTEXITCODE)" }

& $launcherExe $workerExe
if ($LASTEXITCODE -ne 0) { throw "UWP AppContainer smoke test failed (exit $LASTEXITCODE)" }
Write-Host "UWP AppContainer smoke test passed ($Platform $Configuration)"
