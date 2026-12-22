# Compiles the Kotlin module HardwareIdentity.kt against the Android 35 platform.
# To be run by a person, not by a script: step 1 shows the Android SDK license and waits for YOUR acceptance (y).
# Expects Kotlin 2.5.0 (kotlinc) and the Android SDK command-line tools (sdk) under -Tools, or under the HUA_PROOF_ANDROID_TOOLS folder.
param(
  [string]$Tools = $(if ($env:HUA_PROOF_ANDROID_TOOLS) { $env:HUA_PROOF_ANDROID_TOOLS } else { Join-Path $env:LOCALAPPDATA 'hua-proof\android' }),
  [string]$Output = (Join-Path $PSScriptRoot 'build')
)
$ErrorActionPreference = 'Stop'
$sdk = Join-Path $Tools 'sdk'
$sdkmanager = Join-Path $sdk 'cmdline-tools\latest\bin\sdkmanager.bat'
$kotlinc = Join-Path $Tools 'kotlinc\bin\kotlinc.bat'
foreach ($f in @($sdkmanager, $kotlinc)) { if (-not (Test-Path $f)) { throw "Tool not found: $f" } }

Write-Host '1. Android SDK license: read it and answer yourself.'
& $sdkmanager "--sdk_root=$sdk" --licenses
if ($LASTEXITCODE -ne 0) { throw 'License not accepted: stopping.' }

Write-Host '2. Installing the Android 35 platform (android.jar).'
& $sdkmanager "--sdk_root=$sdk" 'platforms;android-35'
if ($LASTEXITCODE -ne 0) { throw 'Platform installation failed.' }
$androidJar = Join-Path $sdk 'platforms\android-35\android.jar'
if (-not (Test-Path $androidJar)) { throw "android.jar missing: $androidJar" }

Write-Host '3. Compiling the Kotlin module.'
New-Item -ItemType Directory -Force $Output | Out-Null
& $kotlinc (Join-Path $PSScriptRoot 'HardwareIdentity.kt') -cp $androidJar -jvm-target 11 -d (Join-Path $Output 'HardwareIdentity.jar')
if ($LASTEXITCODE -ne 0) { throw 'Kotlin compilation failed: see the messages above.' }
Write-Host "Compiled: $(Join-Path $Output 'HardwareIdentity.jar')"
Write-Host 'Next step, not covered by this script: the acceptance test on two phones (see HARDWARE-ANDROID.md).'
