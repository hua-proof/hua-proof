# Build, tests and output of the Java port (Windows PowerShell 5.1 or PowerShell 7).
# Usage: powershell -ExecutionPolicy Bypass -File build.ps1 [-Out <folder>]   (default: hua-proof\java-out in the temporary directory)
param([string]$Out = (Join-Path ([System.IO.Path]::GetTempPath()) 'hua-proof\java-out'))
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$javaOpts = @('-Dfile.encoding=UTF-8', '-Dsun.stdout.encoding=UTF-8', '-Dsun.stderr.encoding=UTF-8')
Set-Location -LiteralPath $PSScriptRoot

$jar = Join-Path $PSScriptRoot 'lib\bcprov-jdk18on-1.87.jar'
$expected = '12d2d3dd82a9ec15e92ec7c7943ee64f6097c6dc12c07e984f1693b77565b9aa'
if (-not (Test-Path -LiteralPath $jar)) { throw "Bouncy Castle missing: $jar (see README.md, Installation section)" }
$actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $jar).Hash.ToLowerInvariant()
if ($actual -ne $expected) { throw "Unexpected SHA-256 fingerprint for ${jar}: $actual" }
Write-Host "Bouncy Castle 1.87: SHA-256 fingerprint verified ($actual)"

$main = Join-Path $Out 'main'; $test = Join-Path $Out 'test'
if (Test-Path -LiteralPath $Out) { Remove-Item -Recurse -Force -LiteralPath $Out }
New-Item -ItemType Directory -Force -Path $main, $test | Out-Null

$mainSrc = Get-ChildItem -Path 'src\main\java\org\huaproof\*.java' | ForEach-Object { $_.FullName }
$testSrc = Get-ChildItem -Path 'src\test\java\org\huaproof\*.java' | ForEach-Object { $_.FullName }
& javac --release 11 -Xlint:all -Werror -encoding UTF-8 -cp $jar -d $main @mainSrc
if ($LASTEXITCODE -ne 0) { throw 'compilation failed (library)' }
& javac --release 11 -Xlint:all -Werror -encoding UTF-8 -cp "$jar;$main" -d $test @testSrc
if ($LASTEXITCODE -ne 0) { throw 'compilation failed (tests)' }
& jar --create --file (Join-Path $Out 'huaproof.jar') -C $main .
if ($LASTEXITCODE -ne 0) { throw 'jar creation failed' }

$cp = "$jar;$main;$test"
$vectors = '..\..\library\vectors\conformance-v1.json'
$diff = $null
if (Get-Command node -ErrorAction SilentlyContinue) {
  $diff = Join-Path $Out 'differential.json'
  & node --no-warnings tools/differential.mjs $diff
  if ($LASTEXITCODE -ne 0) { throw 'differential case generation failed' }
}
if ($diff) { & java @javaOpts -cp $cp org.huaproof.TestRunner $vectors $diff } else { & java @javaOpts -cp $cp org.huaproof.TestRunner $vectors }
if ($LASTEXITCODE -ne 0) { throw 'some tests failed' }
& java @javaOpts -cp $cp org.huaproof.PortOutput $vectors 'out\port-output.json'
if ($LASTEXITCODE -ne 0) { throw 'port output failed' }
if (Get-Command node -ErrorAction SilentlyContinue) {
  Push-Location ..\..\library
  try {
    & node --no-warnings tools/verify-port-output.mjs ..\ports\java\out\port-output.json
    if ($LASTEXITCODE -ne 0) { throw 'cross-checks failed' }
  } finally { Pop-Location }
}
Write-Host 'Java port: all green.'
