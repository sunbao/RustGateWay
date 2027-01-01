#requires -Version 7.0
# Produces the safe Windows kit and a separate, opt-in integration executable.
[CmdletBinding()]
param([string]$ToolRoot,[switch]$UseExistingBuild)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if (-not $IsWindows -or $env:PROCESSOR_ARCHITECTURE -ne 'AMD64'){throw 'Requires Windows x64'}
$root=(Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\..')).Path
$envBefore=@{}
$triple='x86_64_pc_windows_gnu'
foreach ($key in @('PATH','CARGO_TARGET_DIR','CARGO_HOME','CARGO_NET_OFFLINE','CARGO_BUILD_JOBS','CARGO_INCREMENTAL',"CC_$triple","AR_$triple",'ZIG_LOCAL_CACHE_DIR','ZIG_GLOBAL_CACHE_DIR')){
    $envBefore[$key]=[Environment]::GetEnvironmentVariable($key,'Process')
}
function Assert-GatewayBuild([string]$Step){
    if ($LASTEXITCODE -ne 0) {throw "$Step failed ($LASTEXITCODE)"}
}
Push-Location -LiteralPath $root
try{
    if ($ToolRoot) {
        $local=(Resolve-Path -LiteralPath $ToolRoot).Path
        $env:PATH="$local\rust\bin;$local\build-tools;$local\rust\lib\rustlib\x86_64-pc-windows-gnu\bin\self-contained;$env:PATH"
        $env:CARGO_TARGET_DIR=Join-Path $local 'wb-wfp-target'
        $env:CARGO_HOME=Join-Path $local 'ocr-cargo'
        $env:CARGO_NET_OFFLINE='true'
        if (Test-Path -LiteralPath "$local\gateway-cc\$triple-clang.exe"){
            $env:CC_x86_64_pc_windows_gnu="$local\gateway-cc\$triple-clang.exe"
            $env:AR_x86_64_pc_windows_gnu="$local\gateway-cc\zig-ar.exe"
            $env:ZIG_GLOBAL_CACHE_DIR="$local\gateway-cc\global"
            $env:ZIG_LOCAL_CACHE_DIR="$local\gateway-cc\cache"
        }
    }
    $env:CARGO_BUILD_JOBS='3'
    $env:CARGO_INCREMENTAL='0'
    $target=(& cargo.exe metadata --locked --format-version 1 --no-deps | ConvertFrom-Json).target_directory
    Assert-GatewayBuild 'Cargo metadata'
    $stage=Join-Path $target 'wfp-build'
    [void][IO.Directory]::CreateDirectory($stage)
    if (!$UseExistingBuild) {
        & cargo.exe build --locked --release --features tls-lab --bin rustgateway
        Assert-GatewayBuild 'TLS test entry'
        & cargo.exe build --locked --release --features workbuddy-local --bin workbuddy-wfp
        Assert-GatewayBuild 'WorkBuddy local entry'
        Copy-Item -LiteralPath "$target\release\workbuddy-wfp.exe" -Destination "$stage\WorkBuddy-Local.exe" -Force
        & cargo.exe build --locked --release --features workbuddy-tls --bin workbuddy-wfp
        Assert-GatewayBuild 'Separate live integration entry'
        Copy-Item -LiteralPath "$target\release\workbuddy-wfp.exe" -Destination "$stage\WorkBuddy-Review.exe" -Force
    }
    if ((Get-FileHash -LiteralPath "$stage\WorkBuddy-Local.exe").Hash -eq (Get-FileHash -LiteralPath "$stage\WorkBuddy-Review.exe").Hash){throw 'Entries must differ.'}
    $dist=Join-Path $root 'dist'
    $kit=Join-Path $dist 'RustGateway-HTTPS-x64'
    $trial=Join-Path $dist 'WorkBuddy-Integration-x64'
    [void][IO.Directory]::CreateDirectory("$kit\bin")
    [void][IO.Directory]::CreateDirectory($trial)
    Copy-Item -LiteralPath "$target\release\rustgateway.exe" -Destination "$kit\bin\RustGateway.exe" -Force
    Copy-Item -LiteralPath "$stage\WorkBuddy-Local.exe" -Destination "$kit\bin\WorkBuddy-Local.exe" -Force
    Copy-Item -LiteralPath "$stage\WorkBuddy-Review.exe" -Destination "$trial\WorkBuddy-Review.exe" -Force
    Copy-Item -LiteralPath "$PSScriptRoot\INTEGRATION.md" -Destination "$trial\README.md" -Force
    $names=@('01-Verify-HTTPS.cmd','02-WorkBuddy-Browser.cmd','03-Verify-Windows.cmd','04-Verify-Notice.cmd','README.txt')
    foreach ($name in $names){
        $raw=[IO.File]::ReadAllText("$PSScriptRoot\$name").ReplaceLineEndings([Environment]::NewLine)
        [IO.File]::WriteAllText("$kit\$name",$raw,[Text.UTF8Encoding]::new($name -eq 'README.txt'))
    }
    $tls=& "$kit\01-Verify-HTTPS.cmd" --no-pause
    Assert-GatewayBuild 'Private TLS test'
    $tls | Write-Output
    $summary=$tls | Where-Object { $_ -match '^\{.*"scope":"synthetic_private_hosts_tls"' } | ConvertFrom-Json
    if (!$summary -or !$summary.passed -or $summary.cases -ne 22 -or $summary.requests -ne 4 -or $summary.protected) {throw 'Missing TLS evidence'}
    $win=& "$kit\03-Verify-Windows.cmd" --no-pause
    Assert-GatewayBuild 'Windows attribution checks'
    $win | Write-Output
    if (@($win | Where-Object {$_ -match '^\{.*"protected":false'}).Count -ne 4) {throw 'Missing Windows evidence'}
    $allowed=$names+@('bin\RustGateway.exe','bin\WorkBuddy-Local.exe')
    $relative=Get-ChildItem -LiteralPath $kit -Recurse -File | ForEach-Object { [IO.Path]::GetRelativePath($kit,$_.FullName) }
    if (Compare-Object -ReferenceObject $allowed -DifferenceObject $relative){throw 'Unexpected kit contents. Refusing to archive.'}
    Compress-Archive -LiteralPath $kit -DestinationPath "$kit.zip" -Force
    $hash=(Get-FileHash -LiteralPath "$kit.zip" -Algorithm SHA256).Hash.ToLowerInvariant()
    [IO.File]::WriteAllText("$kit.zip.sha256","$hash  RustGateway-HTTPS-x64.zip"+[Environment]::NewLine,[Text.Encoding]::ASCII)
    Write-Output "Safe verification kit: $kit.zip"
    Write-Output "Separate integration build (not run): $trial"
}finally{
    Pop-Location
    foreach($key in $envBefore.Keys){[Environment]::SetEnvironmentVariable($key,$envBefore[$key],'Process')}
}
