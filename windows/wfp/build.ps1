#requires -Version 7.0
<#
    Build the read-only Windows x64 kit and an unsigned WFP development image.
    No driver, filter, service, certificate or global tool is installed.
    Run in a non-elevated PowerShell. An optional ToolRoot can point to an
    existing local Rust toolchain/cache. An ordinary rustup setup also works.
#>
[CmdletBinding()]
param(
    [string]$ToolRoot,
    [string]$WdkLibDir,
    [string]$WdkPackage
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $IsWindows -or $env:PROCESSOR_ARCHITECTURE -ne 'AMD64') {
    throw 'Build this component on x64 Windows.'
}
$repository = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\..')).Path
$destination = Join-Path $repository 'dist\WorkBuddy-WFP-x64'
$oldEnvironment = @{}
foreach ($key in @('PATH','CARGO_TARGET_DIR','CARGO_HOME','CARGO_NET_OFFLINE','CARGO_INCREMENTAL','CARGO_BUILD_JOBS')) {
    $oldEnvironment[$key] = [Environment]::GetEnvironmentVariable($key,'Process')
}
function Assert-RustGatewayStep([string]$Label) {
    if ($LASTEXITCODE -ne 0) {throw "$Label failed with exit code $LASTEXITCODE"}
}
function Resolve-RustGatewayWdk([string]$LibDir,[string]$Package,[string]$BuildDir) {
    if ($Package) {
        $pkg=(Resolve-Path -LiteralPath $Package).Path
        $expected=[Convert]::ToHexString([Convert]::FromBase64String('jhddaBnhMDqt3GVr32RVTtaR0KHmZDjY0JCTMn10OQpk4+AShXCK9QA09vBazp8ni1Mju84qM5SGXfIfnyOJ+g=='))
        if ((Get-FileHash -LiteralPath $pkg -Algorithm SHA512).Hash -ne $expected) {throw 'Unexpected WDK package digest.'}
        $LibDir=Join-Path $BuildDir 'wdk-imports'
        [void][System.IO.Directory]::CreateDirectory($LibDir)
        $zip=[System.IO.Compression.ZipFile]::OpenRead($pkg)
        try {
            foreach ($name in @('ntoskrnl.lib','fwpkclnt.lib')) {
                $entry=$zip.GetEntry("c/Lib/10.0.26100.0/km/x64/$name")
                if (-not $entry){throw "Missing WDK import library $name"}
                [System.IO.Compression.ZipFileExtensions]::ExtractToFile($entry,(Join-Path $LibDir $name),$true)
            }
        } finally { $zip.Dispose() }
    }
    if (-not $LibDir) {
        $LibDir=Join-Path ([Environment]::GetFolderPath('ProgramFilesX86')) 'Windows Kits\10\Lib\10.0.26100.0\km\x64'
    }
    $expectedHashes=@{
        'fwpkclnt.lib'='617367F3787D741D98D3FEA6756B3A8DC113FF78C5824B9ECEE8D1749BF46B17'
        'ntoskrnl.lib'='2D1B5678F070B3CAB76AF6646E1D438B6204EDF2FC999B03B1E02A8DAA39BB4C'
    }
    foreach ($name in $expectedHashes.Keys) {
        $path=Join-Path $LibDir $name
        if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $expectedHashes[$name]) {
            throw "Expected Microsoft.Windows.WDK.x64 10.0.26100.6584 ($name)."
        }
    }
    return (Resolve-Path -LiteralPath $LibDir).Path
}
Push-Location -LiteralPath $repository
try {
    if ($ToolRoot) {
        $local=(Resolve-Path -LiteralPath $ToolRoot).Path
        $env:PATH="$local\rust\bin;$local\build-tools;$local\rust\lib\rustlib\x86_64-pc-windows-gnu\bin\self-contained;$env:PATH"
        $env:CARGO_TARGET_DIR=Join-Path $local 'wb-wfp-target'
        $env:CARGO_HOME=Join-Path $local 'ocr-cargo'
        $env:CARGO_NET_OFFLINE='true'
        if (-not $WdkLibDir -and -not $WdkPackage){$WdkLibDir=Join-Path $local 'wb-sdk\c\Lib\10.0.26100.0\km\x64'}
    }
    $env:CARGO_BUILD_JOBS='3'
    $env:CARGO_INCREMENTAL='0'
    $rustc=(Get-Command rustc.exe -CommandType Application).Source
    $cargo=(Get-Command cargo.exe -CommandType Application).Source
    $rustHome=(& $rustc --print sysroot).Trim()
    $hostTriple=((& $rustc -vV | Select-String '^host: ').Line -split ' ')[1]
    if ($hostTriple -notin @('x86_64-pc-windows-gnu','x86_64-pc-windows-msvc')){throw 'An x64 Windows Rust host is required.'}
    $link=Join-Path $rustHome "lib\rustlib\$hostTriple\bin\rust-lld.exe"
    if (-not (Test-Path -LiteralPath $link -PathType Leaf)){throw 'Missing rust-lld.exe'}
    $meta=(& $cargo metadata --no-deps --format-version 1 --locked | ConvertFrom-Json)
    Assert-RustGatewayStep 'Cargo metadata'
    $target=$meta.target_directory
    $scratch=Join-Path $target 'wfp-build'
    [void][System.IO.Directory]::CreateDirectory($scratch)
    $libs=Resolve-RustGatewayWdk $WdkLibDir $WdkPackage $scratch
    $object=Join-Path $scratch 'RustGatewayWfp.obj'
    $sys=Join-Path $scratch 'RustGatewayWfp.unsigned.sys'
    $fixture=Join-Path $scratch 'wfp-host-tests.exe'
    $source=Join-Path $PSScriptRoot 'driver.rs'
    & $rustc --edition 2024 --crate-type lib --emit=obj -C panic=abort -C opt-level=2 -C no-redzone=yes -C force-frame-pointers=yes -C codegen-units=1 -C relocation-model=pic -o $object $source
    Assert-RustGatewayStep 'Driver compilation'
    & $link -flavor link /driver /subsystem:native,10.0 /entry:DriverEntry /nodefaultlib /machine:x64 /dynamicbase /nxcompat /integritycheck /release /timestamp:0 /opt:ref "/out:$sys" $object (Join-Path $libs 'fwpkclnt.lib') (Join-Path $libs 'ntoskrnl.lib')
    Assert-RustGatewayStep 'Driver link'
    & $rustc --edition 2024 --test -C opt-level=2 -C strip=symbols -C debuginfo=0 -o $fixture $source
    Assert-RustGatewayStep 'Host simulation compilation'
    & $fixture --quiet --test-threads=1
    Assert-RustGatewayStep 'Host simulation'
    & $cargo build --release --locked --bin workbuddy-wfp --features workbuddy-trial
    Assert-RustGatewayStep 'Block-only integration build'
    $app=Join-Path $target 'release\workbuddy-wfp.exe'
    $trial=Join-Path $scratch 'trial-build.exe'
    Copy-Item -LiteralPath $app -Destination $trial -Force
    & $cargo build --release --locked --bin workbuddy-wfp --no-default-features
    Assert-RustGatewayStep 'Read-only build'
    if ((Get-FileHash -LiteralPath $app).Hash -eq (Get-FileHash -LiteralPath $trial).Hash) {
        throw 'Expected distinct read-only and trial binaries.'
    }
    & $app verify
    Assert-RustGatewayStep 'Local admission checks'
    $bin=Join-Path $destination 'bin'
    $unsigned=Join-Path $destination 'unsigned'
    [void][System.IO.Directory]::CreateDirectory($bin)
    [void][System.IO.Directory]::CreateDirectory($unsigned)
    Copy-Item -LiteralPath $app,$fixture -Destination $bin -Force
    Copy-Item -LiteralPath $sys -Destination $unsigned -Force
    $manifest=@('bin\workbuddy-wfp.exe','bin\wfp-host-tests.exe','unsigned\RustGatewayWfp.unsigned.sys')
    foreach ($name in @('01-Verify.cmd','README.txt')) {
        $sourceFile=Join-Path $PSScriptRoot $name
        $content=[System.IO.File]::ReadAllText($sourceFile).Replace("`r`n","`n").Replace("`n","`r`n")
        [System.IO.File]::WriteAllText((Join-Path $destination $name),$content,[System.Text.UTF8Encoding]::new($false))
        $manifest+=$name
    }
    $hashes=foreach ($name in $manifest) {
        $hash=(Get-FileHash -LiteralPath (Join-Path $destination $name) -Algorithm SHA256).Hash.ToLowerInvariant()
        "$hash  $($name.Replace('\','/'))"
    }
    [System.IO.File]::WriteAllLines((Join-Path $destination 'SHA256SUMS.txt'),[string[]]$hashes)
    Write-Output "Read-only kit written to $destination"
    Write-Output 'No driver was signed, registered or loaded.'
} finally {
    Pop-Location
    foreach ($key in $oldEnvironment.Keys){ [Environment]::SetEnvironmentVariable($key,$oldEnvironment[$key],'Process') }
}
