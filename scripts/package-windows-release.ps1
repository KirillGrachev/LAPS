[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$SbomPath,
    # Optional dedicated dependency build cache for local verification; bundles
    # are always produced under this isolated source tree, never the cache.
    [string]$BuildTargetDirectory
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$sbom = (Resolve-Path -LiteralPath $SbomPath).Path
Push-Location $root
$oldTemp = $env:TEMP
$oldTmp = $env:TMP
$oldTarget = $env:CARGO_TARGET_DIR
$oldProfile = $env:LAPS_EMBED_CONFIG
$oldRustFlags = $env:RUSTFLAGS
$pristine = $null
$app = $null
$appHash = $null
try {
    & node scripts/check-version.mjs
    $version = [string](Get-Content -LiteralPath package.json -Raw | ConvertFrom-Json).version
    $sbomData = Get-Content -LiteralPath $sbom -Raw | ConvertFrom-Json
    if ($sbomData.bomFormat -ne 'CycloneDX' -or -not $sbomData.components -or $sbomData.metadata.component.version -ne $version) {
        throw 'Missing or wrong-version CycloneDX SBOM.'
    }
    $locks = @('package-lock.json', 'src-tauri/Cargo.lock')
    $lockHashes = @{}
    foreach ($lock in $locks) { $lockHashes[$lock] = (Get-FileHash -LiteralPath $lock).Hash }
    $target = Join-Path $root 'src-tauri/target'
    $release = Join-Path $target 'release'
    $app = Join-Path $release 'kmaruda-laps.exe'
    $bundle = Join-Path $release 'bundle'
    $output = Join-Path $root 'artifacts/release'
    $evidence = Join-Path $root 'artifacts/release-evidence'
    if ((Test-Path -LiteralPath $output) -or (Test-Path -LiteralPath $evidence) -or (Test-Path -LiteralPath $bundle) -or (Test-Path -LiteralPath $app)) {
        throw 'Release output already exists; use a clean source checkout.'
    }
    if (-not $env:RUNNER_TEMP) { throw 'Set RUNNER_TEMP to an existing ASCII-only scratch directory.' }
    $scratchParent = (Resolve-Path -LiteralPath $env:RUNNER_TEMP).Path
    if ($scratchParent -match '[^\x00-\x7F]') { throw 'WiX requires an ASCII-only scratch path.' }
    $scratch = Join-Path $scratchParent "laps-release-$version"
    if (Test-Path -LiteralPath $scratch) { throw 'Release scratch directory already exists.' }
    New-Item -ItemType Directory -Path $scratch, $output, $evidence | Out-Null
    $env:TEMP = $scratch
    $env:TMP = $scratch
    $env:LAPS_EMBED_CONFIG = $null
    $env:RUSTFLAGS = $null
    $env:CARGO_TARGET_DIR = if ($BuildTargetDirectory) { (Resolve-Path -LiteralPath $BuildTargetDirectory).Path } else { $target }
    $buildRelease = Join-Path $env:CARGO_TARGET_DIR 'release'
    $builtApp = Join-Path $buildRelease 'kmaruda-laps.exe'

    # Build exactly once from the locked graph. Tauri updates the executable
    # bundle marker; preserve the standalone form before each installer build.
    & node node_modules/@tauri-apps/cli/tauri.js build --ci --no-bundle -- --locked
    if (-not (Test-Path -LiteralPath $builtApp)) { throw 'Missing standalone executable.' }
    $exeVersion = (Get-Item -LiteralPath $builtApp).VersionInfo.ProductVersion
    if ($exeVersion -ne $version) { throw "Standalone version mismatch: $exeVersion" }
    $pristine = Join-Path $scratch 'KMAruda LAPS.exe'
    Copy-Item -LiteralPath $builtApp -Destination $pristine
    $appHash = (Get-FileHash -LiteralPath $pristine).Hash.ToLowerInvariant()
    $signature = [string](Get-AuthenticodeSignature -LiteralPath $pristine).Status
    if ($signature -notin @('Valid', 'NotSigned')) { throw 'Invalid standalone Authenticode signature.' }
    $portable = Join-Path $output "KMAruda.LAPS_${version}_windows-x64_portable.zip"
    Compress-Archive -LiteralPath $pristine -DestinationPath $portable
    $symbols = Join-Path $buildRelease 'kmaruda_laps.pdb'
    if (-not (Test-Path -LiteralPath $symbols -PathType Leaf) -or (Get-Item -LiteralPath $symbols).Length -le 0) {
        throw 'Missing or empty Windows symbol file; the release requires the symbol archive.'
    }
    $symbolFile = Join-Path $scratch 'KMAruda LAPS.pdb'
    Copy-Item -LiteralPath $symbols -Destination $symbolFile
    Compress-Archive -LiteralPath $symbolFile -DestinationPath (Join-Path $output "KMAruda.LAPS_${version}_windows-x64_symbols.zip")
    # Verify the zip contains exactly the pristine executable.
    $zip = [IO.Compression.ZipFile]::OpenRead($portable)
    try {
        if ($zip.Entries.Count -ne 1 -or $zip.Entries[0].FullName -cne 'KMAruda LAPS.exe') { throw 'Unexpected portable ZIP entries.' }
        $stream = $zip.Entries[0].Open()
        try { $innerHash = (Get-FileHash -InputStream $stream).Hash.ToLowerInvariant() } finally { $stream.Dispose() }
    } finally { $zip.Dispose() }
    if ($innerHash -ne $appHash) { throw 'Portable ZIP executable differs from pristine standalone.' }

    if (-not (Test-Path -LiteralPath $release)) { New-Item -ItemType Directory -Path $release | Out-Null }
    $env:CARGO_TARGET_DIR = $target
    function Restore-Pristine {
        Copy-Item -LiteralPath $pristine -Destination $app -Force
        if ((Get-FileHash -LiteralPath $app).Hash.ToLowerInvariant() -ne $appHash) { throw 'Standalone executable restore failed.' }
    }
    function Confirm-WebViewBootstrapper([string]$Path) {
        $file = Get-Item -LiteralPath $Path
        if ($file.Name -cne 'MicrosoftEdgeWebview2Setup.exe' -or $file.Length -le 0) { throw 'Unexpected WebView2 bootstrapper file.' }
        $sig = Get-AuthenticodeSignature -LiteralPath $file.FullName
        if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch '^CN=Microsoft Corporation,') {
            throw 'Invalid or non-Microsoft WebView2 bootstrapper signature.'
        }
        return @{ sha256 = (Get-FileHash -LiteralPath $file.FullName).Hash.ToLowerInvariant(); size = $file.Length; signer = $sig.SignerCertificate.Subject; signature = [string]$sig.Status }
    }
    Restore-Pristine
    & node node_modules/@tauri-apps/cli/tauri.js bundle --bundles nsis --ci --no-sign
    $nsisRoot = Join-Path $release 'nsis/x64'
    $generatedScript = Get-Content -LiteralPath (Join-Path $nsisRoot 'installer.nsi') -Raw -Encoding utf8
    $bootstrapperDefines = [regex]::Matches($generatedScript, '(?m)^!define WEBVIEW2BOOTSTRAPPERPATH "([^"\r\n]+)"')
    if ($bootstrapperDefines.Count -ne 1) { throw 'Expected one NSIS WebView2 bootstrapper source.' }
    $bootstrapperSource = $bootstrapperDefines[0].Groups[1].Value
    $nsisBootstrapperMetadata = Confirm-WebViewBootstrapper $bootstrapperSource
    $privateBootstrapper = Join-Path $nsisRoot 'MicrosoftEdgeWebview2Setup.exe'
    if (Test-Path -LiteralPath $privateBootstrapper) { throw 'Unexpected private NSIS bootstrapper already exists.' }
    Copy-Item -LiteralPath $bootstrapperSource -Destination $privateBootstrapper
    if ((Confirm-WebViewBootstrapper $privateBootstrapper).sha256 -cne $nsisBootstrapperMetadata.sha256) { throw 'NSIS bootstrapper copy mismatch.' }
    $compilerLog = Join-Path $evidence 'custom-nsis.log'
    # Custom NSIS compiler needs the executable's NSIS bundle marker.
    & (Join-Path $PSScriptRoot 'build-custom-nsis.ps1') -RepoRoot $root -CompilerLogPath $compilerLog -BootstrapperPath $privateBootstrapper
    Restore-Pristine
    & node node_modules/@tauri-apps/cli/tauri.js bundle --bundles msi --ci --no-sign
    # The generated WiX source references the MSI-marked executable. Compile
    # custom languages before restoring the pristine executable again.
    $msiBootstrapperMetadata = Confirm-WebViewBootstrapper (Join-Path $release 'wix/x64/MicrosoftEdgeWebview2Setup.exe')
    @{ nsis = $nsisBootstrapperMetadata; msi = $msiBootstrapperMetadata } | ConvertTo-Json -Depth 3 | Set-Content -LiteralPath (Join-Path $evidence 'webview2-bootstrapper.json') -Encoding utf8
    $stockMsis = @(Get-ChildItem -LiteralPath (Join-Path $bundle 'msi') -File -Filter '*.msi')
    if ($stockMsis.Count -ne 24) { throw "Expected 24 stock MSIs, got $($stockMsis.Count)." }
    & (Join-Path $PSScriptRoot 'build-custom-msis.ps1') -RepoRoot $root
    Restore-Pristine

    $setupFiles = @(Get-ChildItem -LiteralPath (Join-Path $bundle 'nsis') -File -Filter '*.exe')
    $msis = @(Get-ChildItem -LiteralPath (Join-Path $bundle 'msi') -File -Filter '*.msi')
    if ($setupFiles.Count -ne 1 -or $msis.Count -ne 36) { throw 'Expected one NSIS setup and 36 MSI files.' }
    $setup = $setupFiles[0]
    if ($setup.VersionInfo.ProductVersion -ne $version) { throw 'NSIS ProductVersion mismatch.' }
    $setupSignature = [string](Get-AuthenticodeSignature -LiteralPath $setup.FullName).Status
    if ($setupSignature -notin @('Valid', 'NotSigned')) { throw 'Invalid NSIS Authenticode signature.' }
    $setupName = "KMAruda.LAPS_${version}_x64-setup.exe"
    $setupOut = Join-Path $output $setupName
    Copy-Item -LiteralPath $setup.FullName -Destination $setupOut
    $metadata = @(
        @{ name = (Split-Path -Leaf $portable); sha256 = (Get-FileHash -LiteralPath $portable).Hash.ToLowerInvariant(); version = $exeVersion; signature = $signature; innerSha256 = $innerHash; pristineSha256 = $appHash },
        @{ name = $setupName; sha256 = (Get-FileHash -LiteralPath $setupOut).Hash.ToLowerInvariant(); version = $version; signature = $setupSignature }
    )

    # Query the MSI database read-only. Never invoke MSI installation or custom actions.
    $installer = New-Object -ComObject WindowsInstaller.Installer
    function Read-MsiProperty([object]$Database, [string]$Property) {
        if ($Property -notin @('ProductVersion', 'ProductLanguage')) { throw 'Unsupported MSI property.' }
        $view = $Database.GetType().InvokeMember('OpenView', 'InvokeMethod', $null, $Database, @('SELECT `Value` FROM `Property` WHERE `Property` = ''' + $Property + ''''))
        try {
            [void]$view.GetType().InvokeMember('Execute', 'InvokeMethod', $null, $view, $null)
            $record = $view.GetType().InvokeMember('Fetch', 'InvokeMethod', $null, $view, $null)
            if (-not $record) { throw "Missing MSI property: $Property" }
            try {
                return [string]$record.GetType().InvokeMember('StringData', 'GetProperty', $null, $record, [object[]]@([int]1))
            } finally { [void][Runtime.InteropServices.Marshal]::ReleaseComObject($record) }
        } finally { [void][Runtime.InteropServices.Marshal]::ReleaseComObject($view) }
    }
    try {
        foreach ($msi in $msis) {
            $db = $installer.GetType().InvokeMember('OpenDatabase', 'InvokeMethod', $null, $installer, [object[]]@([string]$msi.FullName, [int]0))
            try {
                $msiVersion = Read-MsiProperty $db 'ProductVersion'
                $msiLanguage = [int](Read-MsiProperty $db 'ProductLanguage')
            } finally { [void][Runtime.InteropServices.Marshal]::ReleaseComObject($db) }
            if ($msiVersion -ne $version) { throw "MSI ProductVersion mismatch: $($msi.Name)" }
            $msiSignature = [string](Get-AuthenticodeSignature -LiteralPath $msi.FullName).Status
            if ($msiSignature -notin @('Valid', 'NotSigned')) { throw "Invalid MSI Authenticode signature: $($msi.Name)" }
            $file = Join-Path $output $msi.Name
            if (Test-Path -LiteralPath $file) { throw "Duplicate stage filename: $($msi.Name)" }
            Copy-Item -LiteralPath $msi.FullName -Destination $file
            $metadata += @{ name = $msi.Name; sha256 = (Get-FileHash -LiteralPath $file).Hash.ToLowerInvariant(); version = $msiVersion; language = $msiLanguage; signature = $msiSignature }
        }
    } finally { [void][Runtime.InteropServices.Marshal]::ReleaseComObject($installer) }
    Copy-Item -LiteralPath $sbom -Destination (Join-Path $output 'npm.cdx.json')
    $metadataPath = Join-Path $evidence 'metadata.json'
    $metadata | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $metadataPath -Encoding utf8
    $compilerScript = Join-Path $release 'nsis/x64/installer-with-custom-languages.nsi'
    Copy-Item -LiteralPath $compilerScript -Destination (Join-Path $evidence 'installer-with-custom-languages.nsi')
    Copy-Item -LiteralPath 'src-tauri/tauri.conf.json' -Destination (Join-Path $evidence 'tauri.conf.json')
    foreach ($lock in $locks) {
        if ((Get-FileHash -LiteralPath $lock).Hash -ne $lockHashes[$lock]) { throw "Build changed lockfile: $lock" }
    }
    & node scripts/check-version.mjs
    $lines = foreach ($file in (Get-ChildItem -LiteralPath $output -File | Sort-Object Name)) {
        "$((Get-FileHash -LiteralPath $file.FullName).Hash.ToLowerInvariant())  $($file.Name)"
    }
    $lines | Set-Content -LiteralPath (Join-Path $output 'SHA256SUMS-windows-x64.txt') -Encoding ascii
    & node scripts/verify-release-assets.mjs $output $version $metadataPath (Join-Path $evidence 'tauri.conf.json') (Join-Path $evidence 'installer-with-custom-languages.nsi') $compilerLog
    $lines
} finally {
    if ($pristine -and $app -and (Test-Path -LiteralPath $pristine)) {
        Copy-Item -LiteralPath $pristine -Destination $app -Force
    }
    $env:TEMP = $oldTemp
    $env:TMP = $oldTmp
    $env:CARGO_TARGET_DIR = $oldTarget
    $env:LAPS_EMBED_CONFIG = $oldProfile
    $env:RUSTFLAGS = $oldRustFlags
    Pop-Location
}
