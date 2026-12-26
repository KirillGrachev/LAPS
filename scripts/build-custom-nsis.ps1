[CmdletBinding()]
param(
    [string]$RepoRoot,
    [ValidateSet('release', 'debug')]
    [string]$Configuration = 'release'
)

$ErrorActionPreference = 'Stop'
if (-not $RepoRoot) {
    $RepoRoot = Split-Path -Parent $PSScriptRoot
}

$configPath = Join-Path $RepoRoot 'src-tauri/tauri.conf.json'
$config = Get-Content -Raw -Encoding UTF8 $configPath | ConvertFrom-Json
$version = [string]$config.version
$assetProduct = ([string]$config.productName).Trim() -replace '\s+', '.'

$targetRoot = Join-Path $RepoRoot "src-tauri/target/$Configuration"
$nsisRoot = Join-Path $targetRoot 'nsis/x64'
$bundleDir = Join-Path $targetRoot 'bundle/nsis'
$installer = Join-Path $nsisRoot 'installer.nsi'
$languageSource = Join-Path $RepoRoot 'src-tauri/installer/nsis'
$languageNames = @('Azerbaijani', 'Kazakh', 'Kyrgyz', 'Maltese', 'Tajik', 'Turkmen')

if (-not (Test-Path $installer)) {
    throw "Tauri NSIS script not found: $installer"
}
if (-not (Test-Path $bundleDir)) {
    New-Item -ItemType Directory -Force -Path $bundleDir | Out-Null
}

function Resolve-NsisTools {
    $localTauri = Join-Path $env:LOCALAPPDATA 'tauri'
    $candidates = @(
        (Join-Path $localTauri 'NSIS'),
        (Join-Path $RepoRoot 'src-tauri/target/nsis')
    )

    foreach ($candidate in $candidates) {
        if (Test-Path (Join-Path $candidate 'makensis.exe')) {
            return $candidate
        }
    }

    throw 'makensis.exe was not found in the pinned Tauri tool directories.'
}

$nsisDir = Resolve-NsisTools
$makensis = Join-Path $nsisDir 'makensis.exe'
$contribLanguages = Join-Path $nsisDir 'Contrib/Language files'

foreach ($name in $languageNames) {
    $nlf = Join-Path $languageSource "nlf/$name.nlf"
    $mui = Join-Path $languageSource "mui/$name.nsh"
    $tauri = Join-Path $languageSource "tauri/$name.nsh"
    foreach ($required in @($nlf, $mui, $tauri)) {
        if (-not (Test-Path $required)) {
            throw "Localized NSIS asset not found: $required"
        }
    }

    # MUI_LANGUAGE reads the standard language definition from Contrib.
    Copy-Item -Force $nlf (Join-Path $contribLanguages "$name.nlf")
    Copy-Item -Force $mui (Join-Path $contribLanguages "$name.nsh")
    # Tauri's own message strings are included from the generated NSIS directory.
    Copy-Item -Force $tauri (Join-Path $nsisRoot "$name.nsh")
}

$content = Get-Content -Raw -Encoding UTF8 $installer
$installerBytes = [System.IO.File]::ReadAllBytes($installer)
$installerHasBom =
    $installerBytes.Length -ge 3 -and
    $installerBytes[0] -eq 0xEF -and
    $installerBytes[1] -eq 0xBB -and
    $installerBytes[2] -eq 0xBF
$marker = '!insertmacro MUI_RESERVEFILE_LANGDLL'
if (-not $content.Contains($marker)) {
    throw "NSIS language reservation marker not found in $installer"
}
if ($content -match '!insertmacro MUI_LANGUAGE "Azerbaijani"') {
    throw 'The generated NSIS script already contains custom languages; rebuild the Tauri NSIS bundle.'
}

$customLanguages = ($languageNames | ForEach-Object {
    "!insertmacro MUI_LANGUAGE `"$_`"`r`nLangString choowHowToInstall 0 `"`""
}) -join "`r`n"
$customIncludes = ($languageNames | ForEach-Object { "!include `"$(Join-Path $nsisRoot "$_.nsh")`"" }) -join "`r`n"

$patched = $content.Replace(
    $marker,
    "$customLanguages`r`n$marker`r`n$customIncludes"
)
foreach ($name in $languageNames) {
    if (-not $patched.Contains("!insertmacro MUI_LANGUAGE `"$name`"")) {
        throw "Failed to add MUI_LANGUAGE for $name to the NSIS script."
    }
    if (-not $patched.Contains("!include `"$(Join-Path $nsisRoot "$name.nsh")`"")) {
        throw "Failed to add the Tauri strings include for $name to the NSIS script."
    }
}

$output = Join-Path $bundleDir "${assetProduct}_${version}_x64-setup.exe"
$outfilePattern = '(?m)^!define\s+OUTFILE\s+"[^"]+"'
if ($patched -notmatch $outfilePattern) {
    throw "OUTFILE definition not found in $installer"
}
$patched = [regex]::Replace(
    $patched,
    $outfilePattern,
    "!define OUTFILE `"$output`""
)

$patchedPath = Join-Path $nsisRoot 'installer-with-custom-languages.nsi'
[System.IO.File]::WriteAllText(
    $patchedPath,
    $patched,
    (New-Object System.Text.UTF8Encoding($installerHasBom))
)

Push-Location $nsisRoot
try {
    & $makensis /V2 '/INPUTCHARSET' 'UTF8' $patchedPath
    if ($LASTEXITCODE -ne 0) {
        throw "makensis failed (exit code $LASTEXITCODE)."
    }
}
finally {
    Pop-Location
}

if (-not (Test-Path $output)) {
    throw "NSIS installer was not produced: $output"
}
# Remove the differently named stock Tauri setup so the release step sees one
# setup file. Other executables in this directory are left untouched.
Get-ChildItem -Path $bundleDir -Filter '*_x64-setup.exe' -File |
    Where-Object { $_.FullName -ne $output } |
    Remove-Item -Force
Write-Host "Built NSIS with 35 languages -> $output"
