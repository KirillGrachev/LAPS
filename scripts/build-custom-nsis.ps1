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
$customLanguageNames = @('Azerbaijani', 'Kazakh', 'Kyrgyz', 'Maltese', 'Tajik', 'Turkmen')
# Standard languages without a bundled Tauri message file; the MUI_LANGUAGE line
# already exists in the generated NSIS script, we only add the string include.
$standardLanguageNames = @(
    'Belarusian',
    'Czech',
    'Danish',
    'Greek',
    'Estonian',
    'Finnish',
    'Irish',
    'Croatian',
    'Hungarian',
    'Armenian',
    'Georgian',
    'Lithuanian',
    'Latvian',
    'Romanian',
    'Slovak',
    'Slovenian',
    'Uzbek'
)
# Stock MUI files overwritten with translations that add the missing MULTIUSER strings.
$muiOverrideNames = @(
    'Bulgarian',
    'Greek',
    'Estonian',
    'Finnish',
    'Irish',
    'Croatian',
    'Hungarian',
    'Georgian',
    'Lithuanian',
    'Latvian',
    'Romanian',
    'Uzbek'
)
$overlapNames = @()
foreach ($name in $standardLanguageNames) {
    if ($customLanguageNames -contains $name) {
        $overlapNames += $name
    }
}
if ($overlapNames.Count -gt 0) {
    throw ("Language name overlap between standard and custom language lists: " + ($overlapNames -join ', ') + ". Duplicate !include directives would be generated.")
}

$seenNames = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
$messageLanguageNames = New-Object 'System.Collections.Generic.List[string]'
foreach ($name in ($standardLanguageNames + $customLanguageNames)) {
    if ($seenNames.Add($name)) {
        $messageLanguageNames.Add($name)
    }
}

if (-not (Test-Path $installer)) {
    throw "Tauri NSIS script not found: $installer"
}
if (-not (Test-Path $bundleDir)) {
    New-Item -ItemType Directory -Force -Path $bundleDir | Out-Null
}

function Resolve-NsisTools {
    $localTauri = Join-Path $env:LOCALAPPDATA 'tauri'

    # Tauri pins NSIS into versioned directories such as NSIS-3.13. Prefer the
    # highest version so the choice is deterministic, then fall back to the
    # unversioned NSIS directory and the target copy.
    $best = $null
    $bestVersion = $null
    $bestName = $null
    if (Test-Path -LiteralPath $localTauri) {
        foreach ($dir in (Get-ChildItem -LiteralPath $localTauri -Directory -Filter 'NSIS-*')) {
            if (-not (Test-Path -LiteralPath (Join-Path $dir.FullName 'makensis.exe'))) {
                continue
            }
            # Unparseable versions rank lowest (0.0) but remain usable.
            $version = [version]'0.0'
            if ($dir.Name -match '^NSIS-(\d+(?:\.\d+)+)') {
                $version = [version]$Matches[1]
            }
            if ($null -eq $bestVersion -or
                $version -gt $bestVersion -or
                ($version -eq $bestVersion -and [string]::CompareOrdinal($dir.Name, $bestName) -lt 0)) {
                $best = $dir.FullName
                $bestVersion = $version
                $bestName = $dir.Name
            }
        }
    }

    $candidates = @()
    if ($best) {
        $candidates += $best
    }
    $candidates += (Join-Path $localTauri 'NSIS')
    $candidates += (Join-Path $RepoRoot 'src-tauri/target/nsis')

    foreach ($candidate in $candidates) {
        if (Test-Path -LiteralPath (Join-Path $candidate 'makensis.exe')) {
            Write-Host "Using NSIS tools from: $candidate"
            return $candidate
        }
    }

    throw 'makensis.exe was not found in the pinned Tauri tool directories.'
}

$nsisDir = Resolve-NsisTools
$makensis = Join-Path $nsisDir 'makensis.exe'
$contribLanguages = Join-Path $nsisDir 'Contrib/Language files'

foreach ($name in $customLanguageNames) {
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

foreach ($name in $standardLanguageNames) {
    $tauri = Join-Path $languageSource "tauri/$name.nsh"
    if (-not (Test-Path $tauri)) {
        throw "Localized NSIS asset not found: $tauri"
    }
    Copy-Item -Force $tauri (Join-Path $nsisRoot "$name.nsh")
}

# Polish ships with the Tauri bundle but defines only 27 strings; replace it with
# the repository version (28). The generated script already includes it via the
# Tauri template, so only the file needs replacing.
$polish = Join-Path $languageSource 'tauri/Polish.nsh'
if (-not (Test-Path $polish)) {
    throw "Localized NSIS asset not found: $polish"
}
Copy-Item -Force $polish (Join-Path $nsisRoot 'Polish.nsh')

foreach ($name in $muiOverrideNames) {
    $override = Join-Path $languageSource "mui-overrides/$name.nsh"
    if (-not (Test-Path -LiteralPath $override)) {
        throw "MUI override not found: $override"
    }
    $contribTarget = Join-Path $contribLanguages "$name.nsh"
    if (-not (Test-Path -LiteralPath $contribTarget)) {
        throw "Stock Contrib MUI language file not found: $contribTarget"
    }
    # Overwrite the stock Contrib definition so MULTIUSER strings are present.
    Copy-Item -Force $override $contribTarget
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

$customLanguageBlocks = ($customLanguageNames | ForEach-Object {
    "!insertmacro MUI_LANGUAGE `"$_`"`r`nLangString choowHowToInstall 0 `"`""
}) -join "`r`n"
$messageIncludes = ($messageLanguageNames | ForEach-Object { "!include `"$(Join-Path $nsisRoot "$_.nsh")`"" }) -join "`r`n"

$patched = $content.Replace(
    $marker,
    "$customLanguageBlocks`r`n$marker`r`n$messageIncludes"
)

foreach ($name in $customLanguageNames) {
    if (-not $patched.Contains("!insertmacro MUI_LANGUAGE `"$name`"")) {
        throw "Failed to add MUI_LANGUAGE for $name to the NSIS script."
    }
}
foreach ($name in $messageLanguageNames) {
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

# All 35 languages define chooseHowToInstall. Drop Tauri's legacy misspelled
# choowHowToInstall fallback read from the generated reinstall page.
$reinstallNsh = Join-Path $nsisRoot 'pages/reinstall.nsh'
if (-not (Test-Path -LiteralPath $reinstallNsh)) {
    throw "Expected NSIS page not found: $reinstallNsh"
}

$reinstallBytes = [System.IO.File]::ReadAllBytes($reinstallNsh)
$hasBom = ($reinstallBytes.Length -ge 3 -and
           $reinstallBytes[0] -eq 0xEF -and
           $reinstallBytes[1] -eq 0xBB -and
           $reinstallBytes[2] -eq 0xBF)

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$reinstallText = $utf8NoBom.GetString($reinstallBytes)
if ($hasBom) {
    # Strip the U+FEFF that GetString leaves behind so it is not written twice.
    $reinstallText = $reinstallText.Substring(1)
}

$fallbackPattern = '(?m)^[ \t]*\$\{IfThen\}[ \t]+\$ChooseHowToInstallText[ \t]*==[ \t]*""[ \t]*\$\{\|\}[ \t]*StrCpy[ \t]+\$ChooseHowToInstallText[ \t]*"\$\(choowHowToInstall\)"[ \t]*\$\{\|\}[ \t]*\r?\n?'

$found = [regex]::Matches($reinstallText, $fallbackPattern)
$codeReference = '"$(choowHowToInstall)"'

if ($found.Count -gt 1) {
    throw "Expected at most one choowHowToInstall fallback line in $reinstallNsh, found $($found.Count)."
}

if ($found.Count -eq 1) {
    $lineCountBefore = ($reinstallText -split "\r\n|\r|\n").Count
    $reinstallText = [regex]::Replace($reinstallText, $fallbackPattern, '')
    $lineCountAfter = ($reinstallText -split "\r\n|\r|\n").Count
    if (($lineCountBefore - $lineCountAfter) -ne 1) {
        throw "Fallback removal changed the line count by more than one line in $reinstallNsh."
    }
}
elseif ($reinstallText.Contains($codeReference)) {
    throw ('No choowHowToInstall fallback line found in ' + $reinstallNsh + ', but the "$(choowHowToInstall)" code reference is still present.')
}

# Comments may still mention the identifier; only the code reference must be gone.
if ($reinstallText.Contains($codeReference)) {
    throw 'The "$(choowHowToInstall)" code reference is still present after removal.'
}
if (-not $reinstallText.Contains('StrCpy $ChooseHowToInstallText "$(chooseHowToInstall)"')) {
    throw 'The chooseHowToInstall line was removed or altered.'
}

$outBytes = $utf8NoBom.GetBytes($reinstallText)
if ($hasBom) {
    $outBytes = [byte[]](0xEF, 0xBB, 0xBF) + $outBytes
}
[System.IO.File]::WriteAllBytes($reinstallNsh, $outBytes)

Push-Location $nsisRoot
$previousErrorActionPreference = $ErrorActionPreference
try {
    $ErrorActionPreference = 'Continue'
    $makensisOutput = @(& $makensis /V2 '/INPUTCHARSET' 'UTF8' $patchedPath 2>&1)
    $makensisExitCode = $LASTEXITCODE

    foreach ($line in $makensisOutput) {
        Write-Host ([string]$line)
    }

    if ($makensisExitCode -ne 0) {
        throw "makensis failed (exit code $makensisExitCode)."
    }

    $fatalPatterns = @(
        'is not set in language table',
        'is missing, using fallback',
        'warning 6040'
    )
    $offendingLines = @()
    foreach ($line in $makensisOutput) {
        $text = [string]$line
        foreach ($pattern in $fatalPatterns) {
            if ($text -like "*$pattern*") {
                $offendingLines += $text
                break
            }
        }
    }
    if ($offendingLines.Count -gt 0) {
        throw ("makensis reported localization problems:`r`n" + ($offendingLines -join "`r`n"))
    }
}
finally {
    $ErrorActionPreference = $previousErrorActionPreference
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
