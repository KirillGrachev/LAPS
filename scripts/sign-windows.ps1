param(
  [string]$Installer = "",
  [string]$Thumbprint = $env:CODE_SIGN_CERT_SHA1,
  [string]$TimestampUrl = "http://timestamp.digicert.com"
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
if (-not $Installer) {
  $bundle = Join-Path $root "src-tauri\target\release\bundle\nsis"
  $Installer = Get-ChildItem $bundle -Filter "KMAruda LAPS_*-setup.exe" -ErrorAction SilentlyContinue |
    Sort-Object LastWriteTime -Descending |
    Select-Object -First 1 -ExpandProperty FullName
}
if (-not (Test-Path $Installer)) {
  throw "Установщик не найден: $Installer"
}
if (-not $Thumbprint) {
  throw "Не задан отпечаток сертификата. Укажите CODE_SIGN_CERT_SHA1 или -Thumbprint."
}
$ThumbprintHex = $Thumbprint -replace "[^0-9a-fA-F]", ""
if ($ThumbprintHex.Length -ne 40 -or $ThumbprintHex -notmatch "^[0-9a-fA-F]{40}$") {
  throw "Неверный формат отпечатка: ожидается 40 hex-символов (SHA-1), получено: $Thumbprint"
}

$signtool = Get-Command signtool.exe -ErrorAction SilentlyContinue
if (-not $signtool) {
  throw "signtool.exe не найден. Установите Windows SDK."
}

& $signtool.Source sign /sha1 $ThumbprintHex /fd SHA256 /tr $TimestampUrl /td SHA256 $Installer
if ($LASTEXITCODE -ne 0) {
  throw "signtool завершился с кодом $LASTEXITCODE"
}
$signature = Get-AuthenticodeSignature -FilePath $Installer
if ($signature.Status -ne "Valid") {
  throw "Файл не подписан корректно: статус подписи $Installer — $($signature.Status)"
}
Write-Host "Подписано: $Installer"
