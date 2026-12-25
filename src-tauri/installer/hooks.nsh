/*
 * Tauri NSIS template hooks: close the running app before install and
 * uninstall. Otherwise the exe and cache files stay locked by the live
 * process, and reinstall fails with "file in use".
 *
 * First a graceful kill (WM_CLOSE): the app gets a chance to flush pending
 * operations (config write, audit log flush). Then a fallback hard kill if
 * the window did not close on its own. Both are safe when the app is not
 * running: a non-zero exit code is ignored.
 */

!macro NSIS_HOOK_PREINIT
  /*
   * Replaces the stock "Nullsoft Install System v3.11" footer line with our
   * branding: the installer page footer shows the product, not NSIS.
   */
  BrandingText "KMAruda LAPS · (c) КМАруда, 2026"
  /*
   * Company in the file's version info (the "Details" tab in file
   * properties). Does not affect the UAC "Publisher" field: that is taken
   * only from the signature.
   */
  VIAddVersionKey "CompanyName" "КМАруда"
  VIAddVersionKey "ProductName" "KMAruda LAPS"
  VIAddVersionKey "ProductVersion" "${VERSION}"
  VIAddVersionKey "FileDescription" "Чтение паролей LAPS из Active Directory для службы поддержки"
!macroend

!macro NSIS_HOOK_PREINSTALL
  nsExec::ExecToLog 'taskkill /T /IM "KMAruda LAPS.exe"'
  Pop $0
  nsExec::ExecToLog 'taskkill /T /IM "kmaruda-laps.exe"'
  Pop $0
  Sleep 1500
  nsExec::ExecToLog 'taskkill /T /F /IM "KMAruda LAPS.exe"'
  Pop $0
  nsExec::ExecToLog 'taskkill /T /F /IM "kmaruda-laps.exe"'
  Pop $0
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  nsExec::ExecToLog 'taskkill /T /IM "KMAruda LAPS.exe"'
  Pop $0
  nsExec::ExecToLog 'taskkill /T /IM "kmaruda-laps.exe"'
  Pop $0
  Sleep 1500
  nsExec::ExecToLog 'taskkill /T /F /IM "KMAruda LAPS.exe"'
  Pop $0
  nsExec::ExecToLog 'taskkill /T /F /IM "kmaruda-laps.exe"'
  Pop $0
!macroend
