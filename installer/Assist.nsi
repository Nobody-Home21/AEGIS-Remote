Unicode true
!include "MUI2.nsh"
!ifndef STAGE
!error "Use Build-Assist.ps1 with a tested x64 application."
!endif
Name "AEGIS Assist"
OutFile "${STAGE}\AEGIS-Assist-M67-Setup.exe"
InstallDir "$LOCALAPPDATA\Programs\AEGIS-Assist"
RequestExecutionLevel user
SetCompressor /SOLID lzma
VIProductVersion "3.6.0.67"
VIAddVersionKey /LANG=1033 "ProductName" "AEGIS Assist"
VIAddVersionKey /LANG=1033 "CompanyName" "The Palace Tech"
VIAddVersionKey /LANG=1033 "LegalCopyright" "Copyright (C) 2026 The Palace Tech. All rights reserved."
VIAddVersionKey /LANG=1033 "FileDescription" "AEGIS Assist attended evaluation setup"
VIAddVersionKey /LANG=1033 "FileVersion" "3.6.0.67"
VIAddVersionKey /LANG=1033 "ProductVersion" "3.6.0.67"
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"
Section
  SetShellVarContext current
  SetOutPath "$INSTDIR"
  File "${STAGE}\AEGIS-Assist.exe"
  WriteUninstaller "$INSTDIR\Uninstall.exe"
  CreateDirectory "$SMPROGRAMS\AEGIS Assist"
  CreateShortcut "$SMPROGRAMS\AEGIS Assist\Local practice.lnk" "$INSTDIR\AEGIS-Assist.exe" "practice"
  CreateShortcut "$SMPROGRAMS\AEGIS Assist\Desktop host (local).lnk" "$INSTDIR\AEGIS-Assist.exe" "host"
  CreateShortcut "$SMPROGRAMS\AEGIS Assist\Uninstall.lnk" "$INSTDIR\Uninstall.exe"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\AEGISAssist" "DisplayName" "AEGIS Assist M67 (evaluation)"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\AEGISAssist" "DisplayVersion" "3.6.0.67"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\AEGISAssist" "UninstallString" '"$INSTDIR\Uninstall.exe"'
SectionEnd
Section "Uninstall"
  SetShellVarContext current
  Delete "$SMPROGRAMS\AEGIS Assist\Local practice.lnk"
  Delete "$SMPROGRAMS\AEGIS Assist\Desktop host (local).lnk"
  Delete "$SMPROGRAMS\AEGIS Assist\Uninstall.lnk"
  RMDir "$SMPROGRAMS\AEGIS Assist"
  Delete "$INSTDIR\AEGIS-Assist.exe"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"
  DeleteRegKey HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\AEGISAssist"
SectionEnd
