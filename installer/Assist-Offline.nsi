Unicode true
!include "MUI2.nsh"
!include "LogicLib.nsh"
!include "x64.nsh"
!define KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\AEGISAssistM67"
!define MENU "$SMPROGRAMS\AEGIS Assist M67"
!define DEST "$LOCALAPPDATA\Programs\AEGIS-Assist-M67"
Name "AEGIS Assist M67"
OutFile "${OUTPUT_EXE}"
InstallDir "${DEST}"
RequestExecutionLevel user
CRCCheck force
SetCompressor /SOLID lzma
SetOverwrite off
VIProductVersion "3.6.0.67"
VIFileVersion "3.6.0.67"
VIAddVersionKey /LANG=1033 "ProductName" "AEGIS Assist"
VIAddVersionKey /LANG=1033 "CompanyName" "The Palace Tech"
VIAddVersionKey /LANG=1033 "LegalCopyright" "Copyright (C) 2026 The Palace Tech. All rights reserved."
VIAddVersionKey /LANG=1033 "FileDescription" "AEGIS Assist M67 attended evaluation"
VIAddVersionKey /LANG=1033 "FileVersion" "3.6.0.67"
VIAddVersionKey /LANG=1033 "ProductVersion" "3.6.0.67"
!define MUI_ICON "..\crates\aegis-ui\assets\aegis.ico"
!define MUI_UNICON "..\crates\aegis-ui\assets\aegis.ico"
!define MUI_WELCOMEPAGE_TITLE "Set up AEGIS Assist"
!define MUI_WELCOMEPAGE_TEXT "This unsigned evaluation installs the attended support workspace for your Windows account. Use an isolated test system.$\r$\n$\r$\nThe local hub starts only when you run it. Setup does not add a service, change firewall settings or enroll a device."
!define MUI_FINISHPAGE_TEXT "Choose AEGIS Assist M67 in Start and open Local practice. Keep the console open while using the browser.$\r$\n$\r$\nChoose Desktop host to test an attended desktop session on this PC."
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"
Function .onInit
  SetShellVarContext current
  StrCpy $INSTDIR "${DEST}"
  ${IfNot} ${RunningX64}
    MessageBox MB_ICONSTOP "Windows x64 is required." /SD IDOK
    Abort
  ${EndIf}
  IfFileExists "$INSTDIR\*.*" occupied
  ReadRegStr $0 HKCU "${KEY}" "InstallLocation"
  StrCmp $0 "" available
  occupied:
    MessageBox MB_ICONSTOP "Uninstall the previous M67 evaluation and preserve your files before installing again." /SD IDOK
    Abort
  available:
FunctionEnd
Section
  ClearErrors
  SetOutPath "$INSTDIR"
  IfErrors failed
  WriteUninstaller "$INSTDIR\Uninstall.exe"
  IfErrors failed
  File /r "${STAGE}\*"
  IfErrors failed
  SetOutPath "$INSTDIR"
  CreateDirectory "${MENU}"
  CreateShortcut "${MENU}\Local practice.lnk" "$INSTDIR\runtime\python.exe" '-I -B -S "$INSTDIR\offline.py" practice' "$INSTDIR\aegis.ico"
  CreateShortcut "${MENU}\Desktop host.lnk" "$INSTDIR\runtime\python.exe" '-I -B -S "$INSTDIR\offline.py" host' "$INSTDIR\aegis.ico"
  CreateShortcut "${MENU}\Uninstall.lnk" "$INSTDIR\Uninstall.exe"
  WriteRegStr HKCU "${KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${KEY}" "DisplayName" "AEGIS Assist M67 (attended evaluation)"
  WriteRegStr HKCU "${KEY}" "DisplayIcon" "$INSTDIR\aegis.ico"
  WriteRegStr HKCU "${KEY}" "DisplayVersion" "3.6.0.67"
  WriteRegStr HKCU "${KEY}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  IfErrors failed done
  failed:
    SetErrorLevel 2
    MessageBox MB_ICONSTOP "Installation incomplete. Close Assist and run the uninstaller in the installation directory before retrying." /SD IDOK
    Abort
  done:
SectionEnd
Section "Uninstall"
  SetShellVarContext current
  StrCmp $INSTDIR "${DEST}" tracked
  SetErrorLevel 2
  Abort
  tracked:
  ClearErrors
  !include "${REMOVE_INCLUDE}"
  IfFileExists "$INSTDIR\runtime\python.exe" busy
  Delete "${MENU}\Local practice.lnk"
  Delete "${MENU}\Desktop host.lnk"
  Delete "${MENU}\Uninstall.lnk"
  RMDir "${MENU}"
  DeleteRegKey HKCU "${KEY}"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"
  Goto done
  busy:
    SetErrorLevel 2
    MessageBox MB_ICONSTOP "Close the local hub and desktop host, then retry." /SD IDOK
    Abort
  done:
SectionEnd
