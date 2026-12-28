; AEGIS 3.6.0 ENGINEERING INSTALLER - NSIS ONLY.
; No production remote desktop capability is advertised or installed.
; Deliberately NO in-place upgrade, NO network downloads, NO MSI, NO WiX.
Unicode true
!include "MUI2.nsh"
!include "LogicLib.nsh"
!include "x64.nsh"
!include "FileFunc.nsh"
!ifndef BUILD_DIR
  !error "BUILD_DIR is required"
!endif
!ifndef OUTPUT_EXE
  !error "OUTPUT_EXE is required"
!endif
!ifdef AEGIS_FULL
  !define PRODUCT_EDITION "Full"
  !define PRODUCT_NAME "AEGIS Full"
  !define MAIN_EXE "aegis-remote.exe"
!else
  !ifdef AEGIS_HOST
    !define PRODUCT_EDITION "Host"
    !define PRODUCT_NAME "AEGIS Host"
    !define MAIN_EXE "aegis-host.exe"
  !else
    !error "Specify exactly one -DAEGIS_FULL or -DAEGIS_HOST. Quick Support is portable and not installed."
  !endif
!endif
!ifdef AEGIS_FULL
  !ifdef AEGIS_HOST
    !error "AEGIS Full and Host are mutually exclusive installer editions."
  !endif
!endif
Name "${PRODUCT_NAME} 3.6.0 M71 Engineering"
OutFile "${OUTPUT_EXE}"
InstallDir "$PROGRAMFILES64\AEGIS\${PRODUCT_EDITION}"
RequestExecutionLevel admin
SetCompressor /SOLID lzma
SetOverwrite off
ShowInstDetails show
ShowUninstDetails show
CRCCheck force
; AEGIS_M19_NSIS_LANG1033_RESOURCE_FIX_V2
; /WX is deliberately enabled by the build. All version strings MUST use
; the SAME language ID as the MUI_LANGUAGE English resource (1033).
; An unqualified VIAddVersionKey can create a distinct 0000-English block,
; resulting in warning 9100 even when LegalCopyright appears elsewhere.
VIProductVersion "3.6.0.72"
VIFileVersion "3.6.0.72"
VIAddVersionKey /LANG=1033 "ProductName" "${PRODUCT_NAME} Engineering"
VIAddVersionKey /LANG=1033 "ProductVersion" "3.6.0.72"
VIAddVersionKey /LANG=1033 "FileDescription" "AEGIS ${PRODUCT_EDITION} M71 remote support - engineering build"
VIAddVersionKey /LANG=1033 "CompanyName" "The Palace Tech"
VIAddVersionKey /LANG=1033 "FileVersion" "3.6.0.72"
VIAddVersionKey /LANG=1033 "LegalCopyright" "Copyright (C) 2026 The Palace Tech. All rights reserved."
VIAddVersionKey /LANG=1033 "InternalName" "AEGIS${PRODUCT_EDITION}EngineeringSetup"
VIAddVersionKey /LANG=1033 "OriginalFilename" "AEGIS${PRODUCT_EDITION}-3.6.0-Engineering-Setup.exe"
!define MUI_ICON "..\crates\aegis-ui\assets\aegis.ico"
!define MUI_UNICON "..\crates\aegis-ui\assets\aegis.ico"
!define MUI_WELCOMEPAGE_TITLE "Set up ${PRODUCT_NAME}"
!define MUI_WELCOMEPAGE_TEXT "Install ${PRODUCT_NAME} for remote support on this PC.$\r$\n$\r$\nFull and Host offer attended invitations. Personal access requires local configuration. Closing the window keeps AEGIS running. Use the tray menu to exit. Setup starts the app after installation and at sign-in for new profiles. Change startup under Settings > General. It does not open firewall ports.$\r$\n$\r$\nUse this unsigned engineering build only for authorized testing. Close any older version and uninstall it before continuing."
!ifdef AEGIS_FULL
!define MUI_FINISHPAGE_TEXT "Setup requests a launch through Windows Explorer. If Full does not appear, use the Start menu.$\r$\n$\r$\nUse Settings > Account for your Hub username and password. Choose Advanced for personal access."
!else
!define MUI_FINISHPAGE_TEXT "Setup requests a launch through Windows Explorer. If Host does not appear, use the Start menu.$\r$\n$\r$\nChoose Managed Hub and sign in with your account. Use Settings > Security to change automatic sharing."
!endif
!define MUI_ABORTWARNING
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_LICENSE "License.rtf"
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"

Var ScResult
Var ManagedConfig
Var PersonalFile
Var ViaHub

Function InstallFailure
    DetailPrint "INSTALL FAILED: $R9"
    SetErrorLevel 2
    MessageBox MB_OK|MB_ICONSTOP "$R9" /SD IDOK
    Abort
FunctionEnd
Function un.UninstallFailure
    DetailPrint "UNINSTALL FAILED: $R9"
    SetErrorLevel 2
    MessageBox MB_OK|MB_ICONSTOP "$R9" /SD IDOK
    Abort
FunctionEnd

Function RequireServiceAbsent
    ClearErrors
    ExecWait '"$SYSDIR\sc.exe" query AegisRemoteService' $0
    IfErrors serviceProbeError
    ${If} $0 != 1060
        StrCpy $R9 "Cannot establish that AegisRemoteService is absent (sc exit $0). Existing installations are never overwritten."
        Call InstallFailure
    ${EndIf}
    Return
serviceProbeError:
    StrCpy $R9 "Could not query the Windows Service Control Manager. Refusing unsafe installation."
    Call InstallFailure
FunctionEnd

Function .onInit
    StrCpy $ManagedConfig ""
    StrCpy $PersonalFile ""
    StrCpy $ViaHub ""
    ${GetParameters} $R1
    ${GetOptions} $R1 "/MANAGEDCFG=" $ManagedConfig
    ${GetOptions} $R1 "/PERSONALFILE=" $PersonalFile
    ${GetOptions} $R1 "/HUBPASSWORD=" $ViaHub
    ${If} $ViaHub != ""
      ${If} $ViaHub != "1"
      ${OrIf} $PersonalFile == ""
        StrCpy $R9 "Use /HUBPASSWORD=1 only with a user-protected /PERSONALFILE= path."
        Call InstallFailure
      ${EndIf}
      StrCpy $ViaHub "--hub-password"
    ${EndIf}
    ClearErrors
    !ifdef AEGIS_FULL
      ${If} $ManagedConfig != ""
        StrCpy $R9 "Full managed enrollment is per-user. Run Register-AEGISManagedFull.ps1 in the user's profile."
        Call InstallFailure
      ${EndIf}
    !endif
    ${IfNot} ${RunningX64}
        StrCpy $R9 "64-bit Windows is required."
        Call InstallFailure
    ${EndIf}
    ; Never install a Windows service in a caller-selected, user-writable folder.
    StrCpy $INSTDIR "$PROGRAMFILES64\AEGIS\${PRODUCT_EDITION}"
    SetRegView 64
    SetShellVarContext all
    ReadRegStr $0 HKLM "Software\AEGISRemote" "InstallDir"
    ${If} $0 != ""
        StrCpy $R9 "An AEGIS installation already exists at $0. Full and Host cannot share a service or overwrite legacy installations."
        Call InstallFailure
    ${EndIf}
    ReadRegStr $0 HKLM "Software\AEGISRemote" "ActiveEdition"
    ${If} $0 != ""
        StrCpy $R9 "AEGIS $0 is already registered. Uninstall the existing engineering edition on a disposable test VM first."
        Call InstallFailure
    ${EndIf}
    Call RequireServiceAbsent
FunctionEnd

; Wait until SCM no longer knows this service. Prevents deletion of files
; that are still in use or a service marked for deletion.
Function WaitServiceGone
    StrCpy $R8 0
    StrCpy $R7 0
waitLoop:
    Sleep 500
    ClearErrors
    ExecWait '"$SYSDIR\sc.exe" query AegisRemoteService' $R6
    IfErrors waitDone
    ${If} $R6 == 1060
        StrCpy $R8 1
        Return
    ${EndIf}
    IntOp $R7 $R7 + 1
    ${If} $R7 < 40
        Goto waitLoop
    ${EndIf}
waitDone:
FunctionEnd
Function un.WaitServiceGone
    StrCpy $R8 0
    StrCpy $R7 0
unWaitLoop:
    Sleep 500
    ClearErrors
    ExecWait '"$SYSDIR\sc.exe" query AegisRemoteService' $R6
    IfErrors unWaitDone
    ${If} $R6 == 1060
        StrCpy $R8 1
        Return
    ${EndIf}
    IntOp $R7 $R7 + 1
    ${If} $R7 < 40
        Goto unWaitLoop
    ${EndIf}
unWaitDone:
FunctionEnd

Function RemoveOwnedPayload
    ClearErrors
    Delete "$INSTDIR\aegis-service.exe"
    !ifdef AEGIS_HOST
      Delete "$INSTDIR\Install-AEGISManagedHost.ps1"
    !endif
    Delete "$INSTDIR\aegis-tray.exe"
    Delete "$INSTDIR\${MAIN_EXE}"
    IfErrors cleanupIncomplete
    Delete "$INSTDIR\Uninstall-AEGIS.exe"
    IfErrors cleanupIncomplete
    Delete "$SMPROGRAMS\${PRODUCT_NAME}\${PRODUCT_NAME}.lnk"
    Delete "$SMPROGRAMS\${PRODUCT_NAME}\Uninstall ${PRODUCT_NAME}.lnk"
    RMDir "$SMPROGRAMS\${PRODUCT_NAME}"
    DeleteRegValue HKLM "Software\Microsoft\Windows\CurrentVersion\Run" "AEGISRemoteTray"
    DeleteRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\AEGIS${PRODUCT_EDITION}Engineering"
    DeleteRegKey HKLM "Software\AEGISRemote"
    RMDir "$INSTDIR"
    StrCpy $R8 1
    Return
cleanupIncomplete:
    StrCpy $R8 0
FunctionEnd

Function RollbackOwnedService
    ExecWait '"$SYSDIR\sc.exe" stop AegisRemoteService' $ScResult
    ClearErrors
    ExecWait '"$SYSDIR\sc.exe" delete AegisRemoteService' $ScResult
    IfErrors cannotRollbackService
    ${If} $ScResult != 0
        ${If} $ScResult != 1060
            ${If} $ScResult != 1072
                Goto cannotRollbackService
            ${EndIf}
        ${EndIf}
    ${EndIf}
    Call WaitServiceGone
    ${If} $R8 != 1
        Goto cannotRollbackService
    ${EndIf}
    Call RemoveOwnedPayload
    Return
cannotRollbackService:
    ; Preserve the registry ownership marker and uninstaller if SCM cleanup
    ; is blocked. Never delete a possibly-running service executable.
    StrCpy $R8 0
FunctionEnd

Section "${PRODUCT_NAME} engineering edition" SecCore
    SectionIn RO
    SetRegView 64
    SetShellVarContext all
    ; The UI may have remained open after the .onInit check. Check again.
    Call RequireServiceAbsent
    ; Refuse ANY nonempty target folder, including foreign files and directories.
    IfFileExists "$INSTDIR\*.*" refuseDestination destinationClear
refuseDestination:
    StrCpy $R9 "Installation folder is not empty. Existing application or unrelated files will not be overwritten."
    Call InstallFailure
destinationClear:
    ClearErrors
    SetOutPath "$INSTDIR"
    IfErrors destinationFailed
    ; Ownership and uninstaller are created BEFORE service registration. If
    ; rollback fails, an administrator can recover without an orphaned service.
    ClearErrors
    WriteUninstaller "$INSTDIR\Uninstall-AEGIS.exe"
    IfErrors copyFailed
    ClearErrors
    WriteRegStr HKLM "Software\AEGISRemote" "InstallDir" "$INSTDIR"
    IfErrors copyFailed
    WriteRegStr HKLM "Software\AEGISRemote" "ActiveEdition" "${PRODUCT_EDITION}"
    IfErrors copyFailed
    ClearErrors
    File "${BUILD_DIR}\aegis-service.exe"
    File "${BUILD_DIR}\aegis-tray.exe"
    File "${BUILD_DIR}\${MAIN_EXE}"
    !ifdef AEGIS_HOST
        File "..\deploy\windows-managed\Install-AEGISManagedHost.ps1"
    !endif
    IfErrors copyFailed
    !ifdef AEGIS_HOST
      ${If} $ManagedConfig != ""
        DetailPrint "Staging tenant-managed Host registration with protected NTFS ACLs."
        ClearErrors
        ExecWait '"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -File "$INSTDIR\Install-AEGISManagedHost.ps1" -EnrollmentConfig "$ManagedConfig" -StageOnly' $ScResult
        IfErrors copyFailed
        ${If} $ScResult != 0
          StrCpy $R9 "Managed Host configuration or CA fingerprint validation failed. Refusing to start service."
          Call InstallFailure
        ${EndIf}
      ${EndIf}
    !endif
    DetailPrint "Registering status-only LocalService (not an unattended remote desktop broker)."
    ClearErrors
    ExecWait '"$SYSDIR\sc.exe" create AegisRemoteService binPath= $\"\$\"$INSTDIR\aegis-service.exe\$\"$\" start= auto obj= $\"NT AUTHORITY\LocalService$\" DisplayName= $\"AEGIS Remote Background Service$\"' $ScResult
    IfErrors createFailed
    ${If} $ScResult != 0
        Goto createFailed
    ${EndIf}
    ClearErrors
    ExecWait '"$SYSDIR\sc.exe" failure AegisRemoteService reset= 86400 actions= restart/15000/restart/15000/restart/15000' $ScResult
    IfErrors recoveryFailed
    ${If} $ScResult != 0
        Goto recoveryFailed
    ${EndIf}
    ClearErrors
    ExecWait '"$SYSDIR\sc.exe" start AegisRemoteService' $ScResult
    IfErrors startupFailed
    ${If} $ScResult != 0
        Goto startupFailed
    ${EndIf}
    DetailPrint "Waiting for Windows and AEGIS local diagnostics to report ready..."
    ClearErrors
    nsExec::ExecToLog /TIMEOUT=16000 '"$INSTDIR\aegis-service.exe" --verify-ready'
    Pop $ScResult
    IfErrors readinessFailed
    StrCmp $ScResult "0" readinessOk readinessFailed
readinessFailed:
    Call RollbackOwnedService
    StrCpy $R9 "AEGIS could not verify the local service on 127.0.0.1:34918. Check the service log and any existing port conflicts. Setup attempted rollback."
    Call InstallFailure
readinessOk:
    ClearErrors
    CreateDirectory "$SMPROGRAMS\${PRODUCT_NAME}"
    CreateShortcut "$SMPROGRAMS\${PRODUCT_NAME}\${PRODUCT_NAME}.lnk" "$INSTDIR\${MAIN_EXE}"
    CreateShortcut "$SMPROGRAMS\${PRODUCT_NAME}\Uninstall ${PRODUCT_NAME}.lnk" "$INSTDIR\Uninstall-AEGIS.exe"
    WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Run" "AEGISRemoteTray" '$\"$INSTDIR\aegis-tray.exe$\" --logon'
    WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\AEGIS${PRODUCT_EDITION}Engineering" "DisplayName" "${PRODUCT_NAME} 3.6.0 M71 Engineering"
    WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\AEGIS${PRODUCT_EDITION}Engineering" "DisplayVersion" "3.6.0.72"
    WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\AEGIS${PRODUCT_EDITION}Engineering" "DisplayIcon" '"$INSTDIR\${MAIN_EXE}",0'
    WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\AEGIS${PRODUCT_EDITION}Engineering" "Publisher" "The Palace Tech"
    WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\AEGIS${PRODUCT_EDITION}Engineering" "UninstallString" '$\"$INSTDIR\Uninstall-AEGIS.exe$\"'
    WriteRegDWORD HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\AEGIS${PRODUCT_EDITION}Engineering" "NoModify" 1
    WriteRegDWORD HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\AEGIS${PRODUCT_EDITION}Engineering" "NoRepair" 1
    IfErrors registrationFailed
    ${If} $PersonalFile != ""
        DetailPrint "Setting up personal access for the current Windows profile."
        ClearErrors
        ExecWait '"$INSTDIR\${MAIN_EXE}" --personal-file "$PersonalFile" $ViaHub' $ScResult
        IfErrors provisionFailed
        ${If} $ScResult != 0
            Goto provisionFailed
        ${EndIf}
    ${EndIf}
    Goto installDone
provisionFailed:
    StrCpy $R9 "The app was installed. Personal configuration failed. Check the existing profile, Windows user and setup file. Open Advanced to configure access."
    Call InstallFailure
destinationFailed:
    StrCpy $R9 "Cannot create the installation directory in Program Files."
    Call InstallFailure
registrationFailed:
    Call RollbackOwnedService
    StrCpy $R9 "Windows shortcut or uninstall registration failed. Check service and file cleanup before retrying."
    Call InstallFailure
copyFailed:
    Call RemoveOwnedPayload
    StrCpy $R9 "Could not copy the full AEGIS payload. Rollback attempted; inspect the destination if cleanup was incomplete."
    Call InstallFailure
createFailed:
    ; We did not create the service. NEVER delete a third-party service
    ; that might have appeared during a concurrent install.
    Call RemoveOwnedPayload
    StrCpy $R9 "Service registration failed (sc exit $ScResult). Existing services were not deleted."
    Call InstallFailure
recoveryFailed:
    Call RollbackOwnedService
    StrCpy $R9 "Service recovery configuration failed. Rollback attempted. If service removal was blocked, restart Windows then use Uninstall AEGIS."
    Call InstallFailure
startupFailed:
    Call RollbackOwnedService
    StrCpy $R9 "Service startup failed. Rollback attempted. If service removal was blocked, restart Windows then use Uninstall AEGIS."
    Call InstallFailure
installDone:
    ; Only request launch via the signed-in desktop shell. Never attach
    ; the GUI to the elevated installer or a deployment service session.
    System::Call 'user32::GetShellWindow() p.r0'
    ${If} $0 != 0
        ClearErrors
        Exec '"$WINDIR\explorer.exe" "$SMPROGRAMS\${PRODUCT_NAME}\${PRODUCT_NAME}.lnk"'
        IfErrors launchDeferred
        DetailPrint "Requested ${PRODUCT_NAME} launch in the signed-in Windows shell."
        Goto launchDone
    ${EndIf}
launchDeferred:
    DetailPrint "No interactive shell available. Startup will follow the Windows sign-in preferences."
launchDone:
SectionEnd

Function un.onInit
    SetRegView 64
    SetShellVarContext all
    ReadRegStr $0 HKLM "Software\AEGISRemote" "InstallDir"
    ${If} $0 == ""
        StrCpy $R9 "AEGIS ownership marker is absent. Refusing an untracked uninstall."
        Call un.UninstallFailure
    ${EndIf}
    ${If} $0 != $INSTDIR
        StrCpy $R9 "AEGIS ownership path differs from uninstaller path. Refusing unsafe cleanup."
        Call un.UninstallFailure
    ${EndIf}
    ReadRegStr $0 HKLM "Software\AEGISRemote" "ActiveEdition"
    ${If} $0 != "${PRODUCT_EDITION}"
        StrCpy $R9 "AEGIS edition ownership mismatch. Refusing uninstall of another product."
        Call un.UninstallFailure
    ${EndIf}
FunctionEnd

Section "Uninstall"
    SetRegView 64
    SetShellVarContext all
    ; The service must be gone before any binary can be removed.
    ExecWait '"$SYSDIR\sc.exe" stop AegisRemoteService' $0
    ClearErrors
    ExecWait '"$SYSDIR\sc.exe" delete AegisRemoteService' $ScResult
    IfErrors unDeleteFailed
    ${If} $ScResult != 0
        ${If} $ScResult != 1060
            ${If} $ScResult != 1072
                Goto unDeleteFailed
            ${EndIf}
        ${EndIf}
    ${EndIf}
    Call un.WaitServiceGone
    ${If} $R8 != 1
        Goto unDeleteFailed
    ${EndIf}
    ClearErrors
    Delete "$INSTDIR\aegis-service.exe"
    !ifdef AEGIS_HOST
      Delete "$INSTDIR\Install-AEGISManagedHost.ps1"
    !endif
    Delete "$INSTDIR\aegis-tray.exe"
    Delete "$INSTDIR\${MAIN_EXE}"
    IfErrors unFilesFailed
    ; Ensure required payload actually disappeared before deleting the owner.
    IfFileExists "$INSTDIR\aegis-service.exe" unFilesFailed
    IfFileExists "$INSTDIR\aegis-tray.exe" unFilesFailed
    IfFileExists "$INSTDIR\${MAIN_EXE}" unFilesFailed
    Delete "$SMPROGRAMS\${PRODUCT_NAME}\${PRODUCT_NAME}.lnk"
    Delete "$SMPROGRAMS\${PRODUCT_NAME}\Uninstall ${PRODUCT_NAME}.lnk"
    RMDir "$SMPROGRAMS\${PRODUCT_NAME}"
    DeleteRegValue HKLM "Software\Microsoft\Windows\CurrentVersion\Run" "AEGISRemoteTray"
    DeleteRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\AEGIS${PRODUCT_EDITION}Engineering"
    Delete "$INSTDIR\Uninstall-AEGIS.exe"
    IfFileExists "$INSTDIR\Uninstall-AEGIS.exe" unFilesFailed
    DeleteRegKey HKLM "Software\AEGISRemote"
    RMDir "$INSTDIR"
    Goto unDone
unDeleteFailed:
    StrCpy $R9 "Service could not be deleted within the bounded wait. Registry ownership and files have been preserved. Restart and retry uninstall."
    Call un.UninstallFailure
unFilesFailed:
    StrCpy $R9 "A running process or ACL prevented complete file removal. Ownership marker preserved. Stop AEGIS processes and retry."
    Call un.UninstallFailure
unDone:
SectionEnd
