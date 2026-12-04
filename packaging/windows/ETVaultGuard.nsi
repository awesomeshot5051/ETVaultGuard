; ETVaultGuard installer (NSIS).
;
; Built by Gradle (./gradlew BuildWindows), which passes everything that changes between builds:
;   -DPRODUCT_VERSION       for example 10.0
;   -DPRODUCT_VERSION_QUAD  for example 10.0.0.0 (the Windows file version)
;   -DSTAGE_DIR             the folder holding ETVaultGuard.exe and the runtime folder
;   -DOUT_FILE              where to write the installer
;   -DICON_FILE             the .ico used by the installer and uninstaller
;   -DLICENSE_FILE          the license text shown during setup

Unicode True

!include "MUI2.nsh"
!include "x64.nsh"

;--------------------------------
; Defines

!define PRODUCT_NAME "ETVaultGuard"
!ifndef PRODUCT_VERSION
  !error "PRODUCT_VERSION not defined. Build with ./gradlew BuildWindows."
!endif
!ifndef PRODUCT_VERSION_QUAD
  !error "PRODUCT_VERSION_QUAD not defined. Build with ./gradlew BuildWindows."
!endif
!ifndef STAGE_DIR
  !error "STAGE_DIR not defined. Build with ./gradlew BuildWindows."
!endif
!ifndef OUT_FILE
  !error "OUT_FILE not defined. Build with ./gradlew BuildWindows."
!endif
!ifndef ICON_FILE
  !error "ICON_FILE not defined. Build with ./gradlew BuildWindows."
!endif
!ifndef LICENSE_FILE
  !error "LICENSE_FILE not defined. Build with ./gradlew BuildWindows."
!endif
!define PRODUCT_PUBLISHER "EnglandTechnologies"
!define PRODUCT_WEB_SITE "https://englandtechnologies.net"
!define PRODUCT_EXE_NAME "ETVaultGuard.exe"
!define PRODUCT_UNINST_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\${PRODUCT_NAME}"
!define PRODUCT_GUID "{D8924AA3-4E22-4929-8151-D25897EA42F5}"

;--------------------------------
; General Settings

Name "${PRODUCT_NAME} ${PRODUCT_VERSION}"
OutFile "${OUT_FILE}"
InstallDir "$PROGRAMFILES64\EnglandTechnologies\${PRODUCT_NAME}"
InstallDirRegKey HKCU "Software\EnglandTechnologies\${PRODUCT_NAME}" "InstallDir"
RequestExecutionLevel admin
ShowInstDetails show
ShowUnInstDetails show

; Compression
SetCompressor /SOLID lzma

;--------------------------------
; Interface Settings

!define MUI_ABORTWARNING
!define MUI_ICON "${ICON_FILE}"
!define MUI_UNICON "${ICON_FILE}"

;--------------------------------
; Pages

!insertmacro MUI_PAGE_LICENSE "${LICENSE_FILE}"
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_INSTFILES

; Finish page
!define MUI_FINISHPAGE_RUN "$INSTDIR\${PRODUCT_EXE_NAME}"
!define MUI_FINISHPAGE_RUN_TEXT "Launch ${PRODUCT_NAME}"
!insertmacro MUI_PAGE_FINISH

; Uninstaller pages
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

;--------------------------------
; Languages

!insertmacro MUI_LANGUAGE "English"

;--------------------------------
; Version Information

VIProductVersion "${PRODUCT_VERSION_QUAD}"
VIAddVersionKey "ProductName" "${PRODUCT_NAME}"
VIAddVersionKey "CompanyName" "${PRODUCT_PUBLISHER}"
VIAddVersionKey "LegalCopyright" "(c) ${PRODUCT_PUBLISHER}"
VIAddVersionKey "FileDescription" "${PRODUCT_NAME} Setup"
VIAddVersionKey "FileVersion" "${PRODUCT_VERSION}"
VIAddVersionKey "ProductVersion" "${PRODUCT_VERSION}"

;--------------------------------
; Installer Sections

Section "${PRODUCT_NAME}" SecMain
    SectionIn RO  ; Read-only, always installed

    SetRegView 64

    SetOutPath "$INSTDIR"
    SetOverwrite on

    ; Everything in the stage folder: the exe and the bundled Java runtime.
    File /r "${STAGE_DIR}/*.*"

    ; Create shortcuts in Start Menu
    CreateDirectory "$SMPROGRAMS\${PRODUCT_NAME}"
    CreateShortCut "$SMPROGRAMS\${PRODUCT_NAME}\${PRODUCT_NAME}.lnk" "$INSTDIR\${PRODUCT_EXE_NAME}"

    ; Write registry keys for installation info
    WriteRegStr HKCU "Software\EnglandTechnologies\${PRODUCT_NAME}" "InstallDir" "$INSTDIR"
    WriteRegStr HKCU "Software\EnglandTechnologies\${PRODUCT_NAME}" "Version" "${PRODUCT_VERSION}"

    ; Write uninstall information
    WriteRegStr HKLM "${PRODUCT_UNINST_KEY}" "DisplayName" "${PRODUCT_NAME}"
    WriteRegStr HKLM "${PRODUCT_UNINST_KEY}" "DisplayVersion" "${PRODUCT_VERSION}"
    WriteRegStr HKLM "${PRODUCT_UNINST_KEY}" "Publisher" "${PRODUCT_PUBLISHER}"
    WriteRegStr HKLM "${PRODUCT_UNINST_KEY}" "URLInfoAbout" "${PRODUCT_WEB_SITE}"
    WriteRegStr HKLM "${PRODUCT_UNINST_KEY}" "DisplayIcon" "$INSTDIR\${PRODUCT_EXE_NAME}"
    WriteRegStr HKLM "${PRODUCT_UNINST_KEY}" "UninstallString" "$INSTDIR\Uninstall.exe"
    WriteRegDWORD HKLM "${PRODUCT_UNINST_KEY}" "NoModify" 1
    WriteRegDWORD HKLM "${PRODUCT_UNINST_KEY}" "NoRepair" 1

    ; Create uninstaller
    WriteUninstaller "$INSTDIR\Uninstall.exe"
SectionEnd

; Optional desktop shortcut section
Section /o "Desktop Shortcut" SecDesktop
    CreateShortCut "$DESKTOP\${PRODUCT_NAME}.lnk" "$INSTDIR\${PRODUCT_EXE_NAME}"
SectionEnd

;--------------------------------
; Section Descriptions

!insertmacro MUI_FUNCTION_DESCRIPTION_BEGIN
    !insertmacro MUI_DESCRIPTION_TEXT ${SecMain} "${PRODUCT_NAME} application files"
    !insertmacro MUI_DESCRIPTION_TEXT ${SecDesktop} "Create a desktop shortcut for ${PRODUCT_NAME}"
!insertmacro MUI_FUNCTION_DESCRIPTION_END

;--------------------------------
; Uninstaller Section

Section "Uninstall"
    ; Remove files and directories
    RMDir /r "$INSTDIR"

    ; Remove shortcuts
    Delete "$DESKTOP\${PRODUCT_NAME}.lnk"
    Delete "$SMPROGRAMS\${PRODUCT_NAME}\${PRODUCT_NAME}.lnk"
    RMDir "$SMPROGRAMS\${PRODUCT_NAME}"

    ; Remove registry keys
    DeleteRegKey HKCU "Software\EnglandTechnologies\${PRODUCT_NAME}"
    DeleteRegKey HKLM "${PRODUCT_UNINST_KEY}"

    ; Remove uninstaller
    Delete "$INSTDIR\Uninstall.exe"
SectionEnd
