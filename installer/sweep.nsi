; Installeur graphique Windows pour sweep (NSIS 3+)
; Compile avec : makensis -DSWEEP_EXE=../target/.../sweep.exe -DVERSION=0.1.0 -DOUT_FILE=../dist/sweep-0.1.0-setup.exe installer/sweep.nsi

Unicode True

!ifndef VERSION
  !define VERSION "0.1.0"
!endif

!ifndef SWEEP_EXE
  !define SWEEP_EXE "../target/x86_64-pc-windows-gnu/release/sweep.exe"
!endif

!ifndef OUT_FILE
  !define OUT_FILE "../dist/sweep-${VERSION}-setup.exe"
!endif

!ifndef LICENSE_FILE
  !define LICENSE_FILE "../LICENSE"
!endif

!ifndef README_FILE
  !define README_FILE "../README.md"
!endif

!define APP_NAME "sweep"
!define APP_PUBLISHER "sweep_dev"
!define APP_URL "https://github.com/nerox2013/sweep"
!define UNINST_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APP_NAME}"

!include "MUI2.nsh"
!include "FileFunc.nsh"

Name "${APP_NAME} ${VERSION}"
OutFile "${OUT_FILE}"
InstallDir "$LOCALAPPDATA\Programs\${APP_NAME}"
InstallDirRegKey HKCU "${UNINST_KEY}" "InstallLocation"
RequestExecutionLevel user
SetCompressor /SOLID lzma

; Métadonnées de version Windows (clic droit -> Propriétés)
VIProductVersion "${VERSION}.0"
VIAddVersionKey "ProductName" "${APP_NAME}"
VIAddVersionKey "CompanyName" "${APP_PUBLISHER}"
VIAddVersionKey "FileDescription" "Installeur de sweep — Nettoyeur Windows en Rust"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "ProductVersion" "${VERSION}"
VIAddVersionKey "LegalCopyright" "MIT License - ${APP_PUBLISHER}"

; Interface Modern UI 2
!define MUI_ABORTWARNING
!define MUI_FINISHPAGE_RUN "$INSTDIR\sweep.exe"
!define MUI_FINISHPAGE_RUN_TEXT "Lancer sweep maintenant (menu interactif)"
!define MUI_FINISHPAGE_RUN_NOTCHECKED

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_LICENSE "${LICENSE_FILE}"
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "French"
!insertmacro MUI_LANGUAGE "English"

; -------------------------------------------------------------------
; Sections d'installation
; -------------------------------------------------------------------

Section "sweep (exécutable principal)" SecCore
  SectionIn RO

  SetOutPath "$INSTDIR"
  File "${SWEEP_EXE}"
  File "${LICENSE_FILE}"
  File "${README_FILE}"

  WriteUninstaller "$INSTDIR\Uninstall.exe"

  ; Calcul de la taille installée pour Applications & Fonctionnalités
  ${GetSize} "$INSTDIR" "/S=0K" $0 $1 $2
  IntFmt $0 "0x%08X" $0

  ; Enregistrement dans Paramètres -> Applications installées (par utilisateur)
  WriteRegStr HKCU "${UNINST_KEY}" "DisplayName" "${APP_NAME} — Nettoyeur Windows"
  WriteRegStr HKCU "${UNINST_KEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKCU "${UNINST_KEY}" "Publisher" "${APP_PUBLISHER}"
  WriteRegStr HKCU "${UNINST_KEY}" "URLInfoAbout" "${APP_URL}"
  WriteRegStr HKCU "${UNINST_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${UNINST_KEY}" "DisplayIcon" "$INSTDIR\sweep.exe"
  WriteRegStr HKCU "${UNINST_KEY}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegStr HKCU "${UNINST_KEY}" "QuietUninstallString" '"$INSTDIR\Uninstall.exe" /S'
  WriteRegDWORD HKCU "${UNINST_KEY}" "NoModify" 1
  WriteRegDWORD HKCU "${UNINST_KEY}" "NoRepair" 1
  WriteRegDWORD HKCU "${UNINST_KEY}" "EstimatedSize" "$0"
SectionEnd

Section "Ajouter sweep au PATH Windows (recommandé)" SecPath
  DetailPrint "Ajout de $INSTDIR au PATH utilisateur..."
  System::Call 'Kernel32::SetEnvironmentVariable(t "SWEEP_INSTDIR", t "$INSTDIR")'
  nsExec::ExecToLog 'powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$$d=$$env:SWEEP_INSTDIR; $$p=[Environment]::GetEnvironmentVariable(\"Path\",\"User\"); $$a=@(); if($$p){$$a=$$p -split \";\" | Where-Object {$$_ -and $$_.Trim() -ne \"\"}}; if(-not ($$a -contains $$d)){[Environment]::SetEnvironmentVariable(\"Path\",(($$a+$$d) -join \";\"),\"User\")}"'
  Pop $0
SectionEnd

Section "Raccourcis dans le menu Démarrer" SecStartMenu
  CreateDirectory "$SMPROGRAMS\${APP_NAME}"
  CreateShortcut "$SMPROGRAMS\${APP_NAME}\sweep.lnk" "$INSTDIR\sweep.exe" "" "$INSTDIR\sweep.exe" 0
  CreateShortcut "$SMPROGRAMS\${APP_NAME}\Désinstaller sweep.lnk" "$INSTDIR\Uninstall.exe"
SectionEnd

Section /o "Raccourci sur le Bureau" SecDesktop
  CreateShortcut "$DESKTOP\sweep.lnk" "$INSTDIR\sweep.exe" "" "$INSTDIR\sweep.exe" 0
SectionEnd

; Descriptions des composants
LangString DESC_SecCore ${LANG_FRENCH} "Installe sweep.exe et son désinstalleur dans votre dossier utilisateur."
LangString DESC_SecPath ${LANG_FRENCH} "Permet de taper simplement `sweep` depuis n'importe quel terminal PowerShell ou CMD."
LangString DESC_SecStartMenu ${LANG_FRENCH} "Crée un raccourci sweep dans le menu Démarrer."
LangString DESC_SecDesktop ${LANG_FRENCH} "Crée un raccourci sweep directement sur le Bureau."

LangString DESC_SecCore ${LANG_ENGLISH} "Installs sweep.exe and its uninstaller in your user folder."
LangString DESC_SecPath ${LANG_ENGLISH} "Allows running `sweep` directly from any PowerShell or CMD terminal."
LangString DESC_SecStartMenu ${LANG_ENGLISH} "Creates a Start Menu shortcut for sweep."
LangString DESC_SecDesktop ${LANG_ENGLISH} "Creates a Desktop shortcut for sweep."

!insertmacro MUI_FUNCTION_DESCRIPTION_BEGIN
  !insertmacro MUI_DESCRIPTION_TEXT ${SecCore} $(DESC_SecCore)
  !insertmacro MUI_DESCRIPTION_TEXT ${SecPath} $(DESC_SecPath)
  !insertmacro MUI_DESCRIPTION_TEXT ${SecStartMenu} $(DESC_SecStartMenu)
  !insertmacro MUI_DESCRIPTION_TEXT ${SecDesktop} $(DESC_SecDesktop)
!insertmacro MUI_FUNCTION_DESCRIPTION_END

; -------------------------------------------------------------------
; Désinstallation propre
; -------------------------------------------------------------------

Section "Uninstall"
  DetailPrint "Retrait de $INSTDIR du PATH utilisateur..."
  System::Call 'Kernel32::SetEnvironmentVariable(t "SWEEP_INSTDIR", t "$INSTDIR")'
  nsExec::ExecToLog 'powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$$d=$$env:SWEEP_INSTDIR; $$p=[Environment]::GetEnvironmentVariable(\"Path\",\"User\"); if($$p){$$a=$$p -split \";\" | Where-Object {$$_ -and $$_.Trim() -ne \"\" -and ($$_ -ne $$d)}; [Environment]::SetEnvironmentVariable(\"Path\",($$a -join \";\"),\"User\")}"'
  Pop $0

  Delete "$DESKTOP\sweep.lnk"
  Delete "$SMPROGRAMS\${APP_NAME}\sweep.lnk"
  Delete "$SMPROGRAMS\${APP_NAME}\Désinstaller sweep.lnk"
  RMDir "$SMPROGRAMS\${APP_NAME}"

  Delete "$INSTDIR\sweep.exe"
  Delete "$INSTDIR\LICENSE"
  Delete "$INSTDIR\README.md"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"

  DeleteRegKey HKCU "${UNINST_KEY}"
SectionEnd
