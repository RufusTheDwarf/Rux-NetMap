; Installer of Rux-NetMap for Windows, made with Inno Setup 6.7 or later.
;
; scripts/package.py compiles this file and gives these names:
;   Version   2.0.0        Numbers   2.0.0.0
;   Source    the folder with both programs
;   Output    the folder of the result, and Name, its name without .exe
;   Sign      name of the signing tool, only when the programs are signed

#ifndef Version
  #error Start scripts\package.py, which gives the version and the folders.
#endif

[Setup]
; Never change this identifier: Windows would no longer recognise an installed version.
AppId={{7DCFBED4-354C-4E02-BF40-F8D7FE25A3F1}
AppName=Rux-NetMap
AppVersion={#Version}
AppVerName=Rux-NetMap {#Version}
AppPublisher=Onlyrutsuu
AppPublisherURL=https://github.com/RufusTheDwarf/Rux-NetMap
AppSupportURL=https://github.com/RufusTheDwarf/Rux-NetMap/issues
AppUpdatesURL=https://github.com/RufusTheDwarf/Rux-NetMap/releases
VersionInfoVersion={#Numbers}
VersionInfoProductTextVersion={#Version}
; For one user and in his own folder, so no administrator right is requested.
PrivilegesRequired=lowest
DefaultDirName={autopf}\Rux-NetMap
DisableProgramGroupPage=yes
; Qt needs Windows 10 version 1809 or later. Windows 11 on Arm runs x64 programs.
MinVersion=10.0.17763
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
WizardStyle=modern dynamic
SetupIconFile={#Source}\_internal\ruxnetmap\data\rux.ico
UninstallDisplayIcon={app}\Rux-NetMap.exe
UninstallDisplayName=Rux-NetMap
Compression=lzma2/max
SolidCompression=yes
OutputDir={#Output}
OutputBaseFilename={#Name}
#ifdef Sign
SignTool={#Sign}
SignedUninstaller=yes
#endif

[Languages]
Name: "en"; MessagesFile: "compiler:Default.isl"
Name: "fr"; MessagesFile: "compiler:Languages\French.isl"

[CustomMessages]
en.CommandLine=Rux-NetMap command line
fr.CommandLine=Rux-NetMap en ligne de commande

[Messages]
en.ConfirmUninstall=Remove %1 from this account?%n%nYour workspaces, reports and logs are kept in the folder RUX of your local application data.
fr.ConfirmUninstall=Supprimer %1 de ce compte ?%n%nVos espaces de travail, rapports et journaux sont conservés dans le dossier RUX de vos données d’application locales.

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; Flags: unchecked

[InstallDelete]
; The libraries of an older version must not stay next to the new ones.
Type: filesandordirs; Name: "{app}\_internal"
Type: filesandordirs; Name: "{app}\licenses"

[Files]
Source: "{#Source}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
; The identifier is the one that the interface gives to its windows, so that the taskbar groups them.
Name: "{autoprograms}\Rux-NetMap"; Filename: "{app}\Rux-NetMap.exe"; AppUserModelID: "Onlyrutsuu.RuxNetMap"
Name: "{autoprograms}\{cm:CommandLine}"; Filename: "{cmd}"; Parameters: "/k ruxnetmap.exe --help"; WorkingDir: "{app}"; IconFilename: "{app}\ruxnetmap.exe"
Name: "{autodesktop}\Rux-NetMap"; Filename: "{app}\Rux-NetMap.exe"; AppUserModelID: "Onlyrutsuu.RuxNetMap"; Tasks: desktopicon

[Run]
Filename: "{app}\Rux-NetMap.exe"; Description: "{cm:LaunchProgram,Rux-NetMap}"; Flags: nowait postinstall skipifsilent
