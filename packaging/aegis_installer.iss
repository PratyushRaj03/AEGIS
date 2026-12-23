; Inno Setup 6 installer script for AEGIS - Autonomous Cyber Threat Investigation System
; Built cleanly for per-user Windows installation without admin elevation and
; preserving user data under %LOCALAPPDATA%\AEGIS on upgrades and uninstalls.

#ifndef MyAppVersion
  #define MyAppVersion "0.10.0"
#endif
#ifndef SourceDistDir
  #define SourceDistDir "..\dist\staging_v0.10.0\AEGIS"
#endif
#ifndef OutInstallerDir
  #define OutInstallerDir "..\dist\staging_v0.10.0\installer"
#endif

#define MyAppName "AEGIS"
#define MyAppPublisher "AEGIS Security"
#define MyAppURL "https://github.com/PratyushRaj03/AEGIS"
#define MyAppExeName "AEGIS.exe"

[Setup]
AppId={{8E3C69D9-42F1-4D25-9B7A-10B9D67A2026}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}
AppUpdatesURL={#MyAppURL}
VersionInfoVersion={#MyAppVersion}.0
VersionInfoProductVersion={#MyAppVersion}
VersionInfoCompany={#MyAppPublisher}
VersionInfoDescription=AEGIS — Autonomous Cyber Threat Investigation System
DefaultDirName={localappdata}\Programs\{#MyAppName}
DefaultGroupName={#MyAppName}
AllowNoIcons=yes
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
OutputDir={#OutInstallerDir}
OutputBaseFilename=AEGIS_Setup_{#MyAppVersion}
SetupIconFile=..\assets\icons\aegis.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
UninstallDisplayName={#MyAppName} {#MyAppVersion}
Compression=lzma2/normal
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
CloseApplications=yes
RestartApplications=no

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"

[Files]
Source: "{#SourceDistDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\{#MyAppExeName}"
Name: "{group}\{#MyAppName} (Diagnostic Mode)"; Filename: "{app}\{#MyAppExeName}"; Parameters: "--diagnostic"; IconFilename: "{app}\{#MyAppExeName}"
Name: "{group}\{cm:UninstallProgram,{#MyAppName}}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent
