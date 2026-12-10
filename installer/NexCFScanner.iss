#define MyAppName "NexCFScanner"
#define MyAppVersion "0.2.0"
#define MyAppPublisher "NexorLab"
#define MyAppURL "https://github.com/NexorLab/NexCFScanner"
#define MyAppExeName "NexCFScanner.exe"

[Setup]
AppId={{6CEB6D7A-2E70-4F62-AF9D-3D92B771C0A4}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}/issues
AppUpdatesURL={#MyAppURL}/releases

DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes

PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible

OutputDir=..\release
OutputBaseFilename=NexCFScanner-Setup-{#MyAppVersion}-x64

Compression=lzma2
SolidCompression=yes
WizardStyle=modern

UninstallDisplayIcon={app}\{#MyAppExeName}

VersionInfoCompany={#MyAppPublisher}
VersionInfoDescription=Free and open-source Cloudflare IP scanner
VersionInfoProductName={#MyAppName}
VersionInfoProductVersion={#MyAppVersion}
VersionInfoVersion=0.2.0.0

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional shortcuts:"; Flags: unchecked

[Files]
Source: "..\release\NexCFScanner.exe"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\NexCFScanner"; Filename: "{app}\NexCFScanner.exe"; WorkingDir: "{app}"; Flags: runminimized
Name: "{autodesktop}\NexCFScanner"; Filename: "{app}\NexCFScanner.exe"; WorkingDir: "{app}"; Tasks: desktopicon; Flags: runminimized

[Run]
Filename: "{app}\NexCFScanner.exe"; Description: "Launch NexCFScanner"; Flags: postinstall nowait skipifsilent runminimized

; GeoIP data is stored in LocalAppData and is intentionally preserved on uninstall.
