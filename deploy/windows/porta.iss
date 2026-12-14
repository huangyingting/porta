; Inno Setup installer definition for Porta Windows Desktop + PortaClient Service.
; Build with: iscc /DAppVersion=0.1.82 /DSourceDir=path\to\staged\bundle deploy\windows\porta.iss

#ifndef AppVersion
  #define AppVersion "0.1.82"
#endif
#ifndef SourceDir
  #define SourceDir "..\..\dist\windows-amd64"
#endif

[Setup]
AppId={{7E8E19C4-4F0F-4B46-A71A-96F17A7C5042}
AppName=Porta
AppVersion={#AppVersion}
AppPublisher=Porta
DefaultDirName={autopf}\Porta
DefaultGroupName=Porta
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
OutputBaseFilename=porta-setup-windows-amd64-{#AppVersion}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern

[Tasks]
Name: "desktopicon"; Description: "Create a &desktop shortcut"; GroupDescription: "Additional shortcuts:"
Name: "installservice"; Description: "Install privileged Porta VPN Windows Service (allows running Porta without UAC prompts)"; GroupDescription: "Background service:"; Flags: checkedonce

[Files]
Source: "{#SourceDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\..\scripts\install-windows-service.ps1"; DestDir: "{app}\scripts"; Flags: ignoreversion

[Icons]
Name: "{group}\Porta"; Filename: "{app}\porta.exe"
Name: "{autodesktop}\Porta"; Filename: "{app}\porta.exe"; Tasks: desktopicon

[Registry]
Root: HKLM; Subkey: "Software\Classes\porta"; ValueType: string; ValueName: ""; ValueData: "URL:Porta Profile"; Flags: uninsdeletekey
Root: HKLM; Subkey: "Software\Classes\porta"; ValueType: string; ValueName: "URL Protocol"; ValueData: ""
Root: HKLM; Subkey: "Software\Classes\porta\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\porta.exe"" ""%1"""

[Run]
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\scripts\install-windows-service.ps1"" -InstallDir ""{app}"""; Tasks: installservice; Flags: runhidden waituntilterminated
Filename: "{app}\porta.exe"; Description: "Launch Porta"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\scripts\install-windows-service.ps1"" -Uninstall"; RunOnceId: "RemovePortaService"; Flags: runhidden waituntilterminated
