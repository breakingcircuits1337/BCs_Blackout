[Setup]
AppName=BC's Blackout
AppVersion=1.0.0
AppPublisher=Breaking Circuits
SetupIconFile=blackout.ico
AppId=PersonalPrivacyDefense
DefaultDirName={localappdata}\Programs\PrivacyDefense
DefaultGroupName=BC's Blackout
PrivilegesRequired=lowest
OutputDir=..\release
OutputBaseFilename=blackout-1.0.0-windows-setup
Compression=lzma2
SolidCompression=yes
UninstallDisplayIcon={app}\Blackout.exe
DisableProgramGroupPage=yes

[Files]
Source: "..\dist\Blackout\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[InstallDelete]
Type: files; Name: "{app}\PrivacyDefense.exe"

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; Flags: unchecked

[Icons]
Name: "{group}\BC's Blackout"; Filename: "{app}\Blackout.exe"
Name: "{userdesktop}\BC's Blackout"; Filename: "{app}\Blackout.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\Blackout.exe"; Description: "Launch BC's Blackout"; Flags: nowait postinstall skipifsilent
