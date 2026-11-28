[Setup]
AppName=Personal Privacy Defense
AppVersion=0.9.0-preview
AppId=PersonalPrivacyDefense
DefaultDirName={localappdata}\Programs\PrivacyDefense
DefaultGroupName=Personal Privacy Defense
PrivilegesRequired=lowest
OutputDir=..\release
OutputBaseFilename=privacy-defense-windows-setup
Compression=lzma2
SolidCompression=yes
UninstallDisplayIcon={app}\PrivacyDefense.exe
DisableProgramGroupPage=yes

[Files]
Source: "..\dist\PrivacyDefense\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; Flags: unchecked

[Icons]
Name: "{group}\Personal Privacy Defense"; Filename: "{app}\PrivacyDefense.exe"
Name: "{userdesktop}\Personal Privacy Defense"; Filename: "{app}\PrivacyDefense.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\PrivacyDefense.exe"; Description: "Launch Personal Privacy Defense"; Flags: nowait postinstall skipifsilent
