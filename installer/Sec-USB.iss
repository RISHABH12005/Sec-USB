#define MyAppName "Sec-USB"
#define MyAppVersion "1.2.0"
#define MyPublisher "Sec-USB"
#define MyExeName "Sec-USB.exe"

[Setup]
#ifdef IsolatedTest
AppId=SecureVaultDisposableTest
Uninstallable=no
CreateUninstallRegKey=no
UsePreviousAppDir=no
CloseApplications=no
#else
AppId={{A4DCA7B9-76B7-4A20-A7E2-4FBD7E9D1134}
#endif
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyPublisher}
DefaultDirName={localappdata}\Programs\SecureVault
DefaultGroupName={#MyAppName}
#ifdef IsolatedTest
OutputDir=..\build\phase3
OutputBaseFilename=Sec-USB-IsolatedTest
#else
OutputDir=output
OutputBaseFilename=Sec-USB-Setup
#endif
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
SetupIconFile=..\secusb\sec-usb.ico
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=lowest
UninstallDisplayIcon={app}\{#MyExeName}
SetupLogging=yes

[Files]
Source: "..\dist\{#MyExeName}"; DestDir: "{app}"; Flags: ignoreversion

#ifndef IsolatedTest
[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyExeName}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyExeName}"; Tasks: desktopicon

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional shortcuts:"; Flags: unchecked

[Run]
Filename: "{app}\{#MyExeName}"; Description: "Launch {#MyAppName}"; Flags: postinstall nowait skipifsilent
#endif
