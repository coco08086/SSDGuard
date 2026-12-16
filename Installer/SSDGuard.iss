; SSDGuard Inno Setup 6 Installer Script

#define MyAppName "SSDGuard"
#define MyAppDisplayName "SSDGuard — SSD 異常寫入即時守衛"
#define MyAppVersion "1.4.1"
#define MyAppPublisher "SSDGuard"
#define MyAppExeName "SSDGuard.exe"

[Setup]
AppId={{B4E7A91D-4C2E-4F8B-9A31-5D92E8A1C704}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
AllowNoIcons=yes
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
OutputDir=Output
OutputBaseFilename=SSDGuard-Setup-{#MyAppVersion}
SetupIconFile=..\Assets\SSDGuard.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
UninstallDisplayName={#MyAppDisplayName}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible

[Languages]
Name: "default"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "建立桌面捷徑 (Create a desktop shortcut)"; GroupDescription: "附加選項 (Additional tasks):"
Name: "autostart"; Description: "開機時自動背景常駐啟動 (Start minimized with Windows)"; GroupDescription: "附加選項 (Additional tasks):"; Flags: unchecked

[Files]
Source: "..\publish\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "LaunchAdmin.vbs"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Comment: "SSD 異常寫入即時監視與對策工具（一般模式）"
Name: "{group}\{#MyAppName} (管理員深度模式 - 抓檔案路徑)"; Filename: "{sys}\wscript.exe"; Parameters: """{app}\LaunchAdmin.vbs"""; IconFilename: "{app}\{#MyAppExeName}"; Comment: "以系統管理員啟動 Kernel ETW 深度追蹤模式"
Name: "{group}\解除安裝 {#MyAppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon; Comment: "SSD 異常寫入即時監視與對策工具"

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "SSDGuard"; ValueData: """{app}\{#MyAppExeName}"" --minimized"; Flags: uninsdeletevalue; Tasks: autostart

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "立即啟動 {#MyAppName}"; Flags: nowait postinstall skipifsilent
