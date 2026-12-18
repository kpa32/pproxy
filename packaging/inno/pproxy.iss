; Inno Setup script for the PProxy Windows installer.
; Build via scripts/build-installer.ps1 (passes MyAppVersion and StageDir).

#ifndef MyAppVersion
  #define MyAppVersion "0.1.0"
#endif

#ifndef StageDir
  #define StageDir "..\..\dist\PProxy-" + MyAppVersion
#endif

#ifndef SetupIcon
  #define SetupIcon "..\..\crates\pproxy-app\assets\pproxy.ico"
#endif

#ifndef LangFile
  #define LangFile "ChineseSimplified.isl"
#endif

#define MyAppName "PProxy"
#define MyAppPublisher "PProxy contributors"
#define MyAppURL "https://github.com/kpa32/pproxy"

[Setup]
AppId={{F3D31E5A-4EB2-4C60-8D22-31AB3C5EABDE}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}/issues
AppUpdatesURL={#MyAppURL}/releases
DefaultDirName={localappdata}\Programs\PProxy
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
CloseApplications=yes
RestartApplications=no
OutputDir=..\..\dist
OutputBaseFilename=PProxy-{#MyAppVersion}-windows-x64-setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
UninstallDisplayName={#MyAppName}
UninstallDisplayIcon={app}\pproxy.exe
SetupIconFile="{#SetupIcon}"
VersionInfoVersion={#MyAppVersion}
VersionInfoProductName={#MyAppName}
VersionInfoCompany={#MyAppPublisher}
VersionInfoDescription={#MyAppName} Setup

[Languages]
Name: "chinesesimp"; MessagesFile: "{#LangFile}"
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "{#StageDir}\pproxy.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\pproxy_hook_x64.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\pproxy_hook_x86.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\pproxy-wow64.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\README.zh-CN.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\CHANGELOG.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\{#MyAppName}"; Filename: "{app}\pproxy.exe"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\pproxy.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\pproxy.exe"; Description: "{cm:LaunchProgram,{#MyAppName}}"; Flags: nowait postinstall skipifsilent
