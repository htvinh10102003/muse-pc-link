; Muse PC Link — bộ cài Inno Setup, cài theo người dùng (không cần quyền admin).
; Build: ISCC.exe installer\MusePCLink.iss /DAppVersion=1.3.0
; Nguồn file: dist\package (workflow đóng gói trước khi gọi ISCC).

#ifndef AppVersion
  #define AppVersion "1.3.0"
#endif

#define AppName "Muse PC Link"
#define AppPublisher "Vinh Studio"
#define AppExeName "MusePCLink.exe"

[Setup]
; Cập nhật trong app chạy installer im lặng: đóng bản đang chạy nếu cần, không khởi động lại máy.
CloseApplications=yes
RestartApplications=no
AppId={{8F3A2C41-6B7D-4E2A-9C15-2D4E6F8A1B30}
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher={#AppPublisher}
AppPublisherURL=https://github.com/htvinh10102003/muse-pc-link
AppSupportURL=https://github.com/htvinh10102003/muse-pc-link/issues
DefaultDirName={localappdata}\Programs\MusePCLink
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
OutputDir=..\dist
OutputBaseFilename=MusePCLink-Setup-{#AppVersion}
SetupIconFile=..\assets\app.ico
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
UninstallDisplayIcon={app}\{#AppExeName}
LicenseFile=..\LICENSE

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Tạo lối tắt trên màn hình nền"; GroupDescription: "Lối tắt:"; Flags: unchecked

[Files]
Source: "..\dist\package\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\{#AppName}"; Filename: "{app}\{#AppExeName}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#AppExeName}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#AppExeName}"; Description: "Mở {#AppName} ngay"; Flags: nowait postinstall skipifsilent
; Cập nhật im lặng trong app (/VERYSILENT): tự mở lại app sau khi cài xong.
Filename: "{app}\{#AppExeName}"; Flags: nowait; Check: WizardSilent
