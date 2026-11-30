; Paddock installer (Inno Setup 6). Build:
;   ISCC /DAppVersion=0.1.0 /DSourceExe=C:\path\paddock.exe packaging\windows\paddock.iss
; Output: dist\Paddock-Setup-<version>.exe
; Wizard art comes from scripts/gen-assets.go (the pixel horse).
#ifndef AppVersion
  #define AppVersion "0.1.0-dev"
#endif
#ifndef SourceExe
  #define SourceExe "..\..\dist\paddock.exe"
#endif

[Setup]
AppId={{6C1B7D0E-5A4F-4E27-9B53-0A9D4E2F7A11}
AppName=Paddock
AppVersion={#AppVersion}
AppVerName=Paddock {#AppVersion}
AppPublisher=Paddock contributors
AppPublisherURL=https://openpaddock.dev
AppSupportURL=https://github.com/brandongraff-dev/Paddock/issues
AppUpdatesURL=https://github.com/brandongraff-dev/Paddock/releases
DefaultDirName={autopf}\Paddock
DefaultGroupName=Paddock
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\..\dist
OutputBaseFilename=Paddock-Setup-{#AppVersion}
SetupIconFile=paddock.ico
UninstallDisplayIcon={app}\paddock.exe
WizardImageFile=wizard-large.bmp
WizardSmallImageFile=wizard-small.bmp
LicenseFile=..\..\LICENSE
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
ChangesEnvironment=yes

[Messages]
WelcomeLabel1=Welcome to the Paddock
WelcomeLabel2=Paddock plants a few fake credentials on this PC and tells you if anything touches them.%n%nIt only ever creates new decoy files. It never edits or deletes yours, sends nothing anywhere, and uninstalling removes every decoy it made.%n%nLet's get the stable door sorted.
FinishedHeadingLabel=Gate's shut. Horse is home.
FinishedLabel=Paddock is installed. Open it from the Start menu to arm your decoys.

[Tasks]
Name: "addtopath"; Description: "Add paddock to PATH (so you can type ""paddock"" in a terminal)"; GroupDescription: "Extras:"
Name: "autostart"; Description: "Start Paddock when I sign in"; GroupDescription: "Extras:"; Flags: unchecked

[Files]
Source: "{#SourceExe}"; DestDir: "{app}"; DestName: "paddock.exe"; Flags: ignoreversion
Source: "..\..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
; No arguments: paddock.exe's double-click mode takes it from here.
Name: "{group}\Paddock"; Filename: "{app}\paddock.exe"; IconFilename: "{app}\paddock.exe"
Name: "{group}\Uninstall Paddock"; Filename: "{uninstallexe}"

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "Paddock"; ValueData: """{app}\paddock.exe"" daemon"; Flags: uninsdeletevalue; Tasks: autostart

[Run]
Filename: "{app}\paddock.exe"; Description: "Open Paddock now"; Flags: nowait postinstall skipifsilent

[UninstallRun]
; Remove every decoy (and only the decoys) before the binary goes away.
Filename: "{app}\paddock.exe"; Parameters: "disarm"; Flags: runhidden waituntilterminated; RunOnceId: "PaddockDisarm"

[Code]
const EnvKey = 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment';

procedure EditPath(Add: Boolean);
var P, Dir: string;
begin
  Dir := ExpandConstant('{app}');
  if not RegQueryStringValue(HKLM, EnvKey, 'Path', P) then P := '';
  if Add then begin
    if Pos(';' + Uppercase(Dir) + ';', ';' + Uppercase(P) + ';') = 0 then begin
      if (P <> '') and (P[Length(P)] <> ';') then P := P + ';';
      RegWriteExpandStringValue(HKLM, EnvKey, 'Path', P + Dir);
    end;
  end else begin
    StringChangeEx(P, ';' + Dir, '', True);
    StringChangeEx(P, Dir + ';', '', True);
    StringChangeEx(P, Dir, '', True);
    RegWriteExpandStringValue(HKLM, EnvKey, 'Path', P);
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if (CurStep = ssPostInstall) and WizardIsTaskSelected('addtopath') then EditPath(True);
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usPostUninstall then EditPath(False);
end;
