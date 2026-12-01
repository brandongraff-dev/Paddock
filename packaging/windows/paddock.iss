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
FinishedLabel=Paddock is installed. Open it from the Start menu: it arms your decoys once, then a little widget appears in the corner of your screen.

[Tasks]
Name: "addtopath"; Description: "Add paddock to PATH (so you can type ""paddock"" in a terminal)"; GroupDescription: "Extras:"
Name: "widgetlogin"; Description: "Show the little Paddock widget in the corner when I sign in"; GroupDescription: "Extras:"

[Files]
Source: "{#SourceExe}"; DestDir: "{app}"; DestName: "paddock.exe"; Flags: ignoreversion
Source: "..\..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
; No arguments: paddock.exe's double-click mode takes it from here. The first run arms the
; decoys; every run after that just opens the little widget (the same as `paddock widget`).
Name: "{group}\Paddock"; Filename: "{app}\paddock.exe"; IconFilename: "{app}\paddock.exe"; Comment: "Open the Paddock widget (the first run arms your decoys)"
Name: "{group}\Uninstall Paddock"; Filename: "{uninstallexe}"

; No autostart entry: `paddock arm` registers an elevated logon task, and a second,
; non-elevated daemon from a Run key would win the race and leave the guard unable to name processes.
[Registry]
; Remember whose decoys these are, so uninstall (which may run as a different admin) can find them.
Root: HKLM; Subkey: "Software\Paddock"; ValueType: string; ValueName: "UserProfile"; ValueData: "{%USERPROFILE}"; Flags: uninsdeletekey
; The first run reads this to set widget_at_login in the user's config (off for a portable paddock.exe).
Root: HKLM; Subkey: "Software\Paddock"; ValueType: string; ValueName: "WidgetAtLogin"; ValueData: "1"; Flags: uninsdeletekey; Tasks: widgetlogin

[Run]
Filename: "{app}\paddock.exe"; Description: "Open the Paddock widget now"; Flags: nowait postinstall skipifsilent runasoriginaluser

[UninstallRun]
; Remove every decoy (and only the decoys) before the binary goes away.
Filename: "{app}\paddock.exe"; Parameters: "--paddock-userhome ""{code:SavedProfile}"" --paddock-home ""{code:SavedProfile}\.paddock"" disarm"; Flags: runhidden waituntilterminated skipifdoesntexist; RunOnceId: "PaddockDisarm"

[Code]
const EnvKey = 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment';

// RemoveDir removes exactly the whole PATH entry Dir (any case), never a longer
// entry that merely starts with it (C:\Program Files\Paddock2).
function RemoveDir(P, Dir: string): string;
var S: string; I: Integer;
begin
  S := ';' + P + ';';
  repeat
    I := Pos(';' + Uppercase(Dir) + ';', Uppercase(S));
    if I > 0 then Delete(S, I, Length(Dir) + 1);
  until I = 0;
  if (Length(S) > 0) and (S[1] = ';') then Delete(S, 1, 1);
  if (Length(S) > 0) and (S[Length(S)] = ';') then Delete(S, Length(S), 1);
  Result := S;
end;

// The profile the installer recorded, falling back to the current one.
function SavedProfile(Param: string): string;
begin
  if not RegQueryStringValue(HKLM, 'Software\Paddock', 'UserProfile', Result) then
    Result := ExpandConstant('{%USERPROFILE}');
end;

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
    RegWriteExpandStringValue(HKLM, EnvKey, 'Path', RemoveDir(P, Dir));
  end;
end;

// Upgrades: a running guard holds paddock.exe open, so stop it before files are replaced.
function PrepareToInstall(var NeedsRestart: Boolean): String;
var Code: Integer;
begin
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM paddock.exe', '', SW_HIDE, ewWaitUntilTerminated, Code);
  Result := '';
end;

procedure CurStepChanged(CurStep: TSetupStep);
var Code: Integer;
begin
  if CurStep = ssPostInstall then begin
    if WizardIsTaskSelected('addtopath') then EditPath(True);
    // if the guard's logon task already exists (an upgrade), start it again
    if Exec(ExpandConstant('{sys}\schtasks.exe'), '/Query /TN Paddock', '', SW_HIDE, ewWaitUntilTerminated, Code) and (Code = 0) then
      Exec(ExpandConstant('{sys}\schtasks.exe'), '/Run /TN Paddock', '', SW_HIDE, ewWaitUntilTerminated, Code);
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usPostUninstall then EditPath(False);
end;
