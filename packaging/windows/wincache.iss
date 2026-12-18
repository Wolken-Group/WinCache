; WinCache - Inno-Setup-Skript
; Aufruf (CI): ISCC /DAppVersion=0.1.57 /DAppVersionNumeric=0.1.57.0 /DSourceExe=..\..\target\release\wincache.exe wincache.iss
; Stiller Aufruf (auch für das Update über das Web-Interface):
;   WinCache-Setup-<Version>.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP- /LOG=setup.log

#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif
#ifndef AppVersionNumeric
  #define AppVersionNumeric "0.0.0.0"
#endif
#ifndef SourceExe
  #define SourceExe "..\..\target\release\wincache.exe"
#endif

#define AppName "WinCache"
#define Publisher "Wolken-Group"
#define RepoUrl "https://github.com/Wolken-Group/WinCache"
#define TaskName "WinCache"
#define RuleCache "WinCache Cache (TCP 80)"
#define RuleWeb "WinCache Web-Interface (TCP 8080)"

[Setup]
; AppId nie ändern: daran erkennt der Installer die vorhandene Installation (Update).
AppId={{8F3A1C52-6D7B-4E0A-9B14-2C5E7D90A3F1}
AppName={#AppName}
AppVersion={#AppVersion}
VersionInfoVersion={#AppVersionNumeric}
VersionInfoDescription=WinCache Setup
AppPublisher={#Publisher}
AppPublisherURL={#RepoUrl}
AppSupportURL={#RepoUrl}/issues
AppUpdatesURL={#RepoUrl}/releases
AppCopyright=Copyright (C) {#Publisher} - Entwickelt mit Claude
VersionInfoCopyright=Copyright (C) {#Publisher} - Entwickelt mit Claude
DefaultDirName={autopf}\{#AppName}
DisableProgramGroupPage=yes
OutputDir=..\..\dist
OutputBaseFilename=WinCache-Setup-{#AppVersion}
Compression=lzma2
SolidCompression=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
WizardStyle=modern
UninstallDisplayName={#AppName}
UninstallDisplayIcon={app}\wincache.exe
CloseApplications=no
RestartApplications=no

[Languages]
Name: "german"; MessagesFile: "compiler:Languages\German.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[CustomMessages]
german.GroupFirewall=Windows-Firewall
german.TaskFirewall80=Eingehende Verbindungen auf TCP 80 erlauben (Cache-Server; Domänen- und Privatnetz)
german.TaskFirewall8080=Eingehende Verbindungen auf TCP 8080 erlauben (Web-Interface; Domänen- und Privatnetz)
german.OpenWebUi=Web-Interface im Browser öffnen
german.TaskFailed=Die Aufgabe "{#TaskName}" konnte nicht eingerichtet werden. WinCache startet daher nicht automatisch. Aufgabe manuell anlegen mit: powershell -File "%1"
german.DeleteData=Sollen auch der Cache, die Einstellungen und die Protokolle unter %1 gelöscht werden?
english.GroupFirewall=Windows Firewall
english.TaskFirewall80=Allow inbound connections on TCP 80 (cache server; domain and private networks)
english.TaskFirewall8080=Allow inbound connections on TCP 8080 (web interface; domain and private networks)
english.OpenWebUi=Open the web interface in the browser
english.TaskFailed=The task "{#TaskName}" could not be created, so WinCache will not start automatically. Create it manually with: powershell -File "%1"
english.DeleteData=Also delete the cache, settings and logs in %1?

[Tasks]
Name: "firewall80"; Description: "{cm:TaskFirewall80}"; GroupDescription: "{cm:GroupFirewall}"
Name: "firewall8080"; Description: "{cm:TaskFirewall8080}"; GroupDescription: "{cm:GroupFirewall}"; Flags: unchecked

[Dirs]
Name: "{commonappdata}\{#AppName}"; Flags: uninsneveruninstall

[Files]
Source: "{#SourceExe}"; DestDir: "{app}"; Flags: ignoreversion
Source: "install-task.ps1"; DestDir: "{app}"; Flags: ignoreversion
Source: "uninstall-task.ps1"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\README.md"; DestDir: "{app}"; Flags: ignoreversion
; Konfiguration nur beim ersten Mal anlegen und beim Deinstallieren behalten
Source: "wincache.toml"; DestDir: "{commonappdata}\{#AppName}"; Flags: onlyifdoesntexist uninsneveruninstall

[Run]
Filename: "http://localhost:8080/"; Description: "{cm:OpenWebUi}"; Flags: postinstall shellexec skipifsilent unchecked

[UninstallRun]
Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File ""{app}\uninstall-task.ps1"""; Flags: runhidden waituntilterminated; RunOnceId: "RemoveTasks"
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall delete rule name=""{#RuleCache}"""; Flags: runhidden; RunOnceId: "RemoveRuleCache"
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall delete rule name=""{#RuleWeb}"""; Flags: runhidden; RunOnceId: "RemoveRuleWeb"

[Code]
var
  WinCacheStopped: Boolean;
  InstallCompleted: Boolean;

function RunHidden(const FileName, Params: String): Integer;
var
  ResultCode: Integer;
begin
  if not Exec(FileName, Params, '', SW_HIDE, ewWaitUntilTerminated, ResultCode) then
    ResultCode := -1;
  Result := ResultCode;
end;

{ Laufende Instanz anhalten (und den Neustart nach Fehlern verhindern), damit wincache.exe ersetzt werden kann. }
function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  RunHidden(ExpandConstant('{sys}\schtasks.exe'), '/Change /TN "{#TaskName}" /DISABLE');
  RunHidden(ExpandConstant('{sys}\schtasks.exe'), '/End /TN "{#TaskName}"');
  RunHidden(ExpandConstant('{sys}\taskkill.exe'), '/F /IM wincache.exe');
  WinCacheStopped := True;
  Sleep(1500);
  Result := '';
end;

procedure SetFirewallRule(const RuleName: String; Port: Integer);
var
  Netsh: String;
begin
  Netsh := ExpandConstant('{sys}\netsh.exe');
  RunHidden(Netsh, 'advfirewall firewall delete rule name="' + RuleName + '"');
  RunHidden(Netsh, Format('advfirewall firewall add rule name="%s" dir=in action=allow protocol=TCP localport=%d profile=domain,private', [RuleName, Port]));
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  DataDir, Script: String;
begin
  if CurStep <> ssPostInstall then
    Exit;

  { Datenverzeichnis (Admin-Token, Einstellungen, Cache) nur für SYSTEM und Administratoren }
  DataDir := ExpandConstant('{commonappdata}\{#AppName}');
  ForceDirectories(DataDir);
  RunHidden(ExpandConstant('{sys}\icacls.exe'), '"' + DataDir + '" /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F');

  if WizardIsTaskSelected('firewall80') then
    SetFirewallRule('{#RuleCache}', 80);
  if WizardIsTaskSelected('firewall8080') then
    SetFirewallRule('{#RuleWeb}', 8080);

  Script := ExpandConstant('{app}\install-task.ps1');
  if RunHidden(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'),
       '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + Script + '" -InstallDir "' + ExpandConstant('{app}') + '"') <> 0 then
    SuppressibleMsgBox(FmtMessage(CustomMessage('TaskFailed'), [Script]), mbError, MB_OK, IDOK)
  else
    InstallCompleted := True;
end;

{ Bricht die Installation ab, nachdem WinCache angehalten wurde, soll die alte Version wieder laufen. }
procedure DeinitializeSetup();
begin
  if WinCacheStopped and (not InstallCompleted) then
  begin
    RunHidden(ExpandConstant('{sys}\schtasks.exe'), '/Change /TN "{#TaskName}" /ENABLE');
    RunHidden(ExpandConstant('{sys}\schtasks.exe'), '/Run /TN "{#TaskName}"');
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  DataDir: String;
begin
  if (CurUninstallStep = usPostUninstall) and (not UninstallSilent) then
  begin
    DataDir := ExpandConstant('{commonappdata}\{#AppName}');
    if DirExists(DataDir) then
      if MsgBox(FmtMessage(CustomMessage('DeleteData'), [DataDir]), mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES then
        DelTree(DataDir, True, True, True);
  end;
end;
