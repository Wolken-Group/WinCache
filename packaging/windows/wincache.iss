; WinCache - Inno-Setup-Skript
; Copyright (c) 2026 Phillip Steffenhagen / bit-Systemberatung.
; Aufruf (CI): ISCC /DAppVersion=0.1.57 /DAppVersionNumeric=0.1.57.0 /DSourceExe=..\..\target\release\wincache.exe wincache.iss
; Stiller Aufruf (auch für das Update über das Web-Interface):
;   WinCache-Setup-<Version>.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP- /LOG=setup.log
; Erstinstallation still: Datenbank über Parameter /DBHOST= /DBPORT= /DBNAME= /DBUSER= /DBSSL=<disable|prefer|require|verify-full>
; und das Kennwort über die Umgebungsvariable WINCACHE_DB_PASSWORD oder /DBPASSWORDFILE=<Datei> angeben. Bei einem Update
; (database.json vorhanden) wird die Datenbank nicht angefasst.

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
#define Publisher "Phillip Steffenhagen | bit-Systemberatung"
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
LicenseFile=..\..\LICENSE
AppCopyright=Copyright (c) 2026 {#Publisher}
VersionInfoCopyright=Copyright (c) 2026 {#Publisher}
VersionInfoCompany=bit-Systemberatung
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
german.DeleteData=Sollen auch der Cache, die Datenbank-Zugangsdaten und die Protokolldateien unter %1 gelöscht werden? Die Einstellungen und Statistiken bleiben in der PostgreSQL-Datenbank erhalten.
german.DbTitle=PostgreSQL-Datenbank
german.DbDescription=WinCache speichert Einstellungen, Statistiken und Protokolle in PostgreSQL (ab Version 14).
german.DbSub=Datenbank und Benutzer müssen bereits existieren. Die Verbindung wird beim Weiterklicken geprüft und das Schema angelegt.
german.DbHost=Server:
german.DbPort=Port:
german.DbName=Datenbank:
german.DbUser=Benutzer:
german.DbPassword=Kennwort:
german.DbSsl=Verschlüsselung (disable, prefer, require, verify-full):
german.DbMissing=Bitte Server, Datenbank und Benutzer ausfüllen.
german.DbFailed=Die Datenbank konnte nicht eingerichtet werden:%n%n%1
german.DbLater=WinCache ist installiert, die Datenbank aber nicht eingerichtet. Auf diesem Rechner ausführen und danach den Rechner neu starten:%n%nwincache.exe --data-dir "%1" db-setup --host <Server> --database wincache --user wincache
english.GroupFirewall=Windows Firewall
english.TaskFirewall80=Allow inbound connections on TCP 80 (cache server; domain and private networks)
english.TaskFirewall8080=Allow inbound connections on TCP 8080 (web interface; domain and private networks)
english.OpenWebUi=Open the web interface in the browser
english.TaskFailed=The task "{#TaskName}" could not be created, so WinCache will not start automatically. Create it manually with: powershell -File "%1"
english.DeleteData=Also delete the cache, database credentials and log files in %1? Settings and statistics stay in the PostgreSQL database.
english.DbTitle=PostgreSQL database
english.DbDescription=WinCache stores settings, statistics and logs in PostgreSQL (version 14 or later).
english.DbSub=The database and user must already exist. The connection is tested when you click Next and the schema is created.
english.DbHost=Server:
english.DbPort=Port:
english.DbName=Database:
english.DbUser=User:
english.DbPassword=Password:
english.DbSsl=Encryption (disable, prefer, require, verify-full):
english.DbMissing=Please fill in server, database and user.
english.DbFailed=The database could not be set up:%n%n%1
english.DbLater=WinCache is installed but the database is not set up. Run this on this computer, then restart it:%n%nwincache.exe --data-dir "%1" db-setup --host <server> --database wincache --user wincache

[Tasks]
Name: "firewall80"; Description: "{cm:TaskFirewall80}"; GroupDescription: "{cm:GroupFirewall}"
Name: "firewall8080"; Description: "{cm:TaskFirewall8080}"; GroupDescription: "{cm:GroupFirewall}"; Flags: unchecked

[Dirs]
Name: "{commonappdata}\{#AppName}"; Flags: uninsneveruninstall

[Files]
Source: "{#SourceExe}"; DestDir: "{app}"; Flags: ignoreversion
Source: "install-task.ps1"; DestDir: "{app}"; Flags: ignoreversion
Source: "uninstall-task.ps1"; DestDir: "{app}"; Flags: ignoreversion
Source: "apply-update.ps1"; DestDir: "{app}"; Flags: ignoreversion
Source: "grant-cert-key.ps1"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\LICENSE"; DestDir: "{app}"; DestName: "LICENSE.txt"; Flags: ignoreversion
; Kopie für die Prüfung der Datenbank-Verbindung im Assistenten (wird nicht installiert)
Source: "{#SourceExe}"; DestDir: "{tmp}"; DestName: "wincache-check.exe"; Flags: dontcopy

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
  DbPage: TInputQueryWizardPage;
  DbConfigured: Boolean;

{ Umgebungsvariable des Installationsprozesses setzen (Kindprozesse erben sie): So steht das Kennwort weder auf der
  Kommandozeile noch in einer Datei. }
function SetEnvironmentVariableW(Name, Value: String): Longint;
  external 'SetEnvironmentVariableW@kernel32.dll stdcall';

function DataDirPath(): String;
begin
  Result := ExpandConstant('{commonappdata}\{#AppName}');
end;

function DbFilePath(): String;
begin
  Result := DataDirPath() + '\database.json';
end;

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

{ Datenverzeichnis nur für SYSTEM, Administratoren und das Dienstkonto LOKALER DIENST (S-1-5-19; enthält Schlüssel und
  Datenbank-Zugangsdaten). WinCache läuft nicht als SYSTEM. }
procedure LockDataDir();
var
  DataDir: String;
begin
  DataDir := DataDirPath();
  ForceDirectories(DataDir);
  RunHidden(ExpandConstant('{sys}\icacls.exe'), '"' + DataDir + '" /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F *S-1-5-19:(OI)(CI)M');
end;

{ Richtet die Datenbank ein: prüft die Verbindung, legt das Schema an und speichert die Zugangsdaten verschlüsselt.
  Das Kennwort wird über die Umgebungsvariable WINCACHE_DB_PASSWORD übergeben, nicht über die Kommandozeile. }
function SetupDatabase(const Exe, Host, Port, Name, User, Password, PwFile, Ssl: String; var Output: String): Boolean;
var
  LogFile, Params: String;
  Code: Integer;
  Text: AnsiString;
begin
  LogFile := ExpandConstant('{tmp}\wincache-dbsetup.log');
  DeleteFile(LogFile);
  SetEnvironmentVariableW('WINCACHE_DB_PASSWORD', Password);
  Params := '--data-dir "' + DataDirPath() + '" db-setup --host "' + Host + '" --port ' + Port +
    ' --database "' + Name + '" --user "' + User + '" --sslmode ' + Ssl;
  { Kennwortdatei (stiller Modus): wincache.exe liest sie selbst (UTF-8, mit oder ohne BOM, erste Zeile) }
  if PwFile <> '' then
    Params := Params + ' --password-file "' + PwFile + '"';
  Code := -1;
  if not Exec(ExpandConstant('{sys}\cmd.exe'), '/S /C ""' + Exe + '" ' + Params + ' > "' + LogFile + '" 2>&1"', '', SW_HIDE, ewWaitUntilTerminated, Code) then
    Code := -1;
  SetEnvironmentVariableW('WINCACHE_DB_PASSWORD', '');
  Output := '';
  if LoadStringFromFile(LogFile, Text) then
    Output := Trim(String(Text));
  DeleteFile(LogFile);
  Result := (Code = 0);
end;

procedure InitializeWizard();
begin
  DbPage := CreateInputQueryPage(wpSelectTasks, CustomMessage('DbTitle'), CustomMessage('DbDescription'), CustomMessage('DbSub'));
  DbPage.Add(CustomMessage('DbHost'), False);
  DbPage.Add(CustomMessage('DbPort'), False);
  DbPage.Add(CustomMessage('DbName'), False);
  DbPage.Add(CustomMessage('DbUser'), False);
  DbPage.Add(CustomMessage('DbPassword'), True);
  DbPage.Add(CustomMessage('DbSsl'), False);
  DbPage.Values[0] := ExpandConstant('{param:DBHOST|localhost}');
  DbPage.Values[1] := ExpandConstant('{param:DBPORT|5432}');
  DbPage.Values[2] := ExpandConstant('{param:DBNAME|wincache}');
  DbPage.Values[3] := ExpandConstant('{param:DBUSER|wincache}');
  DbPage.Values[4] := GetEnv('WINCACHE_DB_PASSWORD');
  DbPage.Values[5] := ExpandConstant('{param:DBSSL|prefer}');
end;

function ShouldSkipPage(PageID: Integer): Boolean;
begin
  Result := False;
  { Bei einem Update sind die Zugangsdaten schon da }
  if (DbPage <> nil) and (PageID = DbPage.ID) then
    Result := FileExists(DbFilePath());
end;

function NextButtonClick(CurPageID: Integer): Boolean;
var
  Msg, Tmp: String;
begin
  Result := True;
  if (DbPage <> nil) and (CurPageID = DbPage.ID) then
  begin
    if (Trim(DbPage.Values[0]) = '') or (Trim(DbPage.Values[2]) = '') or (Trim(DbPage.Values[3]) = '') then
    begin
      MsgBox(CustomMessage('DbMissing'), mbError, MB_OK);
      Result := False;
      Exit;
    end;
    WizardForm.NextButton.Enabled := False;
    try
      LockDataDir();
      ExtractTemporaryFile('wincache-check.exe');
      Tmp := ExpandConstant('{tmp}\wincache-check.exe');
      if SetupDatabase(Tmp, Trim(DbPage.Values[0]), Trim(DbPage.Values[1]), Trim(DbPage.Values[2]), Trim(DbPage.Values[3]),
           DbPage.Values[4], '', Trim(DbPage.Values[5]), Msg) then
        DbConfigured := True
      else
      begin
        MsgBox(FmtMessage(CustomMessage('DbFailed'), [Msg]), mbError, MB_OK);
        Result := False;
      end;
    finally
      WizardForm.NextButton.Enabled := True;
    end;
  end;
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
  Script, PwFile, DbMsg: String;
begin
  if CurStep <> ssPostInstall then
    Exit;

  LockDataDir();

  { Stille Erstinstallation: Datenbank aus den Parametern einrichten (im Assistenten ist das schon geschehen) }
  if (not FileExists(DbFilePath())) and WizardSilent then
  begin
    PwFile := ExpandConstant('{param:DBPASSWORDFILE|}');
    if not SetupDatabase(ExpandConstant('{app}\wincache.exe'), ExpandConstant('{param:DBHOST|localhost}'),
         ExpandConstant('{param:DBPORT|5432}'), ExpandConstant('{param:DBNAME|wincache}'), ExpandConstant('{param:DBUSER|wincache}'),
         GetEnv('WINCACHE_DB_PASSWORD'), PwFile, ExpandConstant('{param:DBSSL|prefer}'), DbMsg) then
      Log('Datenbank konnte nicht eingerichtet werden: ' + DbMsg);
  end;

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

  if not FileExists(DbFilePath()) then
    SuppressibleMsgBox(FmtMessage(CustomMessage('DbLater'), [DataDirPath()]), mbInformation, MB_OK, IDOK);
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
