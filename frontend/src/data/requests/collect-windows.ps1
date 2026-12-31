<#
  Evidence collection for a REMN case: Windows hosts.
  Request @@REQUEST@@, written @@WRITTEN@@.

  WHAT IT DOES
  Copies the items listed in $Plan below for the computer it runs on, and nothing else, into one
  ZIP file. Import that file into the case it was written for.

  WHAT IT DOES NOT DO
  It changes no setting, stops nothing, installs nothing, deletes nothing of the computer's and sends
  nothing anywhere. It only writes to the folder given by -Out. It makes no shadow copy and never
  reads the SAM, SECURITY or NTDS files. A file Windows keeps locked is reported, not forced.

  Like any program run on the computer, it leaves its own traces: a PowerShell process and its log
  records, and the space its output takes. Give -Out a folder on another disk or a share.

  RUN IT, from an elevated prompt
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File @@FILE@@ -Out E:\evidence

  -List   says what would be collected here, and collects nothing.
  -As     the name the case knows this computer by, when it was renamed since.
#>
#Requires -Version 4.0
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
  [string]$Out = (Get-Location).ProviderPath,
  [string]$As = $env:COMPUTERNAME,
  [switch]$List
)
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

$Request = '@@REQUEST@@'

# One line per item and period, in UTC. An empty From or To leaves that end open.
$Plan = @(
@@PLAN@@
)

# ---- the event logs each item reads ('*' ends a family of logs)
$Logs = @{
  'security'       = @('Security')
  'system'         = @('System')
  'sysmon'         = @('Microsoft-Windows-Sysmon/Operational')
  'powershell'     = @('Microsoft-Windows-PowerShell/Operational', 'PowerShellCore/Operational', 'Windows PowerShell')
  'task-scheduler' = @('Microsoft-Windows-TaskScheduler/Operational')
  'rdp'            = @('Microsoft-Windows-TerminalServices-*', 'Microsoft-Windows-RemoteDesktopServices-*')
  'defender'       = @('Microsoft-Windows-Windows Defender/Operational')
  'dns-client'     = @('Microsoft-Windows-DNS-Client/Operational')
}

$short = $As.Split('.')[0]
$mine = @($Plan | Where-Object { $_.Host -eq $short })
if (-not $mine.Count) {
  Write-Warning "This request asks nothing of $short. It is for: $(($Plan | ForEach-Object { $_.Host } | Sort-Object -Unique) -join ', ')."
  Write-Warning 'If this computer was renamed, give the name the case knows it by with -As.'
  exit 2
}
if ($List) {
  $mine | ForEach-Object { '{0,-16} {1} to {2}' -f $_.Source, $(if ($_.From) { $_.From } else { 'the start' }), $(if ($_.To) { $_.To } else { 'now' }) }
  exit 0
}

$started = [DateTime]::UtcNow
$name = 'remn-{0}-{1}' -f $env:COMPUTERNAME, $Request
if (-not (Test-Path -LiteralPath $Out)) { [void](New-Item -ItemType Directory -Path $Out) }
$Out = (Resolve-Path -LiteralPath $Out).ProviderPath
$work = Join-Path $Out $name
$zip = "$work.zip"
if ((Test-Path -LiteralPath $work) -or (Test-Path -LiteralPath $zip)) { throw "$name is already in $Out. Move it away, or give another folder with -Out." }
[void](New-Item -ItemType Directory -Path $work)

$Iso = "yyyy-MM-ddTHH:mm:ss.fff'Z'"
$Inv = [Globalization.CultureInfo]::InvariantCulture
$answers = New-Object Collections.ArrayList
$settings = @{}
$hives = @{}
$sys = $env:SystemRoot

function Get-Utc([string]$Text) { [DateTime]::Parse($Text, $Inv, [Globalization.DateTimeStyles]::AdjustToUniversal) }
function Format-Utc($Time) { if ($null -eq $Time) { '' } else { ([DateTime]$Time).ToUniversalTime().ToString($Iso, $Inv) } }

# SHA-256 through the Windows provider, which computers held to FIPS algorithms accept as well
function Get-Digest([string]$Path) {
  $sha = New-Object Security.Cryptography.SHA256CryptoServiceProvider
  $from = [IO.File]::OpenRead($Path)
  try { [BitConverter]::ToString($sha.ComputeHash($from)).Replace('-', '').ToLowerInvariant() } finally { $from.Dispose(); $sha.Dispose() }
}

# The path a file of this computer has in the package: C:\Windows\x becomes C\Windows\x
function Get-Target([string]$Path) {
  $target = Join-Path $work ($Path -replace '^\\\\\?\\', '' -replace ':', '')
  $folder = Split-Path -Parent $target
  if (-not (Test-Path -LiteralPath $folder)) { [void](New-Item -ItemType Directory -Path $folder -Force) }
  $target
}
function New-Folder([string]$Folder) {
  $path = Join-Path $work $Folder
  if (-not (Test-Path -LiteralPath $path)) { [void](New-Item -ItemType Directory -Path $path) }
  $path
}

# Leave a gigabyte free on the output disk: filling a disk is a change too
function Assert-Room([long]$Bytes) {
  $free = $null
  try { $free = (New-Object IO.DriveInfo ([IO.Path]::GetPathRoot($Out))).AvailableFreeSpace } catch { return }
  if ($free -lt $Bytes + 1GB) { throw "not enough room in ${Out}: $([math]::Round($Bytes / 1MB)) MB needed, 1 GB left free" }
}

# Read a file others hold open, without asking them to let go. Answers 'copied' or 'locked'.
function Copy-Open([string]$Path) {
  $from = $null
  try { $from = New-Object IO.FileStream ($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete)) }
  catch [IO.FileNotFoundException], [IO.DirectoryNotFoundException] { throw }
  catch [IO.IOException] { return 'locked' }
  try {
    Assert-Room $from.Length
    $target = Get-Target $Path
    $to = New-Object IO.FileStream ($target, [IO.FileMode]::Create, [IO.FileAccess]::Write)
    try { $from.CopyTo($to) } finally { $to.Dispose() }
    # keep the file's own times, which some readers use
    [IO.File]::SetLastWriteTimeUtc($target, [IO.File]::GetLastWriteTimeUtc($Path))
  } finally { $from.Dispose() }
  'copied'
}

# Copies many files; says how many were taken and how many were not.
function Copy-Many($Paths) {
  $done = 0; $locked = 0; $failed = @()
  foreach ($p in @($Paths)) {
    try { if ((Copy-Open $p) -eq 'copied') { $done++ } else { $locked++ } } catch { $failed += "$(Split-Path -Leaf $p): $($_.Exception.Message)" }
  }
  $note = @()
  if ($locked) { $note += "$locked file(s) locked by Windows" }
  if ($failed.Count) { $note += "$($failed.Count) not read ($($failed[0]))" }
  $outcome = if ($done -and -not $note.Count) { 'collected' } elseif ($done) { 'partial' } elseif ($locked) { 'locked' } elseif ($failed.Count) { 'failed' } else { 'empty' }
  @{ Outcome = $outcome; Detail = ($note -join '; ') }
}

# A registry hive through reg.exe, which writes a consistent copy of the live one. Once per hive.
function Save-Hive([string]$Key, [string]$Path) {
  if (-not $hives.ContainsKey($Key)) {
    $target = Get-Target $Path
    $said = & "$sys\System32\reg.exe" save $Key $target /y 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) { $hives[$Key] = $said.Trim() } else { $hives[$Key] = '' }
  }
  if ($hives[$Key]) { throw "reg save ${Key}: $($hives[$Key])" }
}

# The registry of each person: through reg.exe when they are signed in, the file otherwise
function Save-UserHives {
  $loaded = @(Get-ChildItem -LiteralPath 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | ForEach-Object { $_.PSChildName })
  $locked = 0
  foreach ($person in Get-ChildItem -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList') {
    $sid = $person.PSChildName
    if ($sid -notmatch '^S-1-(5-21|12-1)-') { continue }
    $folder = [string]$person.GetValue('ProfileImagePath')
    $file = Join-Path $folder 'NTUSER.DAT'
    try {
      if ($loaded -contains $sid) { Save-Hive "HKU\$sid" $file }
      elseif ((Test-Path -LiteralPath $file) -and -not $hives.ContainsKey($file)) { $hives[$file] = ''; if ((Copy-Open $file) -eq 'locked') { $locked++ } }
    } catch { $locked++ }
  }
  $locked
}

function Get-Spans($Lines) {
  foreach ($l in @($Lines)) { @{ From = $(if ($l.From) { Get-Utc $l.From } else { [DateTime]::MinValue }); To = $(if ($l.To) { Get-Utc $l.To } else { [DateTime]::MaxValue }) } }
}
function Test-InSpan([DateTime]$Utc, $Spans) {
  foreach ($s in @($Spans)) { if ($Utc -ge $s.From -and $Utc -le $s.To) { return $true } }
  $false
}
function Get-Start($Spans) { $first = [DateTime]::MaxValue; foreach ($s in @($Spans)) { if ($s.From -lt $first) { $first = $s.From } }; $first }

# The filter wevtutil keeps records with: those of the periods asked for
function Get-Query($Lines) {
  $parts = foreach ($l in @($Lines)) {
    if (-not $l.From -and -not $l.To) { return '*' }
    $c = @()
    if ($l.From) { $c += "@SystemTime>='$($l.From)'" }
    if ($l.To) { $c += "@SystemTime<='$($l.To)'" }
    "TimeCreated[$($c -join ' and ')]"
  }
  "*[System[$(@($parts) -join ' or ')]]"
}

# Export the records of a period from a log, or from an archived log file. True when it held any.
function Export-Records([string]$Source, [string]$Target, [string]$Query, [switch]$File) {
  $options = @('epl', $Source, $Target, "/q:$Query", '/ow:true')
  if ($File) { $options += '/lf:true' }
  $said = & "$sys\System32\wevtutil.exe" $options 2>&1 | Out-String
  if ($LASTEXITCODE -ne 0) { throw "wevtutil: $($said.Trim())" }
  $any = $null
  try { $any = Get-WinEvent -Path $Target -MaxEvents 1 -ErrorAction Stop } catch { $any = $null }
  if ($null -eq $any) { Remove-Item -LiteralPath $Target; return $false }
  $true
}

function Get-LogItem([string]$Item, $Lines) {
  $query = Get-Query $Lines
  $start = Get-Start (Get-Spans $Lines)
  $found = @(); $kept = 0; $off = 0; $oldest = $null; $notes = @()
  foreach ($pattern in $Logs[$Item]) { $found += @(Get-WinEvent -ListLog $pattern -ErrorAction SilentlyContinue) }
  if (-not $found.Count) {
    $why = if ($Item -eq 'sysmon') { 'Sysmon is not installed' } else { 'this Windows has no such log' }
    return @{ Outcome = 'absent'; Detail = $why }
  }
  foreach ($log in $found) {
    if (-not $log.IsEnabled) { $off++ }
    if (-not $log.RecordCount) { continue }
    try {
      $first = Get-WinEvent -LogName $log.LogName -Oldest -MaxEvents 1 -ErrorAction Stop
      if ($null -eq $oldest -or $first.TimeCreated -lt $oldest) { $oldest = $first.TimeCreated }
    } catch { $notes += "$($log.LogName): oldest record not read" }
    try {
      Assert-Room $log.FileSize
      $target = Get-Target "$sys\System32\winevt\Logs\$($log.LogName -replace '/', '%4').evtx"
      if (Export-Records $log.LogName $target $query) { $kept++ }
    } catch { $notes += "$($log.LogName): $($_.Exception.Message)" }
  }
  # copies Windows set aside when a log was full
  foreach ($log in $found) {
    $archives = @(Get-ChildItem -Path "$sys\System32\winevt\Logs\Archive-$($log.LogName -replace '/', '%4')-*.evtx" -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTimeUtc -ge $start })
    foreach ($a in $archives) {
      try { Assert-Room $a.Length; if (Export-Records $a.FullName (Get-Target $a.FullName) $query -File) { $kept++ } } catch { $notes += "$($a.Name): $($_.Exception.Message)" }
    }
  }
  $outcome = if ($kept -and -not $notes.Count) { 'collected' } elseif ($kept) { 'partial' } elseif ($notes.Count) { 'failed' } elseif ($off -eq $found.Count) { 'off' } else { 'empty' }
  @{ Outcome = $outcome; Detail = ($notes -join '; '); Oldest = (Format-Utc $oldest) }
}

# What the access logs of the web servers here are called, from their own configuration where it says
function Get-WebLogFiles([DateTime]$Start) {
  $folders = @()
  $config = "$sys\System32\inetsrv\config\applicationHost.config"
  if (Test-Path -LiteralPath $config) {
    try {
      $xml = New-Object Xml.XmlDocument
      $xml.Load($config)
      foreach ($n in $xml.SelectNodes('//sites//logFile[@directory]')) { $folders += [Environment]::ExpandEnvironmentVariables($n.GetAttribute('directory')) }
    } catch { Write-Warning "the IIS configuration was not read: $($_.Exception.Message)" }
    $folders += "$($env:SystemDrive)\inetpub\logs\LogFiles"
    $folders += "$sys\System32\LogFiles\HTTPERR"
  }
  foreach ($f in $folders | Sort-Object -Unique) {
    if (Test-Path -LiteralPath $f) { Get-ChildItem -LiteralPath $f -Recurse -Filter *.log -ErrorAction SilentlyContinue | Where-Object { -not $_.PSIsContainer -and $_.LastWriteTimeUtc -ge $Start } | ForEach-Object { $_.FullName } }
  }
  # Apache, nginx and Tomcat keep a logs folder beside the program or its bin folder
  $programs = @(Get-CimInstance -ClassName Win32_Process -Filter "Name='httpd.exe' OR Name='nginx.exe' OR Name LIKE 'tomcat%'" | Where-Object { $_.ExecutablePath } | ForEach-Object { Split-Path -Parent $_.ExecutablePath } | Sort-Object -Unique)
  foreach ($p in $programs) {
    foreach ($root in @($p, (Split-Path -Parent $p))) {
      $logs = if ($root) { Join-Path $root 'logs' } else { '' }
      if ($logs -and (Test-Path -LiteralPath $logs)) { Get-ChildItem -LiteralPath $logs -ErrorAction SilentlyContinue | Where-Object { -not $_.PSIsContainer -and $_.Name -match 'access|error' -and $_.LastWriteTimeUtc -ge $Start } | ForEach-Object { $_.FullName } }
    }
  }
}

function Export-Table($Rows, [string]$Folder, [string]$File) {
  $rows = @($Rows)
  if (-not $rows.Count) { return @{ Outcome = 'empty'; Detail = '' } }
  $rows | Export-Csv -LiteralPath (Join-Path (New-Folder $Folder) $File) -NoTypeInformation -Encoding UTF8
  @{ Outcome = 'collected'; Detail = '' }
}

# The files created or last written in the periods, from the folders themselves: a file deleted
# since is not there. Links are not followed.
function Get-FileList($Spans, $Roots) {
  $limit = 200000; $until = [DateTime]::UtcNow.AddMinutes(20); $count = 0; $unread = 0; $cut = ''
  $start = Get-Start $Spans
  $target = Join-Path (New-Folder 'FileSystem') 'files.csv'
  $csv = New-Object IO.StreamWriter ($target, $false, (New-Object Text.UTF8Encoding $true))
  try {
    $csv.WriteLine('FullName,Length,Timestamp,TimeIs,CreationTimeUtc,LastWriteTimeUtc')
    $stack = New-Object Collections.Stack
    foreach ($r in @($Roots)) { $stack.Push($r) }
    while ($stack.Count -and -not $cut) {
      $folder = $stack.Pop()
      if ($folder.FullName -eq $work) { continue }
      $entries = $null
      try { $entries = $folder.GetFileSystemInfos() } catch { $unread++; continue }
      if ([DateTime]::UtcNow -gt $until) { $cut = 'stopped after 20 minutes' }
      foreach ($e in $entries) {
        if ($e -is [IO.DirectoryInfo]) { if (-not ($e.Attributes -band [IO.FileAttributes]::ReparsePoint)) { $stack.Push($e) }; continue }
        $made = $e.CreationTimeUtc; $written = $e.LastWriteTimeUtc
        if (($made -lt $start -and $written -lt $start) -or ($e.Attributes -band [IO.FileAttributes]::ReparsePoint)) { continue }
        $times = @()
        if (Test-InSpan $made $Spans) { $times += , @($made, 'created') }
        if ($written -ne $made -and (Test-InSpan $written $Spans)) { $times += , @($written, 'last written') }
        foreach ($t in $times) {
          $csv.WriteLine(('"{0}",{1},{2},{3},{4},{5}' -f $e.FullName.Replace('"', '""'), $e.Length, (Format-Utc $t[0]), $t[1], (Format-Utc $made), (Format-Utc $written)))
          $count++
        }
        if ($count -ge $limit) { $cut = "stopped at $limit lines"; break }
      }
    }
  } finally { $csv.Dispose() }
  $notes = @(); if ($cut) { $notes += $cut }; if ($unread) { $notes += "$unread folder(s) not read" }
  @{ Outcome = $(if ($cut) { 'partial' } elseif ($count) { 'collected' } else { 'empty' }); Detail = ($notes -join '; ') }
}

# What the audit policy and two registry values say now: whether an absent record can mean anything
function Read-Settings {
  $policy = Join-Path $work 'audit-policy.csv'
  $said = & "$sys\System32\auditpol.exe" /backup "/file:$policy" 2>&1 | Out-String
  if ($LASTEXITCODE -ne 0) { throw "auditpol: $($said.Trim())" }
  $audit = @{}
  foreach ($line in Get-Content -LiteralPath $policy) {
    # Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value
    if ($line -match '\{([0-9A-Fa-f-]{36})\}.*,([0-4])\s*$') { $audit[$Matches[1].ToUpper()] = [int]$Matches[2] }
  }
  $settings['audit'] = $audit
  $read = { param($Key, $Value) try { [int](Get-ItemProperty -LiteralPath $Key -Name $Value).$Value -eq 1 } catch { $false } }
  $settings['commandLine'] = & $read 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' 'ProcessCreationIncludeCmdLine_Enabled'
  $settings['scriptBlocks'] = & $read 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging'
  @{ Outcome = 'collected'; Detail = '' }
}

function Invoke-Item([string]$Item, $Lines) {
  $spans = @(Get-Spans $Lines)
  $start = Get-Start $spans
  if ($Item -eq 'defender') {
    $r = Get-LogItem $Item $Lines
    $support = "$($env:ProgramData)\Microsoft\Windows Defender\Support"
    if (Test-Path -LiteralPath $support) {
      $c = Copy-Many @(Get-ChildItem -LiteralPath $support -Filter 'MPLog-*.log' -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTimeUtc -ge $start } | ForEach-Object { $_.FullName })
      if ($c.Outcome -eq 'collected') { $r.Outcome = $(if ($r.Outcome -eq 'collected') { 'collected' } else { 'partial' }) }
    }
    return $r
  }
  if ($Logs.ContainsKey($Item)) { return Get-LogItem $Item $Lines }
  switch ($Item) {
    'settings' { return Read-Settings }
    'web' {
      $files = @(Get-WebLogFiles $start | Sort-Object -Unique)
      if (-not $files.Count) { return @{ Outcome = 'empty'; Detail = 'no access log written since the start of the period was found where IIS, Apache, nginx or Tomcat keep them' } }
      return Copy-Many $files
    }
    'prefetch' {
      $folder = "$sys\Prefetch"
      $on = 0
      try { $on = (Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters' -Name EnablePrefetcher).EnablePrefetcher } catch { $on = 0 }
      $files = @(Get-ChildItem -LiteralPath $folder -Filter *.pf -ErrorAction SilentlyContinue)
      if (-not $files.Count) { return @{ Outcome = $(if ($on) { 'empty' } else { 'off' }); Detail = $(if ($on) { '' } else { 'Prefetch is off, as by default on Windows Server' }) } }
      return Copy-Many @($files | Where-Object { $_.LastWriteTimeUtc -ge $start } | ForEach-Object { $_.FullName })
    }
    'amcache' {
      $files = @(Get-ChildItem -LiteralPath "$sys\appcompat\Programs" -Filter 'Amcache.hve*' -Force -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
      if (-not $files.Count) { return @{ Outcome = 'absent'; Detail = 'this Windows has no Amcache.hve' } }
      return Copy-Many $files
    }
    'srum' {
      $file = "$sys\System32\sru\SRUDB.dat"
      if (-not (Test-Path -LiteralPath $file)) { return @{ Outcome = 'absent'; Detail = 'this Windows has no SRUDB.dat' } }
      return Copy-Many @($file)
    }
    'shimcache' { Save-Hive 'HKLM\SYSTEM' "$sys\System32\config\SYSTEM"; return @{ Outcome = 'collected'; Detail = 'Windows writes the newest entries only when it shuts down' } }
    'bam' {
      Save-Hive 'HKLM\SYSTEM' "$sys\System32\config\SYSTEM"
      $locked = Save-UserHives
      return @{ Outcome = $(if ($locked) { 'partial' } else { 'collected' }); Detail = $(if ($locked) { "$locked user hive(s) not read" } else { '' }) }
    }
    'registry' {
      Save-Hive 'HKLM\SYSTEM' "$sys\System32\config\SYSTEM"
      Save-Hive 'HKLM\SOFTWARE' "$sys\System32\config\SOFTWARE"
      $locked = Save-UserHives
      return @{ Outcome = $(if ($locked) { 'partial' } else { 'collected' }); Detail = $(if ($locked) { "$locked user hive(s) not read" } else { '' }) }
    }
    'ps-history' {
      $files = @()
      foreach ($p in Get-ChildItem -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList') {
        $f = Join-Path ([string]$p.GetValue('ProfileImagePath')) 'AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine'
        if (Test-Path -LiteralPath $f) { $files += @(Get-ChildItem -LiteralPath $f -Filter '*_history.txt' -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName }) }
      }
      return Copy-Many $files
    }
    'processes' {
      return Export-Table (Get-CimInstance -ClassName Win32_Process | Select-Object ProcessId, ParentProcessId, @{ n = 'ProcessName'; e = { $_.Name } }, ExecutablePath, CommandLine, @{ n = 'StartTime'; e = { Format-Utc $_.CreationDate } }, SessionId) 'Processes' 'processes.csv'
    }
    'connections' {
      $names = @{}
      foreach ($p in Get-CimInstance -ClassName Win32_Process) { $names[[int]$p.ProcessId] = $p.Name }
      return Export-Table (Get-NetTCPConnection | Select-Object @{ n = 'Protocol'; e = { 'TCP' } }, LocalAddress, LocalPort, RemoteAddress, RemotePort, @{ n = 'State'; e = { [string]$_.State } }, OwningProcess, @{ n = 'ProcessName'; e = { $names[[int]$_.OwningProcess] } }, @{ n = 'OpenedAtUtc'; e = { Format-Utc $_.CreationTime } }) 'Network Connections' 'connections.csv'
    }
    'services' { return Export-Table (Get-CimInstance -ClassName Win32_Service | Select-Object Name, DisplayName, PathName, StartName, StartMode, State, ProcessId) 'Services' 'services.csv' }
    'tasks' { return Copy-Many @(Get-ChildItem -LiteralPath "$sys\System32\Tasks" -Recurse -Force -ErrorAction SilentlyContinue | Where-Object { -not $_.PSIsContainer } | ForEach-Object { $_.FullName }) }
    'mft' {
      Write-Host '(every folder of the disks: several minutes) ' -NoNewline
      return Get-FileList $spans @([IO.DriveInfo]::GetDrives() | Where-Object { $_.DriveType -eq 'Fixed' -and $_.IsReady } | ForEach-Object { $_.RootDirectory })
    }
  }
  @{ Outcome = 'failed'; Detail = 'this script does not know the item' }
}

foreach ($item in @($mine | ForEach-Object { $_.Source } | Select-Object -Unique)) {
  Write-Host ('{0,-16} ' -f $item) -NoNewline
  $lines = @($mine | Where-Object { $_.Source -eq $item })
  $clock = [Diagnostics.Stopwatch]::StartNew()
  try { $r = Invoke-Item $item $lines } catch { $r = @{ Outcome = 'failed'; Detail = $_.Exception.Message } }
  $answer = [ordered]@{ source = $item; outcome = $r.Outcome; spans = @($lines | ForEach-Object { , @([string]$_.From, [string]$_.To) }) }
  if ($r.Detail) { $answer['detail'] = $r.Detail.Substring(0, [math]::Min(280, $r.Detail.Length)) }
  if ($r.ContainsKey('Oldest') -and $r.Oldest) { $answer['oldest'] = $r.Oldest }
  [void]$answers.Add($answer)
  Write-Host ('{0,-10} {1,4} s  {2}' -f $r.Outcome, [int]$clock.Elapsed.TotalSeconds, $r.Detail)
}

# ---- the inventory, with the digest of every file, then the package
$files = @(Get-ChildItem -LiteralPath $work -Recurse -Force | Where-Object { -not $_.PSIsContainer })
$inventory = @(foreach ($f in $files) {
    [ordered]@{ path = $f.FullName.Substring($work.Length + 1).Replace('\', '/'); size = $f.Length; sha256 = Get-Digest $f.FullName }
  })
$manifest = [ordered]@{
  host = $short
  collectedAt = Format-Utc $started
  collector = 'REMN collection script'
  request = [ordered]@{ id = $Request; computer = $env:COMPUTERNAME; items = @($answers); settings = $settings }
  expectedFiles = $inventory
}
[IO.File]::WriteAllText((Join-Path $work 'collection-manifest.json'), (ConvertTo-Json $manifest -Depth 6 -Compress), (New-Object Text.UTF8Encoding $false))

Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
$package = [IO.Compression.ZipFile]::Open($zip, 'Create')
try {
  foreach ($f in @(Get-ChildItem -LiteralPath $work -Recurse -Force | Where-Object { -not $_.PSIsContainer })) {
    [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($package, $f.FullName, $f.FullName.Substring($work.Length + 1).Replace('\', '/'))
  }
} finally { $package.Dispose() }
Remove-Item -LiteralPath $work -Recurse -Force

Write-Host ''
Write-Host "Package  $zip"
Write-Host "SHA-256  $(Get-Digest $zip)"
Write-Host 'Import it into the case this script was written for.'
