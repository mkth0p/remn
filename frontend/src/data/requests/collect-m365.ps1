<#
  Evidence collection for a REMN case: Microsoft 365.
  Request @@REQUEST@@, written @@WRITTEN@@.

  WHAT IT DOES
  Downloads the audit records listed in $Plan below into one ZIP file. Import that file into the
  case it was written for.

  WHAT IT DOES NOT DO
  It changes nothing in the tenant: it only signs in, searches and reads. It opens no mailbox and no
  file. It sends the records nowhere but to the folder given by -Out. The searches it makes are
  themselves recorded in the tenant's audit log, under the account that signs in.

  WHAT IT NEEDS
    Modules  Microsoft.Graph.Authentication for Entra, ExchangeOnlineManagement for the rest. It uses
             those that are installed and installs none.
    Rights   Entra: the delegated permission AuditLog.Read.All, held by a Security Reader or a
             Reports Reader. Unified audit log: the View-Only Audit Logs role in Exchange.
             Message trace: View-Only Recipients, or a Security Reader.

  RUN IT
    pwsh -NoProfile -ExecutionPolicy Bypass -File @@FILE@@ -Out C:\evidence

  -Users   only these accounts, comma-separated. Everyone, when left out.
  -List    says what would be collected, and signs in nowhere.
#>
#Requires -Version 5.1
[CmdletBinding()]
param(
  [string]$Out = (Get-Location).ProviderPath,
  [string[]]$Users = @(),
  [switch]$List
)
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

$Request = '@@REQUEST@@'

# One line per item and period, in UTC. Only: these operations, or this kind of sign-in, and no other.
$Plan = @(
@@PLAN@@
)

# ---- the record types of the unified audit log each item asks for
$RecordTypes = @{
  'ual-entra'    = @('AzureActiveDirectory', 'AzureActiveDirectoryAccountLogon', 'AzureActiveDirectoryStsLogon')
  'ual-exchange' = @('ExchangeAdmin', 'ExchangeItem', 'ExchangeItemGroup', 'ExchangeItemAggregated')
  'ual-files'    = @('SharePoint', 'SharePointFileOperation', 'SharePointSharingOperation', 'OneDrive')
}

$Users = @($Users | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
if ($List) {
  $Plan | ForEach-Object { '{0,-14} {1} to {2} {3}' -f $_.Source, $_.From, $(if ($_.To) { $_.To } else { 'now' }), $_.Only }
  exit 0
}

$started = [DateTime]::UtcNow
$name = "remn-m365-$Request"
if (-not (Test-Path -LiteralPath $Out)) { [void](New-Item -ItemType Directory -Path $Out) }
$Out = (Resolve-Path -LiteralPath $Out).ProviderPath
$work = Join-Path $Out $name
$zip = "$work.zip"
if ((Test-Path -LiteralPath $work) -or (Test-Path -LiteralPath $zip)) { throw "$name is already in $Out. Move it away, or give another folder with -Out." }

$need = @()
if (@($Plan | Where-Object { $_.Source -like 'entra-*' }).Count) { $need += 'Microsoft.Graph.Authentication' }
if (@($Plan | Where-Object { $_.Source -notlike 'entra-*' }).Count) { $need += 'ExchangeOnlineManagement' }
foreach ($m in $need) { if (-not (Get-Module -ListAvailable -Name $m)) { throw "The module $m is not installed on this computer. Install it (Install-Module $m -Scope CurrentUser), then run this script again." } }
[void](New-Item -ItemType Directory -Path $work)

$Inv = [Globalization.CultureInfo]::InvariantCulture
$Iso = "yyyy-MM-ddTHH:mm:ss'Z'"
$Utf8 = New-Object Text.UTF8Encoding $false
$answers = New-Object Collections.ArrayList
$settings = @{}
# SHA-256 through the Windows provider, which computers held to FIPS algorithms accept as well
function Get-Digest([string]$Path) {
  $sha = New-Object Security.Cryptography.SHA256CryptoServiceProvider
  $from = [IO.File]::OpenRead($Path)
  try { [BitConverter]::ToString($sha.ComputeHash($from)).Replace('-', '').ToLowerInvariant() } finally { $from.Dispose(); $sha.Dispose() }
}

function Get-Utc([string]$Text) { [DateTime]::Parse($Text, $Inv, [Globalization.DateTimeStyles]::AdjustToUniversal) }

# A service that is busy is asked again, three times, a little later each time
function Invoke-Again([scriptblock]$Call) {
  for ($try = 1; ; $try++) {
    try { return & $Call }
    catch {
      if ($try -ge 4 -or $_.Exception.Message -match 'premium license|Forbidden|Authorization|not recognized|access denied') { throw }
      Start-Sleep -Seconds (30 * $try)
    }
  }
}

# Every page of a Graph list, each as it came, one per line. Answers the number of records.
function Save-Graph([string]$Uri, [IO.StreamWriter]$To) {
  $count = 0
  while ($Uri) {
    $address = $Uri
    $page = Invoke-Again { Invoke-MgGraphRequest -Method GET -Uri $address -OutputType Json }
    $read = $page | ConvertFrom-Json
    $rows = @($read.value).Count
    if ($rows) { $To.WriteLine(($page -replace '[\r\n]+', ' ')) }
    $count += $rows
    $next = $read.PSObject.Properties['@odata.nextLink']
    $Uri = if ($next) { [string]$next.Value } else { '' }
  }
  $count
}

function Get-GraphItem($Line, [IO.StreamWriter]$To) {
  $count = 0
  $until = if ($Line.To) { $Line.To } else { $started.ToString($Iso, $Inv) }
  $who = if ($Users.Count) { $Users } else { @('') }
  foreach ($u in $who) {
    $name = $u.Replace("'", "''")
    if ($Line.Source -eq 'entra-audit') {
      $filter = "activityDateTime ge $($Line.From) and activityDateTime le $until"
      if ($u) { $filter += " and initiatedBy/user/userPrincipalName eq '$name'" }
      $count += Save-Graph ('https://graph.microsoft.com/v1.0/auditLogs/directoryAudits?$top=999&$filter=' + [Uri]::EscapeDataString($filter)) $To
      continue
    }
    $filter = "createdDateTime ge $($Line.From) and createdDateTime le $until"
    if ($u) { $filter += " and userPrincipalName eq '$($name.ToLower())'" }
    if ($Line.Only -ne 'nonInteractiveUser') { $count += Save-Graph ('https://graph.microsoft.com/v1.0/auditLogs/signIns?$top=999&$filter=' + [Uri]::EscapeDataString($filter)) $To }
    # sign-ins made with a token are listed by the beta address only
    $filter += " and signInEventTypes/any(t: t eq 'nonInteractiveUser')"
    $count += Save-Graph ('https://graph.microsoft.com/beta/auditLogs/signIns?$top=999&$filter=' + [Uri]::EscapeDataString($filter)) $To
  }
  $count
}

# One search returns 50,000 records at most: a period that holds more is cut in two, down to a
# minute. A page may repeat records of the one before.
function Save-Audit([DateTime]$From, [DateTime]$To, [hashtable]$What, [IO.StreamWriter]$Writer) {
  $session = [Guid]::NewGuid().ToString()
  $lines = New-Object Collections.Generic.List[string]
  $seen = New-Object Collections.Generic.HashSet[string]
  $returned = 0
  while ($true) {
    $page = @(Invoke-Again { Search-UnifiedAuditLog -StartDate $From -EndDate $To -SessionId $session -SessionCommand ReturnLargeSet -ResultSize 5000 @What })
    if (-not $page.Count) { break }
    $returned += $page.Count
    foreach ($r in $page) { if ($seen.Add([string]$r.Identity)) { $lines.Add(([string]$r.AuditData -replace '[\r\n]+', ' ')) } }
    if ($returned -ge 50000) {
      if (($To - $From).TotalMinutes -le 1) { $script:cut = $true; break }
      $middle = $From.AddTicks([long](($To - $From).Ticks / 2))
      return (Save-Audit $From $middle $What $Writer) + (Save-Audit $middle $To $What $Writer)
    }
    # since May 2026 each record says whether more are to come
    $meta = $page[-1].PSObject.Properties['AuditSearchRequestMetadata']
    if ($meta -and [string]$meta.Value -match '"moreRecordsAvailable"\s*:\s*"?false') { break }
  }
  foreach ($l in $lines) { $Writer.WriteLine($l) }
  $lines.Count
}

function Get-AuditItem($Line, [IO.StreamWriter]$To) {
  $count = 0
  $from = Get-Utc $Line.From
  $until = if ($Line.To) { Get-Utc $Line.To } else { $started }
  foreach ($type in $RecordTypes[$Line.Source]) {
    $what = @{ RecordType = $type }
    if ($Line.Only) { $what['Operations'] = @($Line.Only -split ',') }
    if ($Users.Count) { $what['UserIds'] = $Users }
    # a week at a time, so that a period that fails names a week
    for ($a = $from; $a -lt $until; $a = $a.AddDays(7)) {
      $z = if ($a.AddDays(7) -lt $until) { $a.AddDays(7) } else { $until }
      $count += Save-Audit $a $z $what $To
    }
  }
  $count
}

# The message trace: ten days a query, 5,000 messages a page, read from the newest. Its times are UTC.
function Get-TraceItem($Line, [string]$Path) {
  $count = 0
  $from = Get-Utc $Line.From
  $until = if ($Line.To) { Get-Utc $Line.To } else { $started }
  $who = if ($Users.Count) { @(@{ SenderAddress = $Users }, @{ RecipientAddress = $Users }) } else { @(@{}) }
  foreach ($w in $who) {
    for ($a = $from; $a -lt $until; $a = $a.AddDays(10)) {
      $end = if ($a.AddDays(10) -lt $until) { $a.AddDays(10) } else { $until }
      $after = @{}
      while ($true) {
        $page = @(Invoke-Again { Get-MessageTraceV2 -StartDate $a -EndDate $end -ResultSize 5000 @w @after })
        $rows = $page | Select-Object @{ n = 'Received'; e = { ([DateTime]$_.Received).ToString("yyyy-MM-ddTHH:mm:ss.fff'Z'", $Inv) } }, SenderAddress, RecipientAddress, Subject, Status, ToIP, FromIP, Size, MessageId, MessageTraceId
        if ($page.Count) { $rows | Export-Csv -LiteralPath $Path -NoTypeInformation -Encoding UTF8 -Append }
        $count += $page.Count
        if ($page.Count -lt 5000) { break }
        $last = $page[-1]
        $end = [DateTime]::SpecifyKind([DateTime]$last.Received, 'Utc')
        $after = @{ StartingRecipientAddress = $last.RecipientAddress }
      }
    }
  }
  $count
}

$graph = ''; $exchange = ''
if ($need -contains 'Microsoft.Graph.Authentication') {
  try { Import-Module Microsoft.Graph.Authentication; Connect-MgGraph -Scopes 'AuditLog.Read.All' -NoWelcome | Out-Null } catch { $graph = $_.Exception.Message }
}
if ($need -contains 'ExchangeOnlineManagement') {
  try {
    Import-Module ExchangeOnlineManagement
    Connect-ExchangeOnline -ShowBanner:$false -CommandName Search-UnifiedAuditLog, Get-MessageTraceV2, Get-AdminAuditLogConfig | Out-Null
    try { $settings['unifiedAudit'] = [bool](Get-AdminAuditLogConfig).UnifiedAuditLogIngestionEnabled } catch { Write-Warning 'whether the unified audit log is on could not be read' }
  } catch { $exchange = $_.Exception.Message }
}

foreach ($source in @($Plan | ForEach-Object { $_.Source } | Select-Object -Unique)) {
  Write-Host ('{0,-14} ' -f $source) -NoNewline
  $lines = @($Plan | Where-Object { $_.Source -eq $source })
  $count = 0; $detail = ''; $script:cut = $false
  $isGraph = $source -like 'entra-*'
  $file = Join-Path $work ($source + $(if ($source -eq 'message-trace') { '.csv' } else { '.json' }))
  $writer = $null
  try {
    if ($isGraph -and $graph) { throw "sign-in to Graph: $graph" }
    if (-not $isGraph -and $exchange) { throw "sign-in to Exchange Online: $exchange" }
    if ($source -ne 'message-trace') { $writer = New-Object IO.StreamWriter ($file, $false, $Utf8) }
    foreach ($line in $lines) {
      if ($isGraph) { $count += Get-GraphItem $line $writer }
      elseif ($source -eq 'message-trace') { $count += Get-TraceItem $line $file }
      else { $count += Get-AuditItem $line $writer }
    }
  } catch { $detail = $_.Exception.Message } finally { if ($writer) { $writer.Dispose() } }
  $held = (Test-Path -LiteralPath $file) -and (Get-Item -LiteralPath $file).Length -gt 0
  if (-not $held -and (Test-Path -LiteralPath $file)) { Remove-Item -LiteralPath $file }
  $outcome = if ($detail -and $held) { 'partial' }
  elseif ($detail -match 'premium license') { 'absent' }
  elseif ($detail) { 'failed' }
  elseif ($held) { if ($script:cut) { 'partial' } else { 'collected' } }
  elseif ($source -like 'ual-*' -and $settings.ContainsKey('unifiedAudit') -and -not $settings['unifiedAudit']) { 'off' }
  else { 'empty' }
  if ($script:cut) { $detail = (@($detail, 'a minute held more than 50,000 records: some are missing') | Where-Object { $_ }) -join '; ' }
  if ($Users.Count) { $detail = (@($detail, "asked for $($Users.Count) account(s) only") | Where-Object { $_ }) -join '; ' }
  $answer = [ordered]@{ source = $source; outcome = $outcome; spans = @($lines | ForEach-Object { , @([string]$_.From, [string]$_.To) }) }
  $only = @($lines | Where-Object { $_.Only } | ForEach-Object { [string]$_.Only } | Select-Object -Unique)
  if ($only.Count) { $answer['only'] = $only -join ',' }
  if ($Users.Count) { $answer['narrowed'] = $true }
  if ($detail) { $answer['detail'] = $detail.Substring(0, [math]::Min(280, $detail.Length)) }
  [void]$answers.Add($answer)
  Write-Host ('{0} {1} record(s) {2}' -f $outcome, $count, $detail)
}
if ($need -contains 'ExchangeOnlineManagement' -and -not $exchange) { try { Disconnect-ExchangeOnline -Confirm:$false | Out-Null } catch { Write-Verbose 'already signed out' } }
if ($need -contains 'Microsoft.Graph.Authentication' -and -not $graph) { try { Disconnect-MgGraph | Out-Null } catch { Write-Verbose 'already signed out' } }

$files = @(Get-ChildItem -LiteralPath $work)
$manifest = [ordered]@{
  collectedAt = $started.ToString($Iso, $Inv)
  collector = 'REMN collection script'
  request = [ordered]@{ id = $Request; items = @($answers); settings = $settings }
  expectedFiles = @(foreach ($f in $files) { [ordered]@{ path = $f.Name; size = $f.Length; sha256 = Get-Digest $f.FullName } })
}
[IO.File]::WriteAllText((Join-Path $work 'collection-manifest.json'), (ConvertTo-Json $manifest -Depth 6 -Compress), $Utf8)

Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
$package = [IO.Compression.ZipFile]::Open($zip, 'Create')
try { foreach ($f in @(Get-ChildItem -LiteralPath $work)) { [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($package, $f.FullName, $f.Name) } } finally { $package.Dispose() }
Remove-Item -LiteralPath $work -Recurse -Force

Write-Host ''
Write-Host "Package  $zip"
Write-Host "SHA-256  $(Get-Digest $zip)"
Write-Host 'Import it into the case this script was written for.'
