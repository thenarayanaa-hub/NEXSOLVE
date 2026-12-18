param(
    [string]$ApiUrl = "http://127.0.0.1:8000",
    [ValidateRange(1,168)][int]$LookbackHours = 1
)

$ErrorActionPreference = "Stop"
$cursorDirectory = Join-Path $env:LOCALAPPDATA "DeepTraceNexSolve"
$cursorPath = Join-Path $cursorDirectory "security-event-cursor.txt"
$eventRules = @{
    4624 = @{ Severity = "INFO"; Type = "Windows logon succeeded" }
    4625 = @{ Severity = "MEDIUM"; Type = "Windows logon failed" }
    4648 = @{ Severity = "MEDIUM"; Type = "Explicit credentials used" }
    4688 = @{ Severity = "INFO"; Type = "Process created" }
    1102 = @{ Severity = "CRITICAL"; Type = "Security audit log cleared" }
}

function Get-EventFields($Record) {
    $fields = @{}
    [xml]$xml = $Record.ToXml()
    foreach ($node in $xml.Event.EventData.Data) {
        if ($node.Name) { $fields[[string]$node.Name] = [string]$node.'#text' }
    }
    return $fields
}

$lastRecordId = -1
$since = (Get-Date).AddHours(-$LookbackHours)
if (Test-Path $cursorPath) {
    $parts = [IO.File]::ReadAllText($cursorPath).Trim().Split("|", 2)
    if ($parts.Count -eq 2) {
        [long]::TryParse($parts[0], [ref]$lastRecordId) | Out-Null
        $savedTime = [datetime]::MinValue
        if ([datetime]::TryParse($parts[1], [ref]$savedTime)) {
            $since = $savedTime.AddMinutes(-2)
        }
    }
}

try {
    $records = Get-WinEvent -FilterHashtable @{
        LogName = "Security"
        Id = @(4624, 4625, 4648, 4688, 1102)
        StartTime = $since
    } -ErrorAction Stop | Sort-Object RecordId
} catch {
    if ($_.FullyQualifiedErrorId -like "NoMatchingEventsFound,*" -or $_.Exception.Message -match "No events were found that match") {
        $records = @()
    } else {
        Write-Error "Could not read the Windows Security log. If Windows reports access denied, try opening PowerShell as Administrator. Details: $($_.Exception.Message)"
        exit 1
    }
}

$sent = 0
foreach ($record in $records) {
    if ([long]$record.RecordId -le $lastRecordId) { continue }
    $fields = Get-EventFields $record
    $rule = $eventRules[[int]$record.Id]
    $identity = $fields["TargetUserName"]
    if (-not $identity) { $identity = $fields["SubjectUserName"] }
    $process = $fields["NewProcessName"]
    if (-not $process) { $process = $fields["ProcessName"] }
    $ip = $fields["IpAddress"]
    if ($ip -in @("", "-", "::1", "127.0.0.1")) { $ip = $null }
    $details = @("Event ID $($record.Id)", "Record $($record.RecordId)")
    if ($identity) { $details += "Account $identity" }
    if ($process) { $details += "Process $process" }
    if ($ip) { $details += "Remote IP $ip" }
    $message = ($details -join " - ")
    if ($message.Length -gt 800) { $message = $message.Substring(0,800) }
    $payload = @{
        source = "Windows Security"
        event_type = $rule.Type
        severity = $rule.Severity
        message = $message
        source_ip = $ip
    } | ConvertTo-Json -Compress
    try {
        Invoke-RestMethod -Uri "$($ApiUrl.TrimEnd('/'))/events" -Method Post -ContentType "application/json" -Body $payload | Out-Null
        [IO.Directory]::CreateDirectory($cursorDirectory) | Out-Null
        $stamp = $record.TimeCreated.ToUniversalTime().ToString("o")
        [IO.File]::WriteAllText($cursorPath, "$($record.RecordId)|$stamp")
        $lastRecordId = [long]$record.RecordId
        $sent++
    } catch {
        Write-Error "Stopped at Security event $($record.RecordId). Check that the DeepTrace + NexSolve app is running. Details: $($_.Exception.Message)"
        exit 1
    }
}

Write-Host "DeepTrace received $sent new Windows Security event(s)."
if ($sent -eq 0) { Write-Host "No new matching events were found since $since." }