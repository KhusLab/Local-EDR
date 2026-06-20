Set-StrictMode -Version Latest

$HostName = "127.0.0.1"
$Port = 8765
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$StaticRoot = Join-Path $Root "static"
$DataRoot = Join-Path $Root "data"
$EventsPath = Join-Path $DataRoot "events.jsonl"
$AlertsPath = Join-Path $DataRoot "alerts.jsonl"

New-Item -ItemType Directory -Force -Path $DataRoot | Out-Null

function Get-UtcNow {
    return [DateTime]::UtcNow.ToString("o")
}

function Write-TextResponse {
    param($Stream, [string]$Text, [string]$ContentType = "text/plain; charset=utf-8", [int]$StatusCode = 200)
    $Bytes = [Text.Encoding]::UTF8.GetBytes($Text)
    Write-BytesResponse -Stream $Stream -Bytes $Bytes -ContentType $ContentType -StatusCode $StatusCode
}

function Write-JsonResponse {
    param($Stream, $Value, [int]$StatusCode = 200)
    Write-TextResponse -Stream $Stream -Text ($Value | ConvertTo-Json -Depth 10) -ContentType "application/json; charset=utf-8" -StatusCode $StatusCode
}

function Write-BytesResponse {
    param($Stream, [byte[]]$Bytes, [string]$ContentType, [int]$StatusCode = 200)
    $Reason = if ($StatusCode -eq 200) { "OK" } elseif ($StatusCode -eq 404) { "Not Found" } else { "Error" }
    $Header = "HTTP/1.1 $StatusCode $Reason`r`nContent-Type: $ContentType`r`nContent-Length: $($Bytes.Length)`r`nConnection: close`r`n`r`n"
    $HeaderBytes = [Text.Encoding]::ASCII.GetBytes($Header)
    try {
        $Stream.Write($HeaderBytes, 0, $HeaderBytes.Length)
        $Stream.Write($Bytes, 0, $Bytes.Length)
    }
    catch [IO.IOException] {
        return
    }
    catch [ObjectDisposedException] {
        return
    }
    catch {
        return
    }
}

function Read-JsonLines {
    param([string]$Path, [int]$Limit = 100)
    if (-not (Test-Path $Path)) {
        return @()
    }

    $Lines = @(Get-Content -Path $Path -Tail $Limit -ErrorAction SilentlyContinue)
    [array]::Reverse($Lines)
    return @($Lines | Where-Object { $_.Trim().Length -gt 0 } | ForEach-Object { $_ | ConvertFrom-Json })
}

function New-Alert {
    param(
        [int]$EventId,
        [string]$RuleId,
        [string]$Title,
        [string]$Severity,
        [string]$Description,
        [string]$Evidence
    )

    return [pscustomobject]@{
        id = [guid]::NewGuid().ToString()
        created_at = Get-UtcNow
        event_id = $EventId
        rule_id = $RuleId
        title = $Title
        severity = $Severity
        description = $Description
        evidence = $Evidence
    }
}

function Invoke-Detections {
    param($Event, [int]$EventId)

    if ($Event.type -ne "process") {
        return @()
    }

    $Name = [string]$Event.data.name
    $CommandLine = [string]$Event.data.command_line
    $Executable = [string]$Event.data.executable
    $Haystack = "$Name $CommandLine $Executable"
    $Alerts = @()

    if ($Haystack -match "(?i)\bpowershell(?:\.exe)?\b.*\s-(?:enc|encodedcommand)\b") {
        $Alerts += New-Alert $EventId "PROC-001" "PowerShell encoded command" "high" "PowerShell encoded commands are often used to hide script contents." ($CommandLine.Trim())
    }

    if ($Haystack -match "(?i)\b(certutil|bitsadmin|curl|wget)\b.*https?://") {
        $Alerts += New-Alert $EventId "PROC-002" "Command-line download utility" "medium" "A command-line tool appears to be downloading content over HTTP." ($CommandLine.Trim())
    }

    if ($Haystack -match "(?i)\b(powershell|wscript|cscript|python|mshta|cmd)(?:\.exe)?\b.*\\(temp|tmp|appdata\\local\\temp)\\") {
        $Evidence = if ($CommandLine.Trim()) { $CommandLine.Trim() } else { $Executable.Trim() }
        $Alerts += New-Alert $EventId "PROC-003" "Script launched from a temporary folder" "medium" "Scripts running from temporary user folders are worth reviewing." $Evidence
    }

    if ($Haystack -match "(?i)\bregsvr32(?:\.exe)?\b.*https?://") {
        $Alerts += New-Alert $EventId "PROC-004" "Regsvr32 remote script pattern" "high" "Regsvr32 with a remote URL is a known suspicious execution pattern." ($CommandLine.Trim())
    }

    if ($Haystack -match "(?i)\brundll32(?:\.exe)?\b.*(javascript:|mshtml|url\.dll)") {
        $Alerts += New-Alert $EventId "PROC-005" "Rundll32 script execution pattern" "high" "Rundll32 is being used with script-related arguments." ($CommandLine.Trim())
    }

    return $Alerts
}

function Save-Event {
    param($Event)

    $EventId = [int](([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()) % [int]::MaxValue)
    $Record = [pscustomobject]@{
        id = $EventId
        observed_at = [string]$Event.observed_at
        host = [string]$Event.host
        type = [string]$Event.type
        data = $Event.data
    }

    Add-Content -Path $EventsPath -Value ($Record | ConvertTo-Json -Compress -Depth 10)

    $Alerts = @(Invoke-Detections -Event $Record -EventId $EventId)
    foreach ($Alert in $Alerts) {
        Add-Content -Path $AlertsPath -Value ($Alert | ConvertTo-Json -Compress -Depth 10)
    }

    return $Alerts.Count
}

function Send-File {
    param($Stream, [string]$Path, [string]$ContentType)
    if (-not (Test-Path $Path)) {
        Write-TextResponse -Stream $Stream -Text "Not found" -StatusCode 404
        return
    }

    $Bytes = [IO.File]::ReadAllBytes($Path)
    Write-BytesResponse -Stream $Stream -Bytes $Bytes -ContentType $ContentType
}

$Listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Parse($HostName), $Port)
$Listener.Start()

Write-Host "Local EDR server listening at http://$HostName`:$Port"
Write-Host "Press Ctrl+C to stop."

try {
    while ($true) {
        $Client = $Listener.AcceptTcpClient()
        $Stream = $Client.GetStream()
        $Reader = [IO.StreamReader]::new($Stream, [Text.Encoding]::UTF8, $false, 4096, $true)
        try {
            $RequestLine = $Reader.ReadLine()
            if ([string]::IsNullOrWhiteSpace($RequestLine)) {
                continue
            }

            $Parts = $RequestLine.Split(" ")
            if ($Parts.Count -lt 2) {
                Write-TextResponse -Stream $Stream -Text "Bad request" -StatusCode 400
                continue
            }
            $Method = $Parts[0]
            $Path = $Parts[1].Split("?")[0]
            $Headers = @{}

            while ($true) {
                $Line = $Reader.ReadLine()
                if ([string]::IsNullOrEmpty($Line)) {
                    break
                }
                $Index = $Line.IndexOf(":")
                if ($Index -gt 0) {
                    $Headers[$Line.Substring(0, $Index).Trim().ToLowerInvariant()] = $Line.Substring($Index + 1).Trim()
                }
            }

            if ($Method -eq "GET" -and $Path -eq "/") {
                Send-File $Stream (Join-Path $StaticRoot "index.html") "text/html; charset=utf-8"
            }
            elseif ($Method -eq "GET" -and $Path -eq "/styles.css") {
                Send-File $Stream (Join-Path $StaticRoot "styles.css") "text/css; charset=utf-8"
            }
            elseif ($Method -eq "GET" -and $Path -eq "/app.js") {
                Send-File $Stream (Join-Path $StaticRoot "app.js") "application/javascript; charset=utf-8"
            }
            elseif ($Method -eq "GET" -and $Path -eq "/api/events") {
                Write-JsonResponse $Stream @{ events = @(Read-JsonLines $EventsPath 100) }
            }
            elseif ($Method -eq "GET" -and $Path -eq "/api/alerts") {
                Write-JsonResponse $Stream @{ alerts = @(Read-JsonLines $AlertsPath 100) }
            }
            elseif ($Method -eq "POST" -and $Path -eq "/api/events") {
                $ContentLength = if ($Headers.ContainsKey("content-length")) { [int]$Headers["content-length"] } else { 0 }
                $Buffer = New-Object char[] $ContentLength
                $Read = 0
                while ($Read -lt $ContentLength) {
                    $Read += $Reader.Read($Buffer, $Read, $ContentLength - $Read)
                }
                $Body = -join $Buffer
                $Payload = $Body | ConvertFrom-Json
                $Events = if ($Payload -is [array]) { $Payload } else { @($Payload) }
                $Saved = 0
                $AlertCount = 0

                foreach ($Event in $Events) {
                    if ($null -ne $Event.observed_at -and $null -ne $Event.host -and $null -ne $Event.type -and $null -ne $Event.data) {
                        $Saved += 1
                        $AlertCount += Save-Event $Event
                    }
                }

                Write-JsonResponse $Stream @{ saved = $Saved; alerts = $AlertCount }
            }
            else {
                Write-TextResponse -Stream $Stream -Text "Not found" -StatusCode 404
            }
        }
        catch {
            try {
                Write-JsonResponse $Stream @{ error = $_.Exception.Message } 500
            }
            catch [IO.IOException] {
                continue
            }
            catch [ObjectDisposedException] {
                continue
            }
        }
        finally {
            $Reader.Close()
            $Stream.Close()
            $Client.Close()
        }
    }
}
finally {
    $Listener.Stop()
}
