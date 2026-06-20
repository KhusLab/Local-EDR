param(
    [string]$ServerUrl = "http://127.0.0.1:8765/api/events",
    [int]$IntervalSeconds = 10
)

Set-StrictMode -Version Latest

function Get-UtcNow {
    return [DateTime]::UtcNow.ToString("o")
}

function Get-ProcessEvents {
    $ObservedAt = Get-UtcNow
    $HostName = $env:COMPUTERNAME

    return @(Get-CimInstance Win32_Process | ForEach-Object {
        [pscustomobject]@{
            observed_at = $ObservedAt
            host = $HostName
            type = "process"
            data = [pscustomobject]@{
                pid = $_.ProcessId
                parent_pid = $_.ParentProcessId
                name = $_.Name
                command_line = $_.CommandLine
                executable = $_.ExecutablePath
            }
        }
    })
}

Write-Host "Local EDR agent started. Press Ctrl+C to stop."

while ($true) {
    try {
        $Events = @(Get-ProcessEvents)
        $Body = $Events | ConvertTo-Json -Depth 10
        $Response = Invoke-RestMethod -Method Post -Uri $ServerUrl -Body $Body -ContentType "application/json"
        Write-Host "Sent $($Events.Count) process events. Alerts created: $($Response.alerts)"
    }
    catch {
        Write-Host "Agent warning: $($_.Exception.Message)"
    }

    Start-Sleep -Seconds $IntervalSeconds
}
