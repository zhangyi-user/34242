<#
.SYNOPSIS
    Process Manager Pro - Windows Command Line Process Management Tool
.DESCRIPTION
    Monitor, analyze and view system process information (read-only)
#>

param(
    [string]$Search,
    [int]$TopMemory = 10,
    [switch]$Report,
    [switch]$All
)

$ComputerName = $env:COMPUTERNAME
$OSVersion = (Get-CimInstance Win32_OperatingSystem).Caption

$SystemProcesses = @(
    "System", "Idle", "smss", "csrss", "wininit", "services", "lsass",
    "svchost", "winlogon", "dwm", "fontdrvhost", "sihost", "ctfmon",
    "RuntimeBroker", "SecurityHealthService", "MsMpEng", "NisSrv"
)

$ServiceProcesses = @(
    "wuauserv", "BITS", "Spooler", "W32Time", "Dhcp", "Dnscache",
    "EventLog", "PlugPlay", "ProfSvc", "SamSs", "LanmanServer", "LanmanWorkstation"
)

function Get-ProcessInfo {
    $processes = Get-Process | Where-Object { $_.Id -ne 0 } | ForEach-Object {
        $proc = $_
        $cpuTime = 0
        try {
            $cpuTime = [math]::Round(($proc.CPU / 1000) / 60, 2)
        } catch {}

        $memMB = [math]::Round($proc.WorkingSet64 / 1MB, 2)

        $category = "User Application"
        $procName = $proc.ProcessName.ToLower()

        foreach ($sys in $SystemProcesses) {
            if ($procName -eq $sys.ToLower()) {
                $category = "System Critical"
                break
            }
        }

        if ($category -eq "User Application") {
            foreach ($svc in $ServiceProcesses) {
                if ($procName -eq $svc.ToLower()) {
                    $category = "Background Service"
                    break
                }
            }
        }

        if ($procName -like "*service*" -or $procName -like "*update*" -or $procName -like "*helper*") {
            if ($category -eq "User Application") {
                $category = "Background Service"
            }
        }

        [PSCustomObject]@{
            PID = $proc.Id
            Name = $proc.ProcessName
            MemoryMB = $memMB
            CPU = if ($cpuTime -gt 0) { $cpuTime } else { "<1" }
            RunTime = if ($proc.StartTime) { ((Get-Date) - $proc.StartTime).ToString("dd\:hh\:mm") } else { "N/A" }
            Category = $category
        }
    }

    return $processes
}

function Show-AllProcesses {
    param([string]$SearchFilter)

    $procs = Get-ProcessInfo

    if ($SearchFilter) {
        $procs = $procs | Where-Object { $_.Name -like "*$SearchFilter*" }
    }

    Write-Host "`n========================================  Process List  ========================================" -ForegroundColor Cyan
    Write-Host ("{0,-8} {1,-25} {2,-12} {3,-10} {4,-12} {5}" -f "PID", "Process Name", "Memory(MB)", "CPU(min)", "RunTime", "Type") -ForegroundColor Yellow
    Write-Host ("-" * 90)

    foreach ($p in $procs) {
        $color = switch ($p.Category) {
            "System Critical" { "Red" }
            "Background Service" { "Yellow" }
            default { "White" }
        }
        Write-Host ("{0,-8} {1,-25} {2,-12} {3,-10} {4,-12} {5}" -f $p.PID, $p.Name, $p.MemoryMB, $p.CPU, $p.RunTime, $p.Category) -ForegroundColor $color
    }

    Write-Host ("-" * 90)
    Write-Host "Total: $($procs.Count) processes" -ForegroundColor Green
}

function Show-TopMemory {
    param([int]$TopN)

    $procs = Get-ProcessInfo | Sort-Object -Property MemoryMB -Descending | Select-Object -First $TopN

    Write-Host "`n========================================  Top $N Memory Usage  ========================================" -ForegroundColor Cyan
    Write-Host ("{0,-8} {1,-25} {2,-15} {3}" -f "PID", "Process Name", "Memory(MB)", "Type") -ForegroundColor Yellow
    Write-Host ("-" * 65)

    $rank = 1
    foreach ($p in $procs) {
        $color = if ($p.Category -eq "System Critical") { "Red" } elseif ($p.Category -eq "Background Service") { "Yellow" } else { "White" }
        Write-Host ("[{0}] {1,-6} {2,-25} {3,-15} {4}" -f $rank, $p.PID, $p.Name, $p.MemoryMB, $p.Category) -ForegroundColor $color
        $rank++
    }

    $totalMem = ($procs | Measure-Object -Property MemoryMB -Sum).Sum
    Write-Host ("-" * 65)
    Write-Host "Top$TopN Total Memory: $([math]::Round($totalMem, 2)) MB" -ForegroundColor Green
}

function Show-CategorySummary {
    $procs = Get-ProcessInfo

    $totalCount = $procs.Count
    $totalMem = ($procs | Measure-Object -Property MemoryMB -Sum).Sum

    $system = $procs | Where-Object { $_.Category -eq "System Critical" }
    $service = $procs | Where-Object { $_.Category -eq "Background Service" }
    $user = $procs | Where-Object { $_.Category -eq "User Application" }

    Write-Host "`n========================================  Category Summary  ========================================" -ForegroundColor Cyan
    Write-Host "Total Processes: $totalCount" -ForegroundColor White
    Write-Host "Total Memory: $([math]::Round($totalMem, 2)) MB" -ForegroundColor White
    Write-Host ""

    Write-Host ("{0,-20} {1,-10} {2,-15} {3,-15}" -f "Type", "Count", "Percent", "Memory%") -ForegroundColor Yellow
    Write-Host ("-" * 60)

    if ($system.Count -gt 0) {
        $sysMem = ($system | Measure-Object -Property MemoryMB -Sum).Sum
        $sysPercent = [math]::Round($system.Count / $totalCount * 100, 1)
        $sysMemPercent = [math]::Round($sysMem / $totalMem * 100, 1)
        Write-Host ("{0,-20} {1,-10} {2,-15} {3,-15}" -f "System Critical", $system.Count, "$sysPercent%", "$sysMemPercent%") -ForegroundColor Red
    }

    if ($service.Count -gt 0) {
        $svcMem = ($service | Measure-Object -Property MemoryMB -Sum).Sum
        $svcPercent = [math]::Round($service.Count / $totalCount * 100, 1)
        $svcMemPercent = [math]::Round($svcMem / $totalMem * 100, 1)
        Write-Host ("{0,-20} {1,-10} {2,-15} {3,-15}" -f "Background Service", $service.Count, "$svcPercent%", "$svcMemPercent%") -ForegroundColor Yellow
    }

    if ($user.Count -gt 0) {
        $userMem = ($user | Measure-Object -Property MemoryMB -Sum).Sum
        $userPercent = [math]::Round($user.Count / $totalCount * 100, 1)
        $userMemPercent = [math]::Round($userMem / $totalMem * 100, 1)
        Write-Host ("{0,-20} {1,-10} {2,-15} {3,-15}" -f "User Application", $user.Count, "$userPercent%", "$userMemPercent%") -ForegroundColor Green
    }

    Write-Host ("-" * 60)
}

function Export-Report {
    $DesktopPath = [Environment]::GetFolderPath("Desktop")
    $timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
    $filename = "ProcessMonitor_${ComputerName}_${timestamp}.txt"
    $filepath = Join-Path $DesktopPath $filename

    $procs = Get-ProcessInfo

    $totalCount = $procs.Count
    $totalMem = ($procs | Measure-Object -Property MemoryMB -Sum).Sum

    $system = $procs | Where-Object { $_.Category -eq "System Critical" }
    $service = $procs | Where-Object { $_.Category -eq "Background Service" }
    $user = $procs | Where-Object { $_.Category -eq "User Application" }

    $topMem = $procs | Sort-Object -Property MemoryMB -Descending | Select-Object -First 10

    $lines = @()
    $lines += "========================================"
    $lines += "     Process Monitor Report - $ComputerName"
    $lines += "========================================"
    $lines += ""
    $lines += "Generate Time: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
    $lines += "Computer Name: $ComputerName"
    $lines += "OS: $OSVersion"
    $lines += ""
    $lines += "----------------------------------------"
    $lines += "Basic Information"
    $lines += "----------------------------------------"
    $lines += "Total Processes: $totalCount"
    $lines += "Total Memory: $([math]::Round($totalMem, 2)) MB"
    $lines += ""
    $lines += "----------------------------------------"
    $lines += "Category Summary"
    $lines += "----------------------------------------"
    $sysPercent = [math]::Round($system.Count / $totalCount * 100, 1)
    $svcPercent = [math]::Round($service.Count / $totalCount * 100, 1)
    $userPercent = [math]::Round($user.Count / $totalCount * 100, 1)
    $lines += "System Critical: $($system.Count) ($sysPercent%)"
    $lines += "Background Service: $($service.Count) ($svcPercent%)"
    $lines += "User Application: $($user.Count) ($userPercent%)"
    $lines += ""
    $lines += "----------------------------------------"
    $lines += "Top 10 Memory Usage"
    $lines += "----------------------------------------"
    $lines += ""

    $rank = 1
    foreach ($p in $topMem) {
        $lines += "[$rank] $($p.Name) (PID: $($p.PID))"
        $lines += "    Memory: $($p.MemoryMB) MB | Type: $($p.Category)"
        $rank++
    }

    $lines += ""
    $lines += "----------------------------------------"
    $lines += "Full Process List"
    $lines += "----------------------------------------"
    $lines += ""

    foreach ($p in $procs) {
        $lines += "$($p.PID)`t$($p.Name)`t$($p.MemoryMB) MB`t$($p.CPU) min`t$($p.RunTime)`t$($p.Category)"
    }

    $lines | Out-File -FilePath $filepath -Encoding UTF8

    Write-Host "`nReport generated: $filepath" -ForegroundColor Green
}

if ($Report) {
    Show-CategorySummary
    Show-TopMemory -TopN $TopMemory
    Export-Report
} elseif ($TopMemory -ne 10 -or $Search) {
    Show-CategorySummary
    Show-TopMemory -TopN $TopMemory
    if ($Search) {
        Show-AllProcesses -SearchFilter $Search
    }
} elseif ($All) {
    Show-CategorySummary
    Show-AllProcesses
} else {
    Show-CategorySummary
    Show-TopMemory -TopN 10
}
