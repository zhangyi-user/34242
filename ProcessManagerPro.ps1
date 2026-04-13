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
    [switch]$All,
    [int]$History,
    [switch]$Tree,
    [switch]$Graph,
    [switch]$Health,
    [switch]$NoSave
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

$KnownVendors = @("Microsoft Corporation", "Google LLC", "NVIDIA Corporation", "Intel Corporation", "AMD Inc.")
$HistoryFile = Join-Path $PSScriptRoot "Process_History.csv"

function Save-HistoryData {
    param($Processes)
    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $historyData = $Processes | ForEach-Object {
        $cpuVal = if ($_.CPU -eq "<1") { 0 } else { $_.CPU }
        [PSCustomObject]@{
            Timestamp = $timestamp
            PID = $_.PID
            Name = $_.Name
            MemoryMB = $_.MemoryMB
            CPU = $cpuVal
        }
    }
    $historyData | Export-Csv -Path $HistoryFile -Append -Encoding UTF8 -NoTypeInformation
}

function Get-HistorySummary {
    param([int]$Days)
    if (-not (Test-Path $HistoryFile)) {
        Write-Host ""
        Write-Host "No history data available" -ForegroundColor Yellow
        return
    }
    $history = Import-Csv $HistoryFile -Encoding UTF8
    $cutoffDate = (Get-Date).AddDays(-$Days)
    $filtered = $history | Where-Object { [DateTime]$_.Timestamp -ge $cutoffDate }
    if ($filtered.Count -eq 0) {
        Write-Host ""
        Write-Host "No history in the past $Days days" -ForegroundColor Yellow
        return
    }
    $records = $filtered | Group-Object Timestamp | Sort-Object Name
    Write-Host ""
    Write-Host "========================================  HISTORY SUMMARY  ========================================" -ForegroundColor Cyan
    Write-Host "Time                Processes       Total Memory(MB)" -ForegroundColor Yellow
    Write-Host ("-" * 60)
    foreach ($record in $records) {
        $totalMem = [math]::Round(($record.Group | Measure-Object -Property MemoryMB -Sum).Sum, 2)
        Write-Host $record.Name $record.Count $totalMem
    }
    Write-Host ("-" * 60)
    Write-Host Total records: $($records.Count) -ForegroundColor Green
}

function Get-ProcessInfo {
    $wmiProcs = Get-CimInstance Win32_Process | Select-Object ProcessId, ParentProcessId, Name, ExecutablePath
    $procMap = @{}
    foreach ($wp in $wmiProcs) {
        $procMap[$wp.ProcessId] = $wp
    }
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

        $ppid = 0
        $vendor = "Unknown"
        $isSigned = $false
        $runMinutes = 0
        try {
            if ($procMap.ContainsKey($proc.Id)) {
                $ppid = $procMap[$proc.Id].ParentProcessId
            }
            if ($proc.StartTime) {
                $runMinutes = [math]::Round(((Get-Date) - $proc.StartTime).TotalMinutes, 2)
            }
        } catch {}

        $services = @()
        if ($procName -eq "svchost") {
            try {
                $services = Get-CimInstance Win32_Service | Where-Object { $_.ProcessId -eq $proc.Id } | Select-Object -ExpandProperty Name
            } catch {}
        }

        [PSCustomObject]@{
            PID = $proc.Id
            PPID = $ppid
            Name = $proc.ProcessName
            MemoryMB = $memMB
            CPU = if ($cpuTime -gt 0) { $cpuTime } else { "<1" }
            RunTime = if ($proc.StartTime) { ((Get-Date) - $proc.StartTime).ToString("dd\:hh\:mm") } else { "N/A" }
            RunMinutes = $runMinutes
            Category = $category
            Vendor = $vendor
            IsSigned = $isSigned
            Services = $services
            IsOrphan = -not $procMap.ContainsKey($ppid)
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

    Write-Host ""
    Write-Host "========================================  PROCESS LIST  ========================================" -ForegroundColor Cyan
    Write-Host PID      Process Name              Memory(MB)   CPU(min)   RunTime      Type -ForegroundColor Yellow
    Write-Host ("-" * 90)

    foreach ($p in $procs) {
        $color = switch ($p.Category) {
            "System Critical" { "Red" }
            "Background Service" { "Yellow" }
            default { "White" }
        }
        Write-Host $p.PID $p.Name $p.MemoryMB $p.CPU $p.RunTime $p.Category -ForegroundColor $color
    }

    Write-Host ("-" * 90)
    Write-Host Total: $($procs.Count) processes -ForegroundColor Green
}

function Show-ProcessTree {
    param([switch]$ExportGraph)
    $procs = Get-ProcessInfo
    $procDict = @{}
    foreach ($p in $procs) {
        $procDict[$p.PID] = $p
    }

    $children = @{}
    $rootPids = @()
    foreach ($p in $procs) {
        if ($p.PPID -eq 0 -or -not $procDict.ContainsKey($p.PPID)) {
            $rootPids += $p.PID
        } else {
            if (-not $children.ContainsKey($p.PPID)) {
                $children[$p.PPID] = @()
            }
            $children[$p.PPID] += $p.PID
        }
    }

    $output = @()
    function Print-Tree {
        param($procId, $prefix, $isLast)
        $p = $procDict[$procId]
        $node = if ($isLast) { "`--- " } else { "+--- " }
        $svcInfo = ""
        if ($p.Services.Count -gt 0) {
            $svcInfo = " - Services: " + ($p.Services -join ", ")
        }
        $orphanTag = if ($p.IsOrphan) { " [ORPHAN]" } else { "" }
        $line = $prefix + $node + $p.Name + " (PID:" + $p.PID + ")" + $svcInfo + $orphanTag
        $output += $line
        Write-Host $line
        if ($children.ContainsKey($procId)) {
            $childList = $children[$procId]
            for ($i = 0; $i -lt $childList.Count; $i++) {
                $newPrefix = $prefix + (if ($isLast) { "     " } else { "|    " })
                Print-Tree -procId $childList[$i] -prefix $newPrefix -isLast ($i -eq $childList.Count - 1)
            }
        }
    }

    Write-Host ""
    Write-Host "========================================  PROCESS TREE  ========================================" -ForegroundColor Cyan
    for ($i = 0; $i -lt $rootPids.Count; $i++) {
        Print-Tree -procId $rootPids[$i] -prefix "" -isLast ($i -eq $rootPids.Count - 1)
    }

    if ($ExportGraph) {
        $DesktopPath = [Environment]::GetFolderPath("Desktop")
        $filepath = Join-Path $DesktopPath "ProcessTree.txt"
        $output | Out-File -FilePath $filepath -Encoding UTF8
        Write-Host ""
        Write-Host Process tree exported to: $filepath -ForegroundColor Green
    }
}

function Show-TopMemory {
    param([int]$TopN)

    $procs = Get-ProcessInfo | Sort-Object -Property MemoryMB -Descending | Select-Object -First $TopN

    Write-Host ""
    Write-Host "========================================  TOP MEMORY USAGE  ========================================" -ForegroundColor Cyan
    Write-Host PID      Process Name              Memory(MB)     Type -ForegroundColor Yellow
    Write-Host ("-" * 65)

    $rank = 1
    foreach ($p in $procs) {
        $color = if ($p.Category -eq "System Critical") { "Red" } elseif ($p.Category -eq "Background Service") { "Yellow" } else { "White" }
        Write-Host "[$rank]" $p.PID $p.Name $p.MemoryMB $p.Category -ForegroundColor $color
        $rank++
    }

    $totalMem = ($procs | Measure-Object -Property MemoryMB -Sum).Sum
    Write-Host ("-" * 65)
    Write-Host Top$TopN Total Memory: $([math]::Round($totalMem, 2)) MB -ForegroundColor Green
}

function Show-CategorySummary {
    $procs = Get-ProcessInfo

    $totalCount = $procs.Count
    $totalMem = ($procs | Measure-Object -Property MemoryMB -Sum).Sum

    $system = $procs | Where-Object { $_.Category -eq "System Critical" }
    $service = $procs | Where-Object { $_.Category -eq "Background Service" }
    $user = $procs | Where-Object { $_.Category -eq "User Application" }

    Write-Host ""
    Write-Host "========================================  CATEGORY SUMMARY  ========================================" -ForegroundColor Cyan
    Write-Host Total Processes: $totalCount -ForegroundColor White
    Write-Host Total Memory: $([math]::Round($totalMem, 2)) MB -ForegroundColor White
    Write-Host ""

    Write-Host Type                  Count      Percent         Memory -ForegroundColor Yellow
    Write-Host ("-" * 60)

    if ($system.Count -gt 0) {
        $sysMem = ($system | Measure-Object -Property MemoryMB -Sum).Sum
        $sysPct = [math]::Round($system.Count / $totalCount * 100, 1)
        $sysMemPct = [math]::Round($sysMem / $totalMem * 100, 1)
        Write-Host System Critical       $system.Count      $sysPct          $sysMemPct -ForegroundColor Red
    }

    if ($service.Count -gt 0) {
        $svcMem = ($service | Measure-Object -Property MemoryMB -Sum).Sum
        $svcPct = [math]::Round($service.Count / $totalCount * 100, 1)
        $svcMemPct = [math]::Round($svcMem / $totalMem * 100, 1)
        Write-Host Background Service    $service.Count      $svcPct          $svcMemPct -ForegroundColor Yellow
    }

    if ($user.Count -gt 0) {
        $userMem = ($user | Measure-Object -Property MemoryMB -Sum).Sum
        $userPct = [math]::Round($user.Count / $totalCount * 100, 1)
        $userMemPct = [math]::Round($userMem / $totalMem * 100, 1)
        Write-Host User Application      $user.Count      $userPct          $userMemPct -ForegroundColor Green
    }

    Write-Host ("-" * 60)
}

function Get-HealthScore {
    param($Processes)

    $memByCategory = @{}
    foreach ($p in $Processes) {
        if (-not $memByCategory.ContainsKey($p.Category)) {
            $memByCategory[$p.Category] = @()
        }
        $memByCategory[$p.Category] += $p.MemoryMB
    }
    $categoryAvgMem = @{}
    foreach ($cat in $memByCategory.Keys) {
        $categoryAvgMem[$cat] = ($memByCategory[$cat] | Measure-Object -Average).Average
    }

    $scoredProcesses = $Processes | ForEach-Object {
        $p = $_
        $memScore = 30
        if ($categoryAvgMem.ContainsKey($p.Category) -and $categoryAvgMem[$p.Category] -gt 0) {
            $memRatio = $p.MemoryMB / $categoryAvgMem[$p.Category]
            if ($memRatio -le 1) { $memScore = 30 }
            elseif ($memRatio -le 1.5) { $memScore = 25 }
            elseif ($memRatio -le 2) { $memScore = 20 }
            else { $memScore = 10 }
        }

        $cpuScore = 30
        $cpuVal = if ($p.CPU -eq "<1") { 0.5 } else { [double]$p.CPU }
        if ($cpuVal -lt 5) { $cpuScore = 30 }
        elseif ($cpuVal -lt 20) { $cpuScore = 25 }
        elseif ($cpuVal -lt 60) { $cpuScore = 20 }
        else { $cpuScore = 10 }

        $runtimeScore = 20
        if ($p.RunMinutes -gt 1440) { $runtimeScore = 20 }
        elseif ($p.RunMinutes -gt 360) { $runtimeScore = 15 }
        elseif ($p.RunMinutes -gt 60) { $runtimeScore = 10 }
        else { $runtimeScore = 5 }

        $signScore = 10
        if ($p.IsSigned) {
            if ($KnownVendors -contains $p.Vendor) { $signScore = 20 }
            else { $signScore = 15 }
        }

        $total = $memScore + $cpuScore + $runtimeScore + $signScore

        $grade = "Critical"
        if ($total -ge 90) { $grade = "Excellent" }
        elseif ($total -ge 70) { $grade = "Good" }
        elseif ($total -ge 50) { $grade = "Warning" }

        $advice = @()
        if ($memScore -le 20) { $advice += "High memory" }
        if ($cpuScore -le 20) { $advice += "High CPU" }
        if ($signScore -le 10) { $advice += "Not signed" }

        [PSCustomObject]@{
            PID = $p.PID
            Name = $p.Name
            MemoryScore = $memScore
            CPUScore = $cpuScore
            RuntimeScore = $runtimeScore
            SignScore = $signScore
            TotalScore = $total
            Grade = $grade
            Advice = $advice
        }
    }

    return $scoredProcesses
}

function Show-HealthReport {
    $procs = Get-ProcessInfo
    $scored = Get-HealthScore -Processes $procs

    $systemScore = [math]::Round(($scored | Measure-Object -Property TotalScore -Average).Average, 1)

    Write-Host ""
    Write-Host "========================================  HEALTH ASSESSMENT  ========================================" -ForegroundColor Cyan
    Write-Host ""
    Write-Host System Health Score: $systemScore/100 -ForegroundColor Cyan

    $sysGrade = if ($systemScore -ge 90) { "Excellent" } elseif ($systemScore -ge 70) { "Good" } elseif ($systemScore -ge 50) { "Warning" } else { "Critical" }
    Write-Host Health Grade: $sysGrade
    Write-Host ""

    Write-Host PID      Process Name              Score      Grade           Advice -ForegroundColor Yellow
    Write-Host ("-" * 100)

    foreach ($s in ($scored | Sort-Object TotalScore | Select-Object -First 15)) {
        $color = if ($s.TotalScore -ge 70) { "Green" } elseif ($s.TotalScore -ge 50) { "Yellow" } else { "Red" }
        $adviceStr = ""
        if ($s.Advice.Count -gt 0) {
            $adviceStr = $s.Name + ": " + ($s.Advice -join ", ")
        }
        Write-Host $s.PID $s.Name $s.TotalScore $s.Grade $adviceStr -ForegroundColor $color
    }
    Write-Host ("-" * 100)
}

function Export-Report {
    $DesktopPath = [Environment]::GetFolderPath("Desktop")
    $filepath = Join-Path $DesktopPath "Process_Report.txt"
    $procs = Get-ProcessInfo
    $procs | Out-File -FilePath $filepath -Encoding UTF8
    Write-Host ""
    Write-Host Report saved to: $filepath -ForegroundColor Green
}

$allProcs = Get-ProcessInfo

if (-not $NoSave) {
    Save-HistoryData -Processes $allProcs
}

if ($History -gt 0) {
    Get-HistorySummary -Days $History
}

if ($Tree) {
    Show-ProcessTree
}

if ($Graph) {
    Show-ProcessTree -ExportGraph
}

if ($Health) {
    Show-HealthReport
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
} elseif (-not $History -and -not $Tree -and -not $Graph -and -not $Health) {
    Show-CategorySummary
    Show-TopMemory -TopN 10
}
