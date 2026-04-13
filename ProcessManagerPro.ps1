<#
.SYNOPSIS
    Process Manager Pro - Windows Command Line Process Management Tool
.DESCRIPTION
    Monitor, analyze and view system process information (read-only)
    New Features:
    1. Historical Trend Analysis - Auto recording, trend comparison, peak warning, time range filtering
    2. Process Dependency Graph - Parent-child tree structure, service dependency labeling, orphan process identification
    3. Process Health Score - Multi-dimensional scoring, health levels, system comprehensive score
#>

param(
    [string]$Search,
    [int]$TopMemory = 10,
    [switch]$Report,
    [switch]$All,
    [string]$History,
    [switch]$Graph,
    [switch]$Health
)

$ComputerName = $env:COMPUTERNAME
$OSVersion = (Get-CimInstance Win32_OperatingSystem).Caption

# History data file path
$HistoryFilePath = Join-Path $PSScriptRoot "ProcessHistory.csv"

$SystemProcesses = @(
    "System", "Idle", "smss", "csrss", "wininit", "services", "lsass",
    "svchost", "winlogon", "dwm", "fontdrvhost", "sihost", "ctfmon",
    "RuntimeBroker", "SecurityHealthService", "MsMpEng", "NisSrv"
)

$ServiceProcesses = @(
    "wuauserv", "BITS", "Spooler", "W32Time", "Dhcp", "Dnscache",
    "EventLog", "PlugPlay", "ProfSvc", "SamSs", "LanmanServer", "LanmanWorkstation"
)

# ==================== Historical Trend Analysis ====================

function Save-ProcessHistory {
    $procs = Get-ProcessInfo
    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    
    $historyData = $procs | ForEach-Object {
        [PSCustomObject]@{
            Timestamp = $timestamp
            PID = $_.PID
            Name = $_.Name
            MemoryMB = $_.MemoryMB
            CPU = $_.CPU
            RunTime = $_.RunTime
            Category = $_.Category
        }
    }
    
    $fileExists = Test-Path $HistoryFilePath
    $historyData | Export-Csv -Path $HistoryFilePath -NoTypeInformation -Append -Encoding UTF8
}

function Get-ProcessHistory {
    param([int]$Days = 7)
    
    if (-not (Test-Path $HistoryFilePath)) {
        return $null
    }
    
    $allHistory = Import-Csv -Path $HistoryFilePath
    $cutoffDate = (Get-Date).AddDays(-$Days)
    
    return $allHistory | Where-Object { 
        [datetime]$_.Timestamp -gt $cutoffDate 
    }
}

function Show-TrendAnalysis {
    param([int]$Days = 7)
    
    $history = Get-ProcessHistory -Days $Days
    
    if (-not $history) {
        Write-Host "`nNo historical data available. Please run the tool to collect data first." -ForegroundColor Yellow
        return
    }
    
    Write-Host "`n========================================  Historical Trend Analysis ($Days days)  ========================================" -ForegroundColor Cyan
    
    # Get current data
    $currentProcs = Get-ProcessInfo
    
    # Calculate historical averages
    $historyGroups = $history | Group-Object -Property Name
    
    Write-Host "`nProcess Resource Change Comparison (Current vs Historical Average):" -ForegroundColor Yellow
    Write-Host ("{0,-25} {1,-15} {2,-15} {3,-15} {4}" -f "Process Name", "Current Mem", "Historical Avg", "Change", "Change %") -ForegroundColor Gray
    Write-Host ("-" * 90)
    
    foreach ($proc in ($currentProcs | Sort-Object MemoryMB -Descending | Select-Object -First 15)) {
        $procName = $proc.Name
        $currentMem = $proc.MemoryMB
        
        $histData = $history | Where-Object { $_.Name -eq $procName }
        
        if ($histData) {
            $avgMem = ($histData | Measure-Object -Property MemoryMB -Average).Average
            $change = $currentMem - $avgMem
            $changePercent = if ($avgMem -gt 0) { [math]::Round(($change / $avgMem) * 100, 1) } else { 0 }
            
            $changeStr = if ($change -ge 0) { "+$([math]::Round($change, 1))MB" } else { "$([math]::Round($change, 1))MB" }
            $percentStr = if ($changePercent -ge 0) { "+$changePercent%" } else { "$changePercent%" }
            
            # Peak warning: exceeds historical average by 50%
            $warning = ""
            $color = "White"
            if ($changePercent -gt 50) {
                $warning = " [WARN]"
                $color = "Red"
            } elseif ($changePercent -gt 20) {
                $color = "Yellow"
            }
            
            Write-Host ("{0,-25} {1,-15} {2,-15} {3,-15} {4}{5}" -f $procName, "$currentMem MB", "$([math]::Round($avgMem, 1)) MB", $changeStr, $percentStr, $warning) -ForegroundColor $color
        }
    }
    
    Write-Host ("-" * 90)
}

function Show-HistorySummary {
    param([int]$Days = 7)
    
    $history = Get-ProcessHistory -Days $Days
    
    if (-not $history) {
        Write-Host "`nNo historical data available." -ForegroundColor Yellow
        return
    }
    
    Write-Host "`n========================================  History Summary ($Days days)  ========================================" -ForegroundColor Cyan
    
    $recordCount = $history.Count
    $uniqueDates = ($history | Select-Object -ExpandProperty Timestamp | ForEach-Object { ([datetime]$_).ToString("yyyy-MM-dd") } | Select-Object -Unique).Count
    $uniqueProcs = ($history | Select-Object -ExpandProperty Name -Unique).Count
    
    Write-Host "Total Records: $recordCount" -ForegroundColor White
    Write-Host "Monitoring Days: $uniqueDates" -ForegroundColor White
    Write-Host "Processes Tracked: $uniqueProcs" -ForegroundColor White
    
    # Top memory peak processes
    Write-Host "`nTop 5 Memory Peak Processes:" -ForegroundColor Yellow
    $peakProcs = $history | Sort-Object {[double]$_.MemoryMB} -Descending | Select-Object -First 5
    $rank = 1
    foreach ($p in $peakProcs) {
        Write-Host "  [$rank] $($p.Name) - $($p.MemoryMB) MB ($($p.Timestamp))" -ForegroundColor White
        $rank++
    }
}

# ==================== Process Dependency Graph ====================

function Get-ProcessTree {
    $processes = Get-CimInstance Win32_Process | Select-Object ProcessId, ParentProcessId, Name, CommandLine
    $processHash = @{}
    
    foreach ($proc in $processes) {
        $processHash[$proc.ProcessId] = $proc
    }
    
    return $processHash
}

function Get-ServiceInSvchost {
    param([int]$ProcessId)
    
    try {
        $services = Get-CimInstance -ClassName Win32_Service -Filter "ProcessId = $ProcessId" | Select-Object -ExpandProperty Name
        if ($services) {
            return $services -join ", "
        }
    } catch {}
    return $null
}

function Show-ProcessTree {
    Write-Host "`n========================================  Process Dependency Graph  ========================================" -ForegroundColor Cyan
    
    $processes = Get-CimInstance Win32_Process | Select-Object ProcessId, ParentProcessId, Name
    $procHash = @{}
    $children = @{}
    
    foreach ($proc in $processes) {
        $procHash[$proc.ProcessId] = $proc
        if (-not $children.ContainsKey($proc.ParentProcessId)) {
            $children[$proc.ParentProcessId] = @()
        }
        $children[$proc.ParentProcessId] += $proc
    }
    
    # Find root processes (no parent or parent doesn't exist)
    $rootProcs = $processes | Where-Object { 
        $_.ParentProcessId -eq 0 -or 
        $_.ParentProcessId -eq $_.ProcessId -or
        -not $procHash.ContainsKey($_.ParentProcessId)
    }
    
    Write-Host "`nProcess Tree Structure:" -ForegroundColor Yellow
    
    $orphanProcs = @()
    
    foreach ($root in ($rootProcs | Sort-Object ProcessId)) {
        if ($root.ProcessId -eq 0) { continue }
        
        $isOrphan = ($root.ParentProcessId -ne 0 -and $root.ParentProcessId -ne $root.ProcessId -and -not $procHash.ContainsKey($root.ParentProcessId))
        
        if ($isOrphan) {
            $orphanProcs += $root
        }
        
        Show-ProcessNode -Process $root -Children $children -Level 0 -ProcHash $procHash -IsOrphan $isOrphan
    }
    
    # Display orphan process summary
    if ($orphanProcs.Count -gt 0) {
        Write-Host "`n[Orphan Processes] Total: $($orphanProcs.Count):" -ForegroundColor Red
        foreach ($orphan in $orphanProcs) {
            Write-Host "  - $($orphan.Name) (PID: $($orphan.ProcessId), Original Parent: $($orphan.ParentProcessId))" -ForegroundColor DarkRed
        }
    }
}

function Show-ProcessNode {
    param($Process, $Children, $Level, $ProcHash, [bool]$IsOrphan = $false)
    
    $indent = "  " * $Level
    $branch = if ($Level -eq 0) { "" } else { "+-- " }
    $orphanMark = if ($IsOrphan) { " [ORPHAN]" } else { "" }
    
    # Get service info (for svchost and other container processes)
    $serviceInfo = ""
    if ($Process.Name -eq "svchost.exe") {
        $services = Get-ServiceInSvchost -ProcessId $Process.ProcessId
        if ($services) {
            $serviceInfo = " [Services: $services]"
        }
    }
    
    $color = switch ($Level) {
        0 { "White" }
        1 { "Cyan" }
        2 { "Gray" }
        default { "DarkGray" }
    }
    
    if ($IsOrphan) { $color = "Red" }
    
    Write-Host "$indent$branch$($Process.Name) (PID: $($Process.ProcessId))$serviceInfo$orphanMark" -ForegroundColor $color
    
    # Recursively display child processes
    if ($children.ContainsKey($Process.ProcessId)) {
        foreach ($child in ($children[$Process.ProcessId] | Sort-Object ProcessId)) {
            Show-ProcessNode -Process $child -Children $children -Level ($Level + 1) -ProcHash $ProcHash
        }
    }
}

function Export-ProcessGraph {
    $DesktopPath = [Environment]::GetFolderPath("Desktop")
    $timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
    $filename = "ProcessTree_${timestamp}.txt"
    $filepath = Join-Path $DesktopPath $filename
    
    $processes = Get-CimInstance Win32_Process | Select-Object ProcessId, ParentProcessId, Name
    $procHash = @{}
    $children = @{}
    
    foreach ($proc in $processes) {
        $procHash[$proc.ProcessId] = $proc
        if (-not $children.ContainsKey($proc.ParentProcessId)) {
            $children[$proc.ParentProcessId] = @()
        }
        $children[$proc.ParentProcessId] += $proc
    }
    
    $lines = @()
    $lines += "========================================"
    $lines += "     Process Dependency Graph"
    $lines += "========================================"
    $lines += "Generated: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
    $lines += ""
    
    $rootProcs = $processes | Where-Object { 
        $_.ParentProcessId -eq 0 -or 
        $_.ParentProcessId -eq $_.ProcessId -or
        -not $procHash.ContainsKey($_.ParentProcessId)
    }
    
    $orphanProcs = @()
    
    foreach ($root in ($rootProcs | Sort-Object ProcessId)) {
        if ($root.ProcessId -eq 0) { continue }
        
        $isOrphan = ($root.ParentProcessId -ne 0 -and $root.ParentProcessId -ne $root.ProcessId -and -not $procHash.ContainsKey($root.ParentProcessId))
        if ($isOrphan) { $orphanProcs += $root }
        
        Export-ProcessNodeText -Process $root -Children $children -Level 0 -Lines ([ref]$lines) -IsOrphan $isOrphan
    }
    
    if ($orphanProcs.Count -gt 0) {
        $lines += ""
        $lines += "[Orphan Processes] Total: $($orphanProcs.Count):"
        foreach ($orphan in $orphanProcs) {
            $lines += "  - $($orphan.Name) (PID: $($orphan.ProcessId), Original Parent: $($orphan.ParentProcessId))"
        }
    }
    
    $lines | Out-File -FilePath $filepath -Encoding UTF8
    Write-Host "`nProcess tree exported to: $filepath" -ForegroundColor Green
}

function Export-ProcessNodeText {
    param($Process, $Children, $Level, [ref]$Lines, [bool]$IsOrphan = $false)
    
    $indent = "  " * $Level
    $branch = if ($Level -eq 0) { "" } else { "+-- " }
    $orphanMark = if ($IsOrphan) { " [ORPHAN]" } else { "" }
    
    $serviceInfo = ""
    if ($Process.Name -eq "svchost.exe") {
        $services = Get-ServiceInSvchost -ProcessId $Process.ProcessId
        if ($services) {
            $serviceInfo = " [Services: $services]"
        }
    }
    
    $Lines.Value += "$indent$branch$($Process.Name) (PID: $($Process.ProcessId))$serviceInfo$orphanMark"
    
    if ($children.ContainsKey($Process.ProcessId)) {
        foreach ($child in ($children[$Process.ProcessId] | Sort-Object ProcessId)) {
            Export-ProcessNodeText -Process $child -Children $children -Level ($Level + 1) -Lines $Lines
        }
    }
}

# ==================== Process Health Score ====================

function Get-ProcessHealthScore {
    param($ProcessInfo, $HistoryData)
    
    $score = 100
    $suggestions = @()
    
    # 1. Memory Efficiency Score (Weight 30%)
    $memScore = 30
    if ($HistoryData) {
        $sameTypeProcs = $HistoryData | Where-Object { $_.Category -eq $ProcessInfo.Category }
        if ($sameTypeProcs) {
            $avgMem = ($sameTypeProcs | Measure-Object -Property MemoryMB -Average).Average
            if ($avgMem -gt 0) {
                $memRatio = $ProcessInfo.MemoryMB / $avgMem
                if ($memRatio -gt 3) {
                    $memScore = 5
                    $suggestions += "Memory usage much higher than similar processes average"
                } elseif ($memRatio -gt 2) {
                    $memScore = 15
                    $suggestions += "Memory usage is high"
                } elseif ($memRatio -gt 1.5) {
                    $memScore = 20
                } else {
                    $memScore = 30
                }
            }
        }
    }
    
    # 2. CPU Stability Score (Weight 30%)
    $cpuScore = 30
    $cpuVal = 0
    if ($ProcessInfo.CPU -ne "<1" -and [double]::TryParse($ProcessInfo.CPU, [ref]$cpuVal)) {
        if ($cpuVal -gt 100) {
            $cpuScore = 5
            $suggestions += "CPU usage too high, possible performance issue"
        } elseif ($cpuVal -gt 50) {
            $cpuScore = 15
            $suggestions += "CPU usage is high"
        } elseif ($cpuVal -gt 10) {
            $cpuScore = 20
        }
    }
    
    # 3. Runtime Score (Weight 20%)
    $timeScore = 20
    if ($ProcessInfo.RunTime -ne "N/A") {
        $timeParts = $ProcessInfo.RunTime -split ':'
        if ($timeParts.Count -eq 3) {
            $days = [int]$timeParts[0]
            if ($days -lt 1) {
                $timeScore = 10
            } elseif ($days -lt 7) {
                $timeScore = 15
            } else {
                $timeScore = 20
            }
        }
    } else {
        $timeScore = 10
    }
    
    # 4. Digital Signature Score (Weight 20%)
    $sigScore = 10  # Default medium
    try {
        $procPath = (Get-Process -Id $ProcessInfo.PID -ErrorAction SilentlyContinue).Path
        if ($procPath -and (Test-Path $procPath)) {
            $signature = Get-AuthenticodeSignature -FilePath $procPath -ErrorAction SilentlyContinue
            if ($signature.Status -eq "Valid") {
                $sigScore = 20
                if ($signature.SignerCertificate.Subject -like "*Microsoft*") {
                    $sigScore = 20
                }
            } else {
                $sigScore = 5
                $suggestions += "Process not signed or invalid signature"
            }
        }
    } catch {
        $sigScore = 10
    }
    
    $totalScore = $memScore + $cpuScore + $timeScore + $sigScore
    
    return [PSCustomObject]@{
        PID = $ProcessInfo.PID
        Name = $ProcessInfo.Name
        Score = $totalScore
        MemScore = $memScore
        CPUScore = $cpuScore
        TimeScore = $timeScore
        SigScore = $sigScore
        Suggestions = $suggestions
        Category = $ProcessInfo.Category
        MemoryMB = $ProcessInfo.MemoryMB
    }
}

function Get-HealthLevel {
    param([int]$Score)
    
    if ($Score -ge 90) { return @{ Level = "Excellent"; Icon = "[OK]"; Color = "Green" } }
    elseif ($Score -ge 70) { return @{ Level = "Good"; Icon = "[*]"; Color = "Yellow" } }
    elseif ($Score -ge 50) { return @{ Level = "Attention"; Icon = "[!]"; Color = "DarkYellow" } }
    else { return @{ Level = "Warning"; Icon = "[X]"; Color = "Red" } }
}

function Show-HealthReport {
    Write-Host "`n========================================  Process Health Score Report  ========================================" -ForegroundColor Cyan
    
    $procs = Get-ProcessInfo
    $history = Get-ProcessHistory -Days 7
    
    $healthData = @()
    foreach ($proc in $procs) {
        $procHistory = $history | Where-Object { $_.Name -eq $proc.Name }
        $health = Get-ProcessHealthScore -ProcessInfo $proc -HistoryData $procHistory
        $healthData += $health
    }
    
    # Sort by health score (lowest first)
    $sortedHealth = $healthData | Sort-Object Score
    
    Write-Host "`nProcess Health Details:" -ForegroundColor Yellow
    Write-Host ("{0,-25} {1,-10} {2,-12} {3,-12} {4}" -f "Process Name", "Score", "Level", "Memory(MB)", "Suggestion") -ForegroundColor Gray
    Write-Host ("-" * 100)
    
    foreach ($h in ($sortedHealth | Select-Object -First 20)) {
        $level = Get-HealthLevel -Score $h.Score
        $suggestion = if ($h.Suggestions.Count -gt 0) { $h.Suggestions[0] } else { "-" }
        
        Write-Host ("{0,-25} {1,-10} {2,-12} {3,-12} {4}" -f $h.Name, $h.Score, "$($level.Icon) $($level.Level)", $h.MemoryMB, $suggestion) -ForegroundColor $level.Color
    }
    
    # System comprehensive score
    $systemScore = [math]::Round(($healthData | Measure-Object -Property Score -Average).Average, 1)
    $systemLevel = Get-HealthLevel -Score $systemScore
    
    Write-Host ("-" * 100)
    Write-Host "`nSystem Health Score: $systemScore points $($systemLevel.Icon) $($systemLevel.Level)" -ForegroundColor $systemLevel.Color
    
    # Progress bar
    $filled = [math]::Round($systemScore / 5)
    $empty = 20 - $filled
    $progressBar = "[" + ("=" * $filled) + ("-" * $empty) + "]"
    Write-Host "                $progressBar" -ForegroundColor $systemLevel.Color
    
    # Statistics
    $excellent = ($healthData | Where-Object { $_.Score -ge 90 }).Count
    $good = ($healthData | Where-Object { $_.Score -ge 70 -and $_.Score -lt 90 }).Count
    $attention = ($healthData | Where-Object { $_.Score -ge 50 -and $_.Score -lt 70 }).Count
    $warning = ($healthData | Where-Object { $_.Score -lt 50 }).Count
    
    Write-Host "`nHealth Distribution:" -ForegroundColor Yellow
    Write-Host "  [OK] Excellent ($excellent) | [*] Good ($good) | [!] Attention ($attention) | [X] Warning ($warning)" -ForegroundColor White
    
    # Low score process suggestions
    $lowScoreProcs = $healthData | Where-Object { $_.Score -lt 50 -and $_.Suggestions.Count -gt 0 } | Select-Object -First 5
    if ($lowScoreProcs) {
        Write-Host "`nProcesses Requiring Attention:" -ForegroundColor Red
        foreach ($proc in $lowScoreProcs) {
            Write-Host "  [!] $($proc.Name): $($proc.Suggestions -join '; ')" -ForegroundColor Yellow
        }
    }
}

# ==================== Original Functions ====================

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

    Write-Host "`n========================================  Top $TopN Memory Usage  ========================================" -ForegroundColor Cyan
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

# ==================== Main Program Logic ====================

# Auto-save history
Save-ProcessHistory

# Parameter handling
if ($History) {
    # Parse history parameter, e.g., "7days"
    $days = 7
    if ($History -match "(\d+)") {
        $days = [int]$Matches[1]
    }
    Show-HistorySummary -Days $days
    Show-TrendAnalysis -Days $days
} elseif ($Graph) {
    Show-ProcessTree
    Export-ProcessGraph
} elseif ($Health) {
    Show-HealthReport
} elseif ($Report) {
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
