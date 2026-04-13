<#
.SYNOPSIS
    Process Manager Pro - Windows Command Line Process Management Tool
.DESCRIPTION
    Monitor, analyze and view system process information with history tracking, dependency graph, and health scoring
#>

param(
    [string]$Search,
    [int]$TopMemory = 10,
    [switch]$Report,
    [switch]$All,
    [int]$History = 0,
    [switch]$Graph,
    [switch]$Health,
    [switch]$Compare,
    [string]$CompareFile
)

$ComputerName = $env:COMPUTERNAME
$OSVersion = (Get-CimInstance Win32_OperatingSystem).Caption
$HistoryFile = Join-Path $PSScriptRoot "process_history.csv"
$GraphFile = Join-Path $PSScriptRoot "process_tree.txt"

$SystemProcesses = @(
    "System", "Idle", "smss", "csrss", "wininit", "services", "lsass",
    "svchost", "winlogon", "dwm", "fontdrvhost", "sihost", "ctfmon",
    "RuntimeBroker", "SecurityHealthService", "MsMpEng", "NisSrv"
)

$ServiceProcesses = @(
    "wuauserv", "BITS", "Spooler", "W32Time", "Dhcp", "Dnscache",
    "EventLog", "PlugPlay", "ProfSvc", "SamSs", "LanmanServer", "LanmanWorkstation"
)

$KnownVendors = @{
    "chrome" = "Google"
    "firefox" = "Mozilla"
    "msedge" = "Microsoft"
    "code" = "Microsoft"
    "explorer" = "Microsoft"
    "notepad" = "Microsoft"
    "powershell" = "Microsoft"
    "cmd" = "Microsoft"
    "svchost" = "Microsoft"
    "lsass" = "Microsoft"
    "csrss" = "Microsoft"
    "wininit" = "Microsoft"
    "services" = "Microsoft"
    "dwm" = "Microsoft"
    "spoolsv" = "Microsoft"
    "SearchIndexer" = "Microsoft"
    "SearchProtocolHost" = "Microsoft"
    "MsMpEng" = "Microsoft"
    "OneDrive" = "Microsoft"
    "Teams" = "Microsoft"
    "discord" = "Discord"
    "slack" = "Slack"
    "zoom" = "Zoom"
    "wechat" = "Tencent"
    "qq" = "Tencent"
    "360" = "360"
    "baidu" = "Baidu"
}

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

        $parentProcessId = 0
        $parentProcessName = ""
        try {
            $wmiProc = Get-CimInstance -ClassName Win32_Process -Filter "ProcessId = $($proc.Id)" -ErrorAction SilentlyContinue
            if ($wmiProc) {
                $parentProcessId = $wmiProc.ParentProcessId
                $parentProc = Get-Process -Id $parentProcessId -ErrorAction SilentlyContinue
                if ($parentProc) {
                    $parentProcessName = $parentProc.ProcessName
                }
            }
        } catch {}

        $services = @()
        if ($proc.ProcessName -eq "svchost") {
            try {
                $wmiProc = Get-CimInstance -ClassName Win32_Process -Filter "ProcessId = $($proc.Id)" -ErrorAction SilentlyContinue
                if ($wmiProc -and $wmiProc.CommandLine) {
                    $svcMatch = [regex]::Match($wmiProc.CommandLine, '-s\s+(\S+)')
                    if ($svcMatch.Success) {
                        $services = @($svcMatch.Groups[1].Value)
                    }
                    $svcMatches = [regex]::Matches($wmiProc.CommandLine, '-k\s+(\S+)')
                    if ($svcMatches.Count -gt 0) {
                        $services += $svcMatches | ForEach-Object { $_.Groups[1].Value }
                    }
                }
            } catch {}
        }

        $hasSignature = $false
        $vendor = "Unknown"
        try {
            $procPath = $proc.Path
            if ($procPath -and (Test-Path $procPath)) {
                $sig = Get-AuthenticodeSignature -FilePath $procPath -ErrorAction SilentlyContinue
                if ($sig -and $sig.Status -eq "Valid") {
                    $hasSignature = $true
                    if ($sig.SignerCertificate.Subject -match "Microsoft") {
                        $vendor = "Microsoft"
                    } else {
                        $signer = $sig.SignerCertificate.Subject
                        if ($signer -match "CN=([^,]+)") {
                            $vendor = $matches[1].Trim()
                        }
                    }
                }
            }
        } catch {}

        if ($vendor -eq "Unknown" -and $KnownVendors.ContainsKey($procName)) {
            $vendor = $KnownVendors[$procName]
            $hasSignature = $true
        }

        [PSCustomObject]@{
            PID = $proc.Id
            Name = $proc.ProcessName
            MemoryMB = $memMB
            CPU = if ($cpuTime -gt 0) { $cpuTime } else { "<1" }
            CPURaw = $proc.CPU
            RunTime = if ($proc.StartTime) { ((Get-Date) - $proc.StartTime).ToString("dd\:hh\:mm") } else { "N/A" }
            RunTimeMinutes = if ($proc.StartTime) { [math]::Round(((Get-Date) - $proc.StartTime).TotalMinutes, 2) } else { 0 }
            Category = $category
            PPID = $parentProcessId
            ParentName = $parentProcessName
            Services = $services
            HasSignature = $hasSignature
            Vendor = $vendor
            StartTime = $proc.StartTime
        }
    }

    return $processes
}

function Save-HistoryData {
    param([array]$Processes)

    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"

    $historyData = $Processes | ForEach-Object {
        [PSCustomObject]@{
            Timestamp = $timestamp
            PID = $_.PID
            Name = $_.Name
            MemoryMB = $_.MemoryMB
            CPU = $_.CPU
            Category = $_.Category
            PPID = $_.PPID
            RunTime = $_.RunTime
        }
    }

    $fileExists = Test-Path $HistoryFile
    if (-not $fileExists) {
        "Timestamp,PID,Name,MemoryMB,CPU,Category,PPID,RunTime" | Out-File -FilePath $HistoryFile -Encoding UTF8
    }

    $historyData | ConvertTo-Csv -NoTypeInformation | Select-Object -Skip 1 | Out-File -FilePath $HistoryFile -Encoding UTF8 -Append
}

function Get-HistoryData {
    param([int]$Days = 7)

    if (-not (Test-Path $HistoryFile)) {
        return $null
    }

    $cutoffDate = (Get-Date).AddDays(-$Days)
    $data = Import-Csv -Path $HistoryFile -Encoding UTF8 | Where-Object {
        [datetime]$_.Timestamp -ge $cutoffDate
    }

    return $data
}

function Show-HistorySummary {
    param([int]$Days)

    $history = Get-HistoryData -Days $Days

    if (-not $history -or $history.Count -eq 0) {
        Write-Host "`nNo history data found for the past $Days days." -ForegroundColor Yellow
        return
    }

    Write-Host "`n========================================  History Summary (Past $Days Days)  ========================================" -ForegroundColor Cyan

    $timestamps = $history | Select-Object -ExpandProperty Timestamp -Unique | Sort-Object -Descending
    Write-Host "Total Records: $($history.Count)" -ForegroundColor White
    Write-Host "Unique Snapshots: $($timestamps.Count)" -ForegroundColor White
    Write-Host ""

    $processStats = $history | Group-Object Name | ForEach-Object {
        $records = $_.Group
        $avgMem = ($records | Measure-Object -Property MemoryMB -Average).Average
        $maxMem = ($records | Measure-Object -Property MemoryMB -Maximum).Maximum
        $minMem = ($records | Measure-Object -Property MemoryMB -Minimum).Minimum

        [PSCustomObject]@{
            Name = $_.Name
            Count = $_.Count
            AvgMemoryMB = [math]::Round($avgMem, 2)
            MaxMemoryMB = [math]::Round($maxMem, 2)
            MinMemoryMB = [math]::Round($minMem, 2)
        }
    } | Sort-Object -Property AvgMemoryMB -Descending | Select-Object -First 15

    Write-Host ("{0,-25} {1,-8} {2,-12} {3,-12} {4,-12}" -f "Process Name", "Records", "Avg Mem(MB)", "Max Mem(MB)", "Min Mem(MB)") -ForegroundColor Yellow
    Write-Host ("-" * 75)

    foreach ($stat in $processStats) {
        Write-Host ("{0,-25} {1,-8} {2,-12} {3,-12} {4,-12}" -f $stat.Name, $stat.Count, $stat.AvgMemoryMB, $stat.MaxMemoryMB, $stat.MinMemoryMB) -ForegroundColor White
    }

    Write-Host ("-" * 75)
}

function Compare-WithHistory {
    param([array]$CurrentProcesses)

    $history = Get-HistoryData -Days 7

    if (-not $history -or $history.Count -eq 0) {
        Write-Host "`nNo history data available for comparison." -ForegroundColor Yellow
        return
    }

    $lastSnapshot = $history | Sort-Object Timestamp -Descending | Select-Object -First 1
    $lastTimestamp = $lastSnapshot.Timestamp
    $lastData = $history | Where-Object { $_.Timestamp -eq $lastTimestamp }

    Write-Host "`n========================================  Trend Comparison  ========================================" -ForegroundColor Cyan
    Write-Host "Comparing with: $lastTimestamp" -ForegroundColor White
    Write-Host ""

    $avgHistory = $history | Group-Object Name | ForEach-Object {
        $avgMem = ($_.Group | Measure-Object -Property MemoryMB -Average).Average
        [PSCustomObject]@{
            Name = $_.Name
            AvgMemoryMB = $avgMem
        }
    }

    $comparisons = @()
    foreach ($proc in $CurrentProcesses) {
        $histAvg = $avgHistory | Where-Object { $_.Name -eq $proc.Name } | Select-Object -First 1
        if ($histAvg) {
            $memDiff = $proc.MemoryMB - $histAvg.AvgMemoryMB
            $percentChange = if ($histAvg.AvgMemoryMB -gt 0) { [math]::Round(($memDiff / $histAvg.AvgMemoryMB) * 100, 1) } else { 0 }
            $warning = $percentChange -gt 50

            $comparisons += [PSCustomObject]@{
                Name = $proc.Name
                CurrentMB = $proc.MemoryMB
                AvgMB = [math]::Round($histAvg.AvgMemoryMB, 2)
                DiffMB = [math]::Round($memDiff, 2)
                PercentChange = $percentChange
                Warning = $warning
            }
        }
    }

    $comparisons = $comparisons | Sort-Object -Property DiffMB -Descending

    Write-Host ("{0,-25} {1,-12} {2,-12} {3,-15} {4}" -f "Process", "Current(MB)", "Avg(MB)", "Change", "Status") -ForegroundColor Yellow
    Write-Host ("-" * 80)

    foreach ($comp in $comparisons) {
        $changeStr = if ($comp.DiffMB -ge 0) { "+$($comp.DiffMB)MB" } else { "$($comp.DiffMB)MB" }
        $percentStr = if ($comp.PercentChange -ge 0) { "+$($comp.PercentChange)%" } else { "$($comp.PercentChange)%" }

        if ($comp.Warning) {
            Write-Host ("{0,-25} {1,-12} {2,-12} {3,-15} {4}" -f $comp.Name, $comp.CurrentMB, $comp.AvgMB, "$changeStr ($percentStr)", "[!] Warning") -ForegroundColor Red
        } else {
            $color = if ($comp.DiffMB -gt 0) { "Yellow" } else { "Green" }
            Write-Host ("{0,-25} {1,-12} {2,-12} {3,-15}" -f $comp.Name, $comp.CurrentMB, $comp.AvgMB, "$changeStr ($percentStr)") -ForegroundColor $color
        }
    }

    Write-Host ("-" * 80)
}

function Show-ProcessTree {
    param([array]$Processes, [switch]$ExportFile)

    $processDict = @{}
    $childrenDict = @{}

    foreach ($proc in $Processes) {
        $processDict[$proc.PID] = $proc
        if (-not $childrenDict.ContainsKey($proc.PPID)) {
            $childrenDict[$proc.PPID] = @()
        }
        $childrenDict[$proc.PPID] += $proc
    }

    $orphanProcesses = $Processes | Where-Object {
        $_.PPID -eq 0 -or -not $processDict.ContainsKey($_.PPID)
    }

    function Build-Tree {
        param([int]$PID, [string]$Prefix, [bool]$IsLast, [array]$Lines)

        if (-not $processDict.ContainsKey($PID)) { return }

        $proc = $processDict[$PID]
        $connector = if ($IsLast) { "+-- " } else { "|-- " }

        $serviceInfo = ""
        if ($proc.Services -and $proc.Services.Count -gt 0) {
            $serviceInfo = " [Services: $($proc.Services -join ', ')]"
        }

        $orphanMark = ""
        if ($orphanProcesses | Where-Object { $_.PID -eq $PID }) {
            $orphanMark = " [Orphan]"
        }

        $line = "$Prefix$connector$($proc.Name) (PID: $($proc.PID)) - $($proc.MemoryMB)MB$serviceInfo$orphanMark"
        $Lines += $line

        $children = $childrenDict[$PID] | Sort-Object Name
        for ($i = 0; $i -lt $children.Count; $i++) {
            $child = $children[$i]
            $newPrefix = $Prefix + (if ($IsLast) { "    " } else { "|   " })
            $isLastChild = ($i -eq $children.Count - 1)
            Build-Tree -PID $child.PID -Prefix $newPrefix -IsLast $isLastChild -Lines $Lines
        }
    }

    $treeLines = @()
    $treeLines += "========================================  Process Dependency Tree  ========================================"
    $treeLines += ""

    $rootProcesses = $Processes | Where-Object { $_.PPID -eq 0 -or -not $processDict.ContainsKey($_.PPID) } | Sort-Object Name

    foreach ($root in $rootProcesses) {
        $serviceInfo = ""
        if ($root.Services -and $root.Services.Count -gt 0) {
            $serviceInfo = " [Services: $($root.Services -join ', ')]"
        }
        $orphanMark = ""
        if ($root.PPID -ne 0) {
            $orphanMark = " [Orphan]"
        }
        $treeLines += "$($root.Name) (PID: $($root.PID)) - $($root.MemoryMB)MB$serviceInfo$orphanMark"

        $children = $childrenDict[$root.PID] | Sort-Object Name
        for ($i = 0; $i -lt $children.Count; $i++) {
            $child = $children[$i]
            $isLast = ($i -eq $children.Count - 1)
            Build-Tree -PID $child.PID -Prefix "" -IsLast $isLast -Lines $treeLines
        }
        $treeLines += ""
    }

    $treeLines += "Legend:"
    $treeLines += "  [Services: ...] = Services contained in svchost.exe"
    $treeLines += "  [Orphan] = Orphan process (parent not found)"
    $treeLines += ""

    Write-Host "`n========================================  Process Dependency Tree  ========================================" -ForegroundColor Cyan
    Write-Host ""

    foreach ($line in $treeLines) {
        if ($line -match "Orphan") {
            Write-Host $line -ForegroundColor Yellow
        } elseif ($line -match "Services:") {
            Write-Host $line -ForegroundColor Cyan
        } elseif ($line -match "^(\s*)(\|--|\+--)") {
            Write-Host $line -ForegroundColor Gray
        } else {
            Write-Host $line -ForegroundColor White
        }
    }

    if ($ExportFile) {
        $treeLines | Out-File -FilePath $GraphFile -Encoding UTF8
        Write-Host "`nProcess tree exported to: $GraphFile" -ForegroundColor Green
    }
}

function Get-HealthScore {
    param([array]$Processes)

    $avgMem = ($Processes | Where-Object { $_.MemoryMB -gt 0 } | Measure-Object -Property MemoryMB -Average).Average

    $cpuValues = $Processes | Where-Object { $_.CPURaw -gt 0 } | Select-Object -ExpandProperty CPURaw
    $cpuStdDev = 0
    if ($cpuValues -and $cpuValues.Count -gt 1) {
        $cpuMean = ($cpuValues | Measure-Object -Average).Average
        $sumSquares = ($cpuValues | ForEach-Object { [math]::Pow($_ - $cpuMean, 2) } | Measure-Object -Sum).Sum
        $cpuStdDev = [math]::Sqrt($sumSquares / ($cpuValues.Count - 1))
    }

    $maxRunTime = ($Processes | Measure-Object -Property RunTimeMinutes -Maximum).Maximum

    $scoredProcesses = $Processes | ForEach-Object {
        $proc = $_

        $memScore = 100
        if ($avgMem -gt 0 -and $proc.MemoryMB -gt $avgMem) {
            $memRatio = $proc.MemoryMB / $avgMem
            $memScore = [math]::Max(0, 100 - ($memRatio - 1) * 30)
        }

        $cpuScore = 100
        if ($proc.CPURaw -gt 0 -and $cpuStdDev -gt 0) {
            $zScore = ($proc.CPURaw - ($cpuValues | Measure-Object -Average).Average) / $cpuStdDev
            $cpuScore = [math]::Max(0, 100 - [math]::Abs($zScore) * 20)
        }

        $runScore = 50
        if ($proc.RunTimeMinutes -gt 0) {
            if ($maxRunTime -gt 0) {
                $runScore = [math]::Min(100, 50 + ($proc.RunTimeMinutes / $maxRunTime) * 50)
            }
        }

        $sigScore = if ($proc.HasSignature) { 100 } else { 50 }
        if ($proc.Category -eq "System Critical") {
            $sigScore = 100
        }

        $totalScore = [math]::Round($memScore * 0.30 + $cpuScore * 0.30 + $runScore * 0.20 + $sigScore * 0.20, 1)

        $level = ""
        $levelColor = ""
        if ($totalScore -ge 90) {
            $level = "[Excellent]"
            $levelColor = "Green"
        } elseif ($totalScore -ge 70) {
            $level = "[Good]"
            $levelColor = "Yellow"
        } elseif ($totalScore -ge 50) {
            $level = "[Caution]"
            $levelColor = "DarkYellow"
        } else {
            $level = "[Warning]"
            $levelColor = "Red"
        }

        $suggestions = @()
        if ($memScore -lt 70) {
            $suggestions += "High memory usage, consider closing unnecessary tabs/windows"
        }
        if ($cpuScore -lt 70) {
            $suggestions += "High CPU fluctuation, check for abnormal tasks"
        }
        if ($sigScore -lt 70) {
            $suggestions += "Missing valid digital signature, security risk"
        }

        [PSCustomObject]@{
            Name = $proc.Name
            PID = $proc.PID
            MemoryMB = $proc.MemoryMB
            Score = $totalScore
            Level = $level
            LevelColor = $levelColor
            MemScore = [math]::Round($memScore, 1)
            CPUScore = [math]::Round($cpuScore, 1)
            RunScore = [math]::Round($runScore, 1)
            SigScore = [math]::Round($sigScore, 1)
            Suggestions = $suggestions
            Category = $proc.Category
        }
    }

    return $scoredProcesses
}

function Show-HealthReport {
    param([array]$Processes)

    $scoredProcesses = Get-HealthScore -Processes $Processes

    Write-Host "`n========================================  Process Health Report  ========================================" -ForegroundColor Cyan

    $systemScore = [math]::Round(($scoredProcesses | Measure-Object -Property Score -Average).Average, 1)

    $systemLevel = ""
    $systemColor = "Green"
    if ($systemScore -ge 90) {
        $systemLevel = "[Excellent]"
    } elseif ($systemScore -ge 70) {
        $systemLevel = "[Good]"
        $systemColor = "Yellow"
    } elseif ($systemScore -ge 50) {
        $systemLevel = "[Caution]"
        $systemColor = "DarkYellow"
    } else {
        $systemLevel = "[Warning]"
        $systemColor = "Red"
    }

    Write-Host "`nSystem Health Score: $systemScore/100 $systemLevel" -ForegroundColor $systemColor

    $barLength = 50
    $filledLength = [math]::Floor($systemScore / 100 * $barLength)
    $emptyLength = $barLength - $filledLength
    $filled = "#" * $filledLength
    $empty = "-" * $emptyLength
    $progressBar = "[$filled$empty]"
    Write-Host $progressBar -ForegroundColor $systemColor

    Write-Host "`n----------------------------------------  Top Processes by Health Score  ----------------------------------------" -ForegroundColor Cyan
    Write-Host ("{0,-25} {1,-8} {2,-10} {3,-12} {4,-35}" -f "Process", "PID", "Score", "Level", "Breakdown (Mem/CPU/Run/Sig)") -ForegroundColor Yellow
    Write-Host ("-" * 100)

    $sortedProcesses = $scoredProcesses | Sort-Object -Property Score -Descending

    foreach ($proc in $sortedProcesses | Select-Object -First 20) {
        $breakdown = "$($proc.MemScore)/$($proc.CPUScore)/$($proc.RunScore)/$($proc.SigScore)"
        Write-Host ("{0,-25} {1,-8} {2,-10} {3,-12} {4,-35}" -f $proc.Name, $proc.PID, $proc.Score, $proc.Level, $breakdown) -ForegroundColor $proc.LevelColor
    }

    Write-Host ("-" * 100)

    $lowScoreProcesses = $scoredProcesses | Where-Object { $_.Score -lt 70 } | Sort-Object -Property Score

    if ($lowScoreProcesses.Count -gt 0) {
        Write-Host "`n----------------------------------------  Optimization Suggestions  ----------------------------------------" -ForegroundColor Cyan

        foreach ($proc in $lowScoreProcesses | Select-Object -First 10) {
            Write-Host "`n$($proc.Name) (PID: $($proc.PID)) - Score: $($proc.Score) $($proc.Level)" -ForegroundColor $proc.LevelColor
            foreach ($suggestion in $proc.Suggestions) {
                Write-Host "  -> $suggestion" -ForegroundColor Gray
            }
        }
    }

    $categoryStats = $scoredProcesses | Group-Object Category | ForEach-Object {
        $avgScore = [math]::Round(($_.Group | Measure-Object -Property Score -Average).Average, 1)
        [PSCustomObject]@{
            Category = $_.Name
            Count = $_.Count
            AvgScore = $avgScore
        }
    }

    Write-Host "`n----------------------------------------  Category Health Summary  ----------------------------------------" -ForegroundColor Cyan
    Write-Host ("{0,-20} {1,-10} {2,-15}" -f "Category", "Count", "Avg Score") -ForegroundColor Yellow
    Write-Host ("-" * 50)

    foreach ($stat in $categoryStats) {
        $color = switch ($stat.Category) {
            "System Critical" { "Red" }
            "Background Service" { "Yellow" }
            default { "Green" }
        }
        Write-Host ("{0,-20} {1,-10} {2,-15}" -f $stat.Category, $stat.Count, $stat.AvgScore) -ForegroundColor $color
    }

    Write-Host ("-" * 50)
}

function Show-AllProcesses {
    param([string]$SearchFilter, [array]$Processes)

    $procs = $Processes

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
    param([int]$TopN, [array]$Processes)

    $procs = $Processes | Sort-Object -Property MemoryMB -Descending | Select-Object -First $TopN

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
    param([array]$Processes)

    $procs = $Processes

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
    param([array]$Processes)

    $DesktopPath = [Environment]::GetFolderPath("Desktop")
    $timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
    $filename = "ProcessMonitor_${ComputerName}_${timestamp}.txt"
    $filepath = Join-Path $DesktopPath $filename

    $procs = $Processes

    $totalCount = $procs.Count
    $totalMem = ($procs | Measure-Object -Property MemoryMB -Sum).Sum

    $system = $procs | Where-Object { $_.Category -eq "System Critical" }
    $service = $procs | Where-Object { $_.Category -eq "Background Service" }
    $user = $procs | Where-Object { $_.Category -eq "User Application" }

    $topMem = $procs | Sort-Object -Property MemoryMB -Descending | Select-Object -First 10

    $scoredProcesses = Get-HealthScore -Processes $procs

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
    $lines += "System Health Score"
    $lines += "----------------------------------------"
    $systemScore = [math]::Round(($scoredProcesses | Measure-Object -Property Score -Average).Average, 1)
    $lines += "Overall Score: $systemScore/100"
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
    $lines += "Process Health Scores (Top 20)"
    $lines += "----------------------------------------"
    $lines += ""

    foreach ($proc in ($scoredProcesses | Sort-Object -Property Score -Descending | Select-Object -First 20)) {
        $lines += "$($proc.Name) (PID: $($proc.PID)) - Score: $($proc.Score) $($proc.Level)"
        $breakdown = "  Breakdown: Memory=$($proc.MemScore), CPU=$($proc.CPUScore), Runtime=$($proc.RunScore), Signature=$($proc.SigScore)"
        $lines += $breakdown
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

$allProcesses = Get-ProcessInfo

Save-HistoryData -Processes $allProcesses

if ($History -gt 0) {
    Show-HistorySummary -Days $History
    Show-CategorySummary -Processes $allProcesses
    Show-TopMemory -TopN $TopMemory -Processes $allProcesses
} elseif ($Compare) {
    Compare-WithHistory -CurrentProcesses $allProcesses
    Show-CategorySummary -Processes $allProcesses
    Show-TopMemory -TopN $TopMemory -Processes $allProcesses
} elseif ($Graph) {
    Show-ProcessTree -Processes $allProcesses -ExportFile
    Show-CategorySummary -Processes $allProcesses
} elseif ($Health) {
    Show-HealthReport -Processes $allProcesses
    Show-CategorySummary -Processes $allProcesses
} elseif ($Report) {
    Show-CategorySummary -Processes $allProcesses
    Show-TopMemory -TopN $TopMemory -Processes $allProcesses
    Export-Report -Processes $allProcesses
} elseif ($TopMemory -ne 10 -or $Search) {
    Show-CategorySummary -Processes $allProcesses
    Show-TopMemory -TopN $TopMemory -Processes $allProcesses
    if ($Search) {
        Show-AllProcesses -SearchFilter $Search -Processes $allProcesses
    }
} elseif ($All) {
    Show-CategorySummary -Processes $allProcesses
    Show-AllProcesses -Processes $allProcesses
} else {
    Show-CategorySummary -Processes $allProcesses
    Show-TopMemory -TopN 10 -Processes $allProcesses
}
