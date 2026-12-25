# ==========================================================================
#  LogBok.Engine.psm1 - runs the server jobs with the compiled program LogBok.exe (v2.1.33)
#  - not a Windows service: the same scheduled tasks start LogBok.exe instead of a script
#  - in steps: simple jobs first, then detection, then the always-on parts; each step only after the one before worked
#  - a job that fails twice goes back to its script by itself for 24 hours; the watchdog always stays a script, so there
#    is always something that can repair the rest
#  - when an antivirus blocks the program, state\engine.json says which computer, which antivirus and which file to allow
# ==========================================================================
$script:Inv = [Globalization.CultureInfo]::InvariantCulture
$script:Exe = 'LogBok.exe'
$script:Steps = @(@('DailyReport', 'LicenseWatch', 'Connect', 'Dashboard'), @('Realtime', 'Compliance', 'ADReport', 'Guard'), @('Syslog', 'AgentIn', 'Web'))
$script:AlwaysOn = @('Syslog', 'AgentIn', 'Web')

function Get-LBEngineJobs { return @($script:Steps | ForEach-Object { $_ }) }
function ConvertTo-LBEngineTime { param($v) if ($v -is [datetime]) { return $v }; $d = [datetime]::MinValue; if ([datetime]::TryParse(([string]$v -replace '^at ', ''), $script:Inv, [Globalization.DateTimeStyles]::None, [ref]$d)) { return $d }; return $null }
function Get-LBEngineStamp { param([datetime]$T = (Get-Date)) return 'at ' + $T.ToString('yyyy-MM-dd HH:mm:ss', $script:Inv) }
function Get-LBEngineState {
    param([string]$InstallDir)
    $s = @{ status = 'none'; detail = ''; av = ''; since = ''; step = 1; stepAt = ''; hash = ''; checkedAt = ''; computer = ''; path = (Join-Path $InstallDir $script:Exe); jobs = @{} }
    $f = Join-Path $InstallDir (Join-Path 'state' 'engine.json')
    if (Test-Path -LiteralPath $f) {
        try {
            $o = [IO.File]::ReadAllText($f) | ConvertFrom-Json
            foreach ($k in 'status', 'detail', 'av', 'since', 'stepAt', 'hash', 'checkedAt', 'computer') { if ($null -ne $o.$k) { $s[$k] = [string]$o.$k } }
            if ([int]$o.step -ge 1) { $s.step = [int]$o.step }
            foreach ($p in $o.jobs.PSObject.Properties) { $v = $p.Value; $s.jobs[$p.Name] = @{ mode = [string]$v.mode; at = [string]$v.at; ok = [int]$v.ok; fail = [int]$v.fail; last = [string]$v.last; until = [string]$v.until; why = [string]$v.why } }
        } catch { }
    }
    return $s
}
function Save-LBEngineState {
    param([string]$InstallDir, $State)
    $f = Join-Path $InstallDir (Join-Path 'state' 'engine.json'); $tmp = "$f.$PID.tmp"
    try { [IO.File]::WriteAllText($tmp, (ConvertTo-Json -InputObject $State -Depth 5), (New-Object Text.UTF8Encoding($false))); Move-Item -LiteralPath $tmp -Destination $f -Force } catch { }
}
# the signed file list of the installed version says which LogBok.exe is genuine
function Get-LBEngineExpectedHash { param([string]$InstallDir) try { return [string]([IO.File]::ReadAllText((Join-Path $InstallDir (Join-Path 'state' 'installed-manifest.json'))).TrimStart([char]0xFEFF) | ConvertFrom-Json).Files.'LogBok.exe' } catch { return '' } }

# name of the antivirus on this computer (servers have no Security Center, so services are looked at)
function Get-LBAntivirusName {
    $map = [ordered]@{ 'ekrn' = 'ESET'; 'AVP*' = 'Kaspersky'; 'klnagent' = 'Kaspersky'; 'SepMasterService' = 'Symantec'; 'bdservicehost' = 'Bitdefender'; 'EPSecurityService' = 'Bitdefender'; 'ntrtscan' = 'Trend Micro'; 'ds_agent' = 'Trend Micro'; 'MBAMService' = 'Malwarebytes'; 'SAVService' = 'Sophos'; 'Sophos*' = 'Sophos'; 'SentinelAgent' = 'SentinelOne'; 'CSFalconService' = 'CrowdStrike'; 'mfe*' = 'McAfee'; 'masvc' = 'McAfee'; 'Padvish*' = 'Padvish'; 'avast*' = 'Avast'; 'AVG*' = 'AVG'; 'AntiVirService' = 'Avira'; 'fsdevcon' = 'F-Secure'; 'PavFnSvr' = 'Panda' }
    $n = @()
    try { $sv = @(Get-Service -ErrorAction SilentlyContinue | Where-Object { [string]$_.Status -eq 'Running' }); foreach ($k in $map.Keys) { if (@($sv | Where-Object { $_.Name -like $k }).Count) { $n += $map[$k] } } } catch { }
    try { if ((Get-MpComputerStatus -ErrorAction Stop).RealTimeProtectionEnabled) { $n += 'Windows Defender' } } catch { }
    return ((@($n) | Select-Object -Unique) -join ', ')
}
# did Windows Defender itself write that it removed or blocked the program?
function Test-LBDefenderBlocked {
    try { return (@(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Windows Defender/Operational'; Id = 1116, 1117, 1121; StartTime = (Get-Date).AddDays(-2) } -MaxEvents 60 -ErrorAction Stop | Where-Object { $_.Message -like '*LogBok.exe*' }).Count -gt 0) } catch { return $false }
}
# starts "LogBok.exe --check": every part of the program is loaded once, nothing else happens
function Test-LBEngineRun {
    param([string]$Path, [int]$Seconds = 120)
    $o = @{ ok = $false; blocked = $false; detail = '' }; $p = $null
    try {
        $si = New-Object Diagnostics.ProcessStartInfo; $si.FileName = $Path; $si.Arguments = '--check'; $si.UseShellExecute = $false; $si.CreateNoWindow = $true; $si.RedirectStandardOutput = $true
        $p = [Diagnostics.Process]::Start($si); $rd = $p.StandardOutput.ReadToEndAsync()
        if (-not $p.WaitForExit($Seconds * 1000)) { try { $p.Kill() } catch { }; $o.detail = "no answer in $Seconds s"; return $o }
        $t = ([string]$rd.Result).Trim(); $o.ok = ($p.ExitCode -eq 0 -and $t -match '(?m)^OK \d+'); $o.detail = $(if ($t.Length -gt 300) { $t.Substring(0, 300) } else { $t }); if (-not $o.detail) { $o.detail = "exit code $($p.ExitCode)" }
        # an antivirus that stops a program right after its start leaves no output
        if (-not $o.ok -and -not $t) { $o.blocked = $true }
    } catch {
        $e = $_.Exception; while ($e.InnerException) { $e = $e.InnerException }; $o.detail = $e.Message
        $c = 0; try { $c = [int]$e.NativeErrorCode } catch { }
        # 5 access denied, 225 virus, 1260 group policy, 4551 application control
        if ($c -in 5, 225, 226, 1260, 4551) { $o.blocked = $true }
    } finally { if ($p) { $p.Dispose() } }
    return $o
}

# --- the decision (pure, can be tested without Windows) ----------------------------------------------------
#  Info: job name -> @{ Last = datetime or $null; Code = long; Running = bool }   Now: time of this run
function Update-LBEngineJobs {
    param($State, [hashtable]$Info, [string[]]$Enabled, [datetime]$Now = (Get-Date))
    foreach ($n in (Get-LBEngineJobs)) { if (-not $State.jobs.ContainsKey($n)) { $State.jobs[$n] = @{ mode = 'script'; at = ''; ok = 0; fail = 0; last = ''; until = ''; why = '' } } }
    if ($State.status -ne 'ok') { foreach ($n in @($State.jobs.Keys)) { $State.jobs[$n].mode = 'script' }; return }
    if (-not $State.stepAt) { $State.stepAt = Get-LBEngineStamp $Now }
    # 1) how did the runs of the compiled program end?
    foreach ($n in @($State.jobs.Keys)) {
        $j = $State.jobs[$n]; $i = $Info[$n]; if ($j.mode -ne 'exe' -or -not $i) { continue }
        $since = ConvertTo-LBEngineTime $j.at
        if ($script:AlwaysOn -contains $n) {
            if ($since -and ($Now - $since).TotalMinutes -lt 3) { continue }
            if ($i.Running) { $j.ok++; $j.fail = 0 } else { $j.fail++; $j.why = 'stopped (0x{0:X})' -f [long]$i.Code }
        } else {
            if (-not $i.Last -or ($since -and $i.Last -lt $since) -or $i.Running) { continue }
            $k = $i.Last.ToString('yyyyMMddHHmmss', $script:Inv); if ($k -eq $j.last) { continue }; 
            if ([long]$i.Code -in 267009, 267011) { continue }
            $j.last = $k
            # 267014 = ended by Windows or by hand: neither good nor bad
            if ([long]$i.Code -eq 0) { $j.ok++; $j.fail = 0 } elseif ([long]$i.Code -ne 267014) { $j.fail++; $j.why = 'result 0x{0:X}' -f [long]$i.Code }
        }
        if ($j.fail -ge 2) { $j.mode = 'script'; $j.until = Get-LBEngineStamp $Now.AddHours(24); $j.fail = 0; $j.ok = 0 }
    }
    # 2) next step?
    $sa = ConvertTo-LBEngineTime $State.stepAt; $min = if ($sa) { ($Now - $sa).TotalMinutes } else { 0 }
    $okOf = { param($names) $t = 0; foreach ($x in $names) { $t += [int]$State.jobs[$x].ok }; $t }
    if ($State.step -eq 1 -and $min -ge 20 -and (& $okOf @('Connect', 'Dashboard')) -ge 3) { $State.step = 2; $State.stepAt = Get-LBEngineStamp $Now }
    elseif ($State.step -eq 2 -and $min -ge 60 -and [int]$State.jobs['Realtime'].ok -ge 5) { $State.step = 3; $State.stepAt = Get-LBEngineStamp $Now }
    # 3) which jobs use the program now
    for ($q = 0; $q -lt $script:Steps.Count; $q++) {
        foreach ($n in $script:Steps[$q]) {
            $j = $State.jobs[$n]; $u = ConvertTo-LBEngineTime $j.until
            $want = ($State.step -ge $q + 1 -and $Enabled -contains $n -and -not ($u -and $Now -lt $u))
            if ($want -and $j.mode -ne 'exe') { $j.mode = 'exe'; $j.at = Get-LBEngineStamp $Now; $j.ok = 0; $j.fail = 0; $j.last = ''; $j.until = ''; $j.why = '' }
            elseif (-not $want) { $j.mode = 'script' }
        }
    }
}
function Set-LBEngineFallback {
    param([string]$InstallDir, [string]$Job, [string]$Why)
    $s = Get-LBEngineState $InstallDir; if (-not $s.jobs.ContainsKey($Job) -or $s.jobs[$Job].mode -ne 'exe') { return $false }
    $s.jobs[$Job].mode = 'script'; $s.jobs[$Job].until = Get-LBEngineStamp (Get-Date).AddHours(24); $s.jobs[$Job].why = $Why; $s.jobs[$Job].ok = 0; Save-LBEngineState $InstallDir $s; return $true
}
# program and arguments of a scheduled task
function Get-LBJobCommand {
    param($Job, [string]$InstallDir)
    $s = Get-LBEngineState $InstallDir
    if ($s.status -eq 'ok' -and $s.jobs.ContainsKey($Job.Name) -and $s.jobs[$Job.Name].mode -eq 'exe') { return @{ Exe = (Join-Path $InstallDir $script:Exe); Arg = ("{0} {1}" -f $Job.Script, $Job.Args).Trim(); Mode = 'exe' } }
    $a = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$InstallDir\$($Job.Script)`""; if ($Job.Args) { $a += " $($Job.Args)" }
    return @{ Exe = (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'); Arg = $a; Mode = 'script' }
}

# --- called by the watchdog on the server, every 2 minutes -------------------------------------------------
function Update-LBEngine {
    param([string]$InstallDir, $Config, [switch]$Recheck)
    if (Test-Path -LiteralPath (Join-Path $InstallDir 'Tools\privatekey.xml')) { return @() }          # the publishing computer keeps its scripts
    $s = Get-LBEngineState $InstallDir; $was = $s.status; $exe = Join-Path $InstallDir $script:Exe; $s.computer = [string]$env:COMPUTERNAME; $s.path = $exe
    foreach ($o in @(Get-ChildItem -LiteralPath $InstallDir -Filter 'LogBok.exe*.old' -File -ErrorAction SilentlyContinue)) { Remove-Item -LiteralPath $o.FullName -Force -ErrorAction SilentlyContinue }
    $on = $true; try { if ($Config.Engine.Compiled -eq $false) { $on = $false } } catch { }
    $exp = Get-LBEngineExpectedHash $InstallDir; $ask = Join-Path $InstallDir 'state\engine-check.flag'; if (Test-Path -LiteralPath $ask) { $Recheck = $true; Remove-Item -LiteralPath $ask -Force -ErrorAction SilentlyContinue }
    if (-not $on) { $s.status = 'off'; $s.detail = '' }
    elseif (-not $exp) { $s.status = 'none'; $s.detail = '' }                                             # this version was delivered without the program
    elseif (-not (Test-Path -LiteralPath $exe)) {
        # it was delivered and is gone: an antivirus took it away, or it is still being fetched
        if ($s.hash) { $s.status = 'blocked'; $s.detail = 'the file was removed' } else { $s.status = 'waiting'; $s.detail = 'the file is being fetched' }
    }
    else {
        $h = ''; try { $h = (Get-FileHash -LiteralPath $exe -Algorithm SHA256 -ErrorAction Stop).Hash } catch { $s.status = 'blocked'; $s.detail = $_.Exception.Message }
        if ($h -and $h -ne $exp) { $s.status = 'waiting'; $s.detail = 'the file belongs to another version' }
        elseif ($h) {
            $ck = ConvertTo-LBEngineTime $s.checkedAt; $age = if ($ck) { ((Get-Date) - $ck).TotalMinutes } else { 99999 }
            # checked when the file is new, every 6 hours while it works, every 30 minutes while it does not
            if ($Recheck -or $h -ne $s.hash -or $age -gt $(if ($was -eq 'ok') { 360 } else { 30 })) {
                $r = Test-LBEngineRun $exe; $s.hash = $h; $s.checkedAt = Get-LBEngineStamp
                if ($r.ok) { $s.status = 'ok'; $s.detail = $r.detail } elseif ($r.blocked -or (Test-LBDefenderBlocked)) { $s.status = 'blocked'; $s.detail = $r.detail } else { $s.status = 'error'; $s.detail = $r.detail }
            }
        }
    }
    if ($s.status -ne $was) { $s.since = Get-LBEngineStamp }
    if ($s.status -eq 'blocked') { if (-not $s.av -or $was -ne 'blocked') { $s.av = $(if (Test-LBDefenderBlocked) { 'Windows Defender' } else { Get-LBAntivirusName }) } } elseif ($s.status -eq 'ok') { $s.av = '' }
    $cat = @(Get-LBJobCatalog $Config); $info = @{}; $tasks = @{}
    foreach ($j in $cat) {
        if ((Get-LBEngineJobs) -notcontains $j.Name) { continue }
        $t = Get-ScheduledTask -TaskName $j.Task -TaskPath '\LogBok\' -ErrorAction SilentlyContinue; if (-not $t) { continue }
        $ti = Get-ScheduledTaskInfo -TaskName $j.Task -TaskPath '\LogBok\' -ErrorAction SilentlyContinue; $tasks[$j.Name] = $t
        $c = 0; $l = $null; if ($ti) { $c = [long]$ti.LastTaskResult; if ($c -lt 0) { $c += 4294967296 }; if ($ti.LastRunTime -and $ti.LastRunTime.Year -gt 2000) { $l = $ti.LastRunTime } }
        $info[$j.Name] = @{ Last = $l; Code = $c; Running = ([string]$t.State -eq 'Running') }
    }
    Update-LBEngineJobs -State $s -Info $info -Enabled @($cat | Where-Object { Test-LBJobEnabled $Config $_.Name } | ForEach-Object { $_.Name })
    Save-LBEngineState $InstallDir $s
    # change over at most ONE job per pass so the switch never becomes a CPU/IO burst that starves
    # the single-threaded agent intake (that burst is what timed a batch of agents out at a step change).
    # Ordinary jobs first; the always-on jobs (restarting the listener) are the most disruptive, so they
    # go last and never share a pass with anything else. The rest follow on the next 2-minute passes.
    $chg = @()
    $pending = foreach ($j in $cat) {
        $t = $tasks[$j.Name]; if (-not $t) { continue }
        $a = @($t.Actions)[0]; $w = Get-LBJobCommand -Job $j -InstallDir $InstallDir; $isExe = ([string]$a.Execute -like '*LogBok.exe*')
        if ($isExe -eq ($w.Mode -eq 'exe')) { continue }
        # a task of another account would need its password: such a task keeps its script
        if ([string]$t.Principal.UserId -notin 'S-1-5-18', 'SYSTEM', 'NT AUTHORITY\SYSTEM') { continue }
        [pscustomobject]@{ Job = $j; Task = $t; Cmd = $w; Always = ($script:AlwaysOn -contains $j.Name) }
    }
    $pick = @($pending | Sort-Object { [int]$_.Always }) | Select-Object -First 1
    if ($pick) {
        $j = $pick.Job; $w = $pick.Cmd
        try {
            if ($pick.Always) { Stop-ScheduledTask -TaskName $j.Task -TaskPath '\LogBok\' -ErrorAction SilentlyContinue }
            [void](Set-ScheduledTask -TaskName $j.Task -TaskPath '\LogBok\' -Action (New-ScheduledTaskAction -Execute $w.Exe -Argument $w.Arg -WorkingDirectory $InstallDir) -ErrorAction Stop)
            if ($pick.Always) { Start-Sleep -Seconds 2; Start-ScheduledTask -TaskName $j.Task -TaskPath '\LogBok\' -ErrorAction SilentlyContinue }
            $chg += "$($j.Name)=$($w.Mode)"
        } catch { $chg += "$($j.Name)=FAILED $($_.Exception.Message)" }
        $more = @($pending).Count - 1
        if ($more -gt 0) { $chg += "+$more more next pass" }
    }
    return $chg
}
# one line per problem for the 2-minute detection run
function Get-LBEngineFinding {
    param([string]$InstallDir)
    $s = Get-LBEngineState $InstallDir; if ($s.status -notin 'blocked', 'error') { return $null }
    $t = ConvertTo-LBEngineTime $s.since; if (-not $t) { $t = Get-Date }; $c = $s.computer; $pf = if ($s.av) { $s.av } else { '-' }
    if ($s.status -eq 'blocked') {
        $title = "ضدویروس روی سیستم $c جلوی برنامه لاگ‌بوک را گرفت | the antivirus on $c blocks the LogBok program"
        $do = 'چه کنم: این فایل را در ضدویروس همین سیستم مستثنی کنید. تا آن زمان همه کارها با اسکریپت ادامه دارد | What to do: allow this file in the antivirus of this computer. Until then all jobs go on with the scripts'
    } else {
        $title = "برنامه کامپایل‌شده لاگ‌بوک روی سیستم $c درست اجرا نشد | the compiled LogBok program did not run correctly on $c"
        $do = 'چه کنم: کاری لازم نیست. همه کارها با اسکریپت ادامه دارد و جزئیات برای پشتیبانی فرستاده می‌شود | What to do: nothing. All jobs go on with the scripts and support gets the details'
    }
    $d = @($do, "سیستم | computer: $c", "نام ضدویروس: $pf | antivirus found: $pf", "فایل برنامه: $($s.path) | program file: $($s.path)", "SHA-256: $($s.hash)") -join "`n"
    return @{ Time = $t; Title = $title; Details = $d; Key = "ENGINE|$($s.status)|$c|$($s.since)"; Machine = $c }
}
Export-ModuleMember -Function Get-LBEngineJobs, Get-LBEngineState, Save-LBEngineState, Update-LBEngineJobs, Set-LBEngineFallback, Get-LBJobCommand, Update-LBEngine, Get-LBEngineFinding, Test-LBEngineRun, Get-LBAntivirusName, Get-LBEngineExpectedHash
