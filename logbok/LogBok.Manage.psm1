# ==========================================================================
#  LogBok.Manage.psm1 - the management page: one score with its reasons, the 30-day trend, and the open work (v2.1.31)
#  Every number comes from data LogBok already has. A part without data is left out of the score, not guessed.
# ==========================================================================
$script:Inv = [Globalization.CultureInfo]::InvariantCulture

# findings per day; days that can no longer change are remembered in state\manage-days.json
function Get-LBDayCounts {
    param([string]$StateDir, [int]$Days = 30)
    $cf = Join-Path $StateDir 'manage-days.json'; $mem = @{}; $dir = Join-Path $StateDir 'findings'; $dirty = $false; $out = @()
    if (Test-Path -LiteralPath $cf) { try { foreach ($p in ([IO.File]::ReadAllText($cf) | ConvertFrom-Json).PSObject.Properties) { $mem[$p.Name] = @($p.Value | ForEach-Object { [int]$_ }) } } catch { } }
    for ($i = $Days - 1; $i -ge 0; $i--) {
        $d = (Get-Date).Date.AddDays(-$i); $k = $d.ToString('yyyy-MM-dd', $script:Inv)
        if ($i -ge 3 -and $mem.ContainsKey($k) -and $mem[$k].Count -eq 3) { $c = $mem[$k] }
        else {
            $c = @(0, 0, 0); $f = Join-Path $dir "$k.ndjson"
            if (Test-Path -LiteralPath $f) { try { foreach ($l in [IO.File]::ReadLines($f)) { if ($l.Contains('"sev":"Critical"')) { $c[0]++ } elseif ($l.Contains('"sev":"Warning"')) { $c[1]++ } elseif ($l) { $c[2]++ } } } catch { } }
            if ($i -ge 3) { $mem[$k] = $c; $dirty = $true }
        }
        $out += [ordered]@{ day = $k; c = $c[0]; w = $c[1]; i = $c[2] }
    }
    if ($dirty) {
        $min = (Get-Date).AddDays(-200).ToString('yyyy-MM-dd', $script:Inv); foreach ($k in @($mem.Keys)) { if ([string]::CompareOrdinal($k, $min) -lt 0) { $mem.Remove($k) } }
        try { [IO.File]::WriteAllText($cf, (ConvertTo-Json -InputObject $mem -Depth 3 -Compress), (New-Object Text.UTF8Encoding($false))) } catch { }
    }
    return $out
}
# pure: numbers in, score out. A value of $null means "no data".
function Get-LBSecurityScore {
    param([int]$OpenCritical, [int]$OpenOther, $AgentsOk, $AgentsAll, $Hardening, $PatchOk, $PatchAll)
    $p = @()
    $p += [ordered]@{ id = 'threat'; w = 40; v = [int][math]::Max(0, 100 - 20 * $OpenCritical - 4 * $OpenOther) }
    $p += [ordered]@{ id = 'cover'; w = 25; v = $(if ([int]$AgentsAll -gt 0) { [int][math]::Round(100.0 * $AgentsOk / $AgentsAll) } else { $null }) }
    $p += [ordered]@{ id = 'harden'; w = 20; v = $(if ($null -ne $Hardening) { [int]$Hardening } else { $null }) }
    $p += [ordered]@{ id = 'patch'; w = 15; v = $(if ([int]$PatchAll -gt 0) { [int][math]::Round(100.0 * $PatchOk / $PatchAll) } else { $null }) }
    $sw = 0; $sv = 0.0; foreach ($x in $p) { if ($null -ne $x.v) { $sw += $x.w; $sv += $x.w * $x.v } }
    return [ordered]@{ score = [int][math]::Round($sv / $sw); parts = $p }
}
function Get-LBManageView {
    param([string]$StateDir, $Config, $Jobs, $License)
    $now = Get-Date; $inc = @(); try { $inc = @(Get-LBIncidents -Config $Config | Where-Object { $_.Status -ne 'Closed' }) } catch { }
    $crit = @($inc | Where-Object { [string]$_.Severity -eq 'Critical' }); $oth = $inc.Count - $crit.Count
    # computers
    $all = 0; $ok = 0; $silent = @(); $hs = @(); $pa = 0; $po = 0; $need = @(); $pd = Join-Path $StateDir 'push'
    foreach ($h in (Get-LBActiveAgents $StateDir).Keys) {
        $all++; $dir = Get-LBPushDir -StateDir $StateDir -HostName $h; $pl = $null; try { $pl = Get-LBPushLast -StateDir $StateDir -HostName $h } catch { }
        $at = $null; if ($pl -and $pl.At) { $at = ConvertTo-LBLocal $pl.At }
        if ($at -and ($now - $at).TotalMinutes -le 60) { $ok++ } else { $silent += $h }
        $rj = { param($f) $q = Join-Path $dir $f; if (Test-Path -LiteralPath $q) { try { return ([IO.File]::ReadAllText($q) | ConvertFrom-Json) } catch { } }; return $null }
        $ps = & $rj 'posture.json'; if ($ps -and $null -ne $ps.Data.score) { $hs += [int]$ps.Data.score }
        $pt = & $rj 'patches.json'; if ($pt -and $pt.Data -and -not $pt.Data.error) { $pa++; $m = @($pt.Data.missing | Where-Object { $_ -and $_.security }).Count; if ($m) { $need += $h } else { $po++ } }
    }
    $hard = if ($hs.Count) { [int][math]::Round(($hs | Measure-Object -Average).Average) } else { $null }
    $sc = Get-LBSecurityScore -OpenCritical $crit.Count -OpenOther $oth -AgentsOk $ok -AgentsAll $all -Hardening $hard -PatchOk $po -PatchAll $pa
    $days = @(Get-LBDayCounts -StateDir $StateDir)
    $sum = { param($a, $b, $f) $t = 0; for ($i = $a; $i -lt $b; $i++) { $t += [int]$days[$i][$f] }; $t }
    # open work, most urgent first
    $w = @(); $add = { param($sev, $text, $go) [ordered]@{ sev = $sev; text = $text; go = $go } }
    $exp = $null; try { if ($License -and -not $License.Permanent -and $null -ne $License.DaysLeft) { $exp = [int]$License.DaysLeft } } catch { }
    if ($License -and -not $License.Valid) { $w += & $add 'Critical' 'لایسنس معتبر نیست | the license is not valid' 'updates' }
    if ($crit.Count) { $w += & $add 'Critical' "$($crit.Count) رخداد بحرانی باز است | $($crit.Count) critical incident(s) open" 'incidents' }
    $na = @($crit | Where-Object { -not $_.Owner }).Count; if ($na) { $w += & $add 'Warning' "$na رخداد بحرانی مسئول ندارد | $na critical incident(s) have no owner" 'incidents' }
    $ap = 0; try { $ap = @(Get-LBApprovals -StateDir $StateDir | Where-Object { $_.status -eq 'pending' }).Count } catch { }; if ($ap) { $w += & $add 'Warning' "$ap کار منتظر تایید مدیر دوم است | $ap action(s) wait for a second administrator" 'approvals' }
    if ($silent.Count) { $x = (@($silent | Sort-Object) | Select-Object -First 5) -join ', '; $w += & $add 'Warning' "$($silent.Count) سیستم بیش از یک ساعت خبری نداده ($x) | $($silent.Count) computer(s) silent for over an hour ($x)" 'computers' }
    if ($need.Count) { $x = (@($need | Sort-Object) | Select-Object -First 5) -join ', '; $w += & $add 'Warning' "$($need.Count) سیستم به‌روزرسانی امنیتی نصب‌نشده دارد ($x) | $($need.Count) computer(s) miss security updates ($x)" 'endpoints' }
    $bad = @($Jobs | Where-Object { $_.Enabled -and ($_.State -eq 'Missing' -or ($_.LastCode -and @(0, 267009, 267011, 2147946720) -notcontains [long]$_.LastCode)) }); if ($bad.Count) { $w += & $add 'Warning' "$($bad.Count) کار زمان‌بندی‌شده خطا دارد | $($bad.Count) scheduled job(s) failed" 'jobs' }
    try { $ej = Join-Path $StateDir 'engine.json'; if (Test-Path -LiteralPath $ej) { $eo = [IO.File]::ReadAllText($ej) | ConvertFrom-Json; if ([string]$eo.status -eq 'blocked') { $w += & $add 'Warning' "ضدویروس روی $($eo.computer) جلوی برنامه لاگ‌بوک را گرفته است | the antivirus on $($eo.computer) blocks the LogBok program" 'jobs' } } } catch { }
    if ($null -ne $exp -and $exp -ge 0 -and $exp -le 30) { $w += & $add 'Warning' "لایسنس تا $exp روز دیگر تمام می‌شود | the license ends in $exp day(s)" 'updates' }
    if ($oth) { $w += & $add 'Info' "$oth رخداد دیگر باز است | $oth other incident(s) open" 'incidents' }
    # what kind of wrong-password events happened this week
    $ver = [ordered]@{ breach = 0; attack = 0; stale = 0; user = 0; admin = 0 }
    for ($i = 0; $i -lt 7; $i++) {
        $f = Join-Path (Join-Path $StateDir 'findings') ($now.Date.AddDays(-$i).ToString('yyyy-MM-dd', $script:Inv) + '.ndjson'); if (-not (Test-Path -LiteralPath $f)) { continue }
        try { foreach ($l in [IO.File]::ReadLines($f)) { $g = [regex]::Match($l, '"key":"(?:BF\|(breach|attack|stale|user)|(ADMW))\|'); if ($g.Success) { if ($g.Groups[2].Success) { $ver.admin++ } else { $ver[$g.Groups[1].Value]++ } } } } catch { }
    }
    return [ordered]@{ score = $sc.score; parts = $sc.parts; days = $days; week = [ordered]@{ now = (& $sum 23 30 'c'); before = (& $sum 16 23 'c'); warnNow = (& $sum 23 30 'w'); warnBefore = (& $sum 16 23 'w') }
        work = @($w); signins = $ver; computers = [ordered]@{ all = $all; ok = $ok }; at = $now.ToString('yyyy-MM-dd HH:mm', $script:Inv) }
}
Export-ModuleMember -Function Get-LBDayCounts, Get-LBSecurityScore, Get-LBManageView
