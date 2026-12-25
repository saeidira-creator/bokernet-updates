# ==========================================================================
#  LogBok.LogonIntel.psm1 - what do these failed sign-ins mean? (v2.1.30)
#  Instead of only counting failures, a group (one account from one source) gets a verdict:
#    breach   a sign-in SUCCEEDED right after an attack              -> Critical
#    attack   password guessing (outside address, machine speed, admin account, unclear) -> Critical
#    enum     one source tries names that do not exist               -> Warning / Critical
#    stale    a service, task, mapped drive or phone keeps using an old password -> Warning, once a day
#    user     a person mistyped or forgot the password               -> Warning (no urgent mail)
#  Every verdict carries its reasons and what to do. No network access, no changes on any computer.
# ==========================================================================
$script:Inv = [Globalization.CultureInfo]::InvariantCulture

function Test-LBPrivName {
    param([string]$User, $Config)
    $n = ($User -split '\\')[-1]; $n = ($n -split '@')[0]
    if ($n -match '^(administrator|admin|root|sa|krbtgt)$' -or $n -match '(^|[._-])(adm|admin|administrator)([._-]|\d*$)') { return $true }
    $x = @(); try { $x = @($Config.Thresholds.PrivilegedUsers | Where-Object { $_ }) } catch { }
    return ($x -contains $n)
}
function Test-LBOutsideIp {
    param([string]$Ip)
    $a = $null; if (-not [Net.IPAddress]::TryParse($Ip, [ref]$a)) { return $false }
    if ($a.AddressFamily -eq 'InterNetworkV6') { return -not ($a.IsIPv6LinkLocal -or $a.IsIPv6SiteLocal -or $Ip -match '^(::1?$|f[cd])') }
    $b = $a.GetAddressBytes()
    return -not ($b[0] -in 0, 10, 127 -or ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) -or ($b[0] -eq 192 -and $b[1] -eq 168) -or ($b[0] -eq 169 -and $b[1] -eq 254) -or ($b[0] -eq 100 -and $b[1] -ge 64 -and $b[1] -le 127))
}
# one wrong password is often written as two events (for example 4625 + 4776): count it once
function Get-LBAttemptTimes {
    param($Events)      # objects with T (datetime) and Id (int)
    $out = New-Object System.Collections.Generic.List[datetime]; $ids = @{}; $t0 = [datetime]::MinValue
    foreach ($e in @($Events | Sort-Object T)) {
        if ($out.Count -and ($e.T - $t0).TotalSeconds -le 2 -and -not $ids.ContainsKey([int]$e.Id)) { $ids[[int]$e.Id] = 1; continue }
        $out.Add($e.T); $t0 = $e.T; $ids = @{ [int]$e.Id = 1 }
    }
    return , $out
}
function Get-LBPeak {
    param($Times, [double]$Minutes)
    $p = 0; $i = 0; $t = @($Times | ForEach-Object { $_ })
    for ($j = 0; $j -lt $t.Count; $j++) { while (($t[$j] - $t[$i]).TotalMinutes -gt $Minutes) { $i++ }; if ($j - $i + 1 -gt $p) { $p = $j - $i + 1 } }
    return $p
}
# a program repeats at nearly equal distances, a person does not. Quick retries (within 5 s) count as one step.
function Get-LBRhythm {
    param($Times)
    $c = New-Object System.Collections.Generic.List[datetime]; $last = [datetime]::MinValue
    foreach ($x in $Times) { if (-not $c.Count -or ($x - $last).TotalSeconds -gt 5) { $c.Add($x) }; $last = $x }
    if ($c.Count -lt 5) { return $null }
    $g = @(for ($i = 1; $i -lt $c.Count; $i++) { ($c[$i] - $c[$i - 1]).TotalSeconds }); $s = @($g | Sort-Object); $med = $s[[int][math]::Floor($s.Count / 2)]
    if ($med -lt 20) { return $null }
    $near = @($g | Where-Object { [math]::Abs($_ - $med) -le [math]::Max(5, $med * 0.2) }).Count
    if ($near / $g.Count -ge 0.7) { return $med }
    return $null
}
function Get-LBSpanText { param([double]$Sec, [string]$L) if ($Sec -lt 90) { if ($L -eq 'en') { "$([int]$Sec) seconds" } else { "$([int]$Sec) ثانیه" } } elseif ($Sec -lt 5400) { if ($L -eq 'en') { "$([int][math]::Round($Sec/60)) minutes" } else { "$([int][math]::Round($Sec/60)) دقیقه" } } else { $h = [math]::Round($Sec / 3600, 1).ToString($script:Inv); if ($L -eq 'en') { "$h hours" } else { "$h ساعت" } } }

# --- the verdict (pure: no reading of logs, so it can be tested) ------------------------------------
#  Codes  : NTSTATUS / Kerberos codes seen      Types: Windows logon types seen
#  Success: time of the first successful sign-in of the same account from the same source after at least 3 failures, or $null
function Get-LBLogonVerdict {
    param([string]$User, [string]$Source, $Times, [string[]]$Codes = @(), [string[]]$Types = @(), $Success = $null, [int]$OtherUsers = 0, [int]$Threshold = 10, [double]$WindowMinutes = 15, $Config)
    $t = @($Times | Sort-Object); $n = $t.Count; if (-not $n) { return $null }
    $peak = Get-LBPeak $t $WindowMinutes; $fast = Get-LBPeak $t 0.25
    $out = Test-LBOutsideIp $Source; $priv = Test-LBPrivName $User $Config
    $lc = @($Codes | Where-Object { $_ } | ForEach-Object { $_.ToLowerInvariant() } | Select-Object -Unique)
    $ghost = ($lc.Count -gt 0 -and @($lc | Where-Object { $_ -notin '0xc0000064', '0x6' }).Count -eq 0)
    $svc = @($Types | Where-Object { $_ -in '4', '5' }).Count -gt 0
    $hand = ($Types.Count -gt 0 -and @($Types | Where-Object { $_ -notin '2', '7', '11' }).Count -eq 0)
    $beat = Get-LBRhythm $t
    $v = 'none'; $sev = 'Info'; $score = 0; $why = New-Object System.Collections.Generic.List[string]
    $limOut = [math]::Min(5, $Threshold); $hot = ($peak -ge $Threshold)

    if ($out) { $score += 35; $why.Add('از بیرون شبکه می‌آید | it comes from outside the network') }
    if ($fast -ge 8) { $score += 30; $why.Add("سرعت ماشینی: $fast تلاش در ۱۵ ثانیه | machine speed: $fast attempts in 15 seconds") }
    if ($priv) { $score += 15; $why.Add('حساب مدیریتی است | it is an administrative account') }
    if ($ghost) { $score += 10; $why.Add('این حساب وجود ندارد | this account does not exist') }
    if ($OtherUsers -ge 2) { $score += 20; $why.Add("همین مبدا $OtherUsers حساب دیگر را هم امتحان کرده | the same source also tried $OtherUsers other accounts") }
    if ($hot) { $score += 15; $why.Add("$peak تلاش در $([int]$WindowMinutes) دقیقه | $peak attempts in $([int]$WindowMinutes) minutes") }

    $before = if ($Success) { @($t | Where-Object { $_ -lt $Success }).Count } else { 0 }
    $attackLike = ($fast -ge 8 -or $OtherUsers -ge 4 -or ($out -and $peak -ge $limOut))
    if ($Success -and $before -ge 5 -and $attackLike) {
        $v = 'breach'; $sev = 'Critical'; $score = [math]::Max(90, $score)
        $why.Insert(0, "بعد از $before تلاش ناموفق، ورود موفق شد | a sign-in succeeded after $before failures")
    }
    elseif ($svc -and -not $out) { if ($n -ge 3) { $v = 'stale'; $why.Add('ورود از نوع سرویس یا کار زمان‌بندی‌شده است | the sign-in is made by a service or scheduled task') } }
    elseif ($null -ne $beat -and -not $out -and $fast -lt 8 -and $OtherUsers -lt 2 -and -not $ghost -and -not $hand) {
        $v = 'stale'; $why.Add("تلاش‌ها منظم تکرار می‌شوند، حدود هر $(Get-LBSpanText $beat 'fa') | attempts repeat regularly, about every $(Get-LBSpanText $beat 'en')")
    }
    elseif ($hot -or ($out -and $peak -ge $limOut)) {
        if ($hand -and -not $priv -and $fast -lt 8 -and $OtherUsers -lt 2) { $v = 'user'; $why.Add('رمز پشت خود سیستم وارد شده است | the password was typed at the computer itself') }
        elseif ($Success -and -not $priv -and $OtherUsers -lt 2 -and $peak -lt 2 * $Threshold) { $v = 'user'; $why.Add('بعد از چند اشتباه، همان کاربر از همان سیستم درست وارد شد | after some mistakes the same user signed in correctly from the same computer') }
        else { $v = 'attack' }
    }
    elseif ($Success -and $before -ge 3 -and -not $out) { $v = 'user'; $why.Add('بعد از چند اشتباه، همان کاربر از همان سیستم درست وارد شد | after some mistakes the same user signed in correctly from the same computer') }
    elseif ($n -ge 3) { $v = 'user' }

    switch ($v) {
        'attack' { $sev = 'Critical'; $score = [math]::Max(60, $score) }
        # an old password of an administrator account needs attention today; it stays visible as critical only at attack rate
        'stale'  { $sev = $(if ($priv -and $hot) { 'Critical' } else { 'Warning' }); $score = [math]::Max(25, [math]::Min(55, $score)) }
        'user'   { $sev = $(if ($hot) { 'Warning' } else { 'Info' }); $score = [math]::Min(35, $score) }
    }
    $name = switch ($v) { 'breach' { 'احتمال نفوذ | possible break-in' } 'attack' { 'حمله حدس رمز | password guessing' } 'stale' { 'رمز قدیمی ذخیره‌شده | old saved password' } 'user' { 'اشتباه یا فراموشی کاربر | user mistake or forgotten password' } default { 'طبیعی | normal' } }
    $do = switch ($v) {
        'breach' { 'فورا رمز این حساب را عوض کنید، نشست‌های بازش را ببندید و سیستم مبدا را بررسی کنید | change this password now, close its open sessions and check the source computer' }
        'attack' { if ($out) { 'مطمئن شوید این سرویس روی اینترنت باز نیست و آدرس مبدا بسته شده است | make sure this service is not open to the internet and the source address is blocked' } else { 'سیستم مبدا را همین امروز بررسی کنید؛ شاید آلوده باشد | check the source computer today; it may be infected' } }
        'stale'  { 'روی سیستم مبدا سرویس‌ها، کارهای زمان‌بندی‌شده، درایوهای شبکه و رمزهای ذخیره‌شده را با رمز تازه به‌روز کنید؛ اگر این مبدا را نمی‌شناسید، آن را حمله بدانید | on the source computer update services, scheduled tasks, mapped drives and saved passwords with the new password; if you do not know this source, treat it as an attack' }
        'user'   { if ($sev -eq 'Info' -and $Success) { 'کاری لازم نیست | nothing to do' } else { 'از کاربر بپرسید خودش بوده؛ اگر رمز را فراموش کرده، آن را عوض کنید | ask the user whether it was them; reset the password if they forgot it' } }
        default  { 'کاری لازم نیست | nothing to do' }
    }
    if (-not $why.Count) { $why.Add('تعداد کم است و نشانه حمله ندارد | few attempts and no sign of an attack') }
    return [pscustomobject]@{ Verdict = $v; Severity = $sev; Score = [int][math]::Min(100, $score); Name = $name; Why = @($why); Do = $do; Attempts = $n; Peak = $peak; First = $t[0]; Last = $t[-1]; Success = $Success; Outside = $out; Privileged = $priv }
}

# --- slow attempts: a small memory of the last 24 hours -----------------------------------------------
#  state\logon-memory.json: "computer|user|source" -> last 60 attempt times + codes + types. An attack of one try every ten
#  minutes, or a service that fails every half hour, never reaches the 15-minute limit; here it does.
function Update-LBLogonMemory {
    param([string]$StateDir, [hashtable]$Groups, [int]$MaxKeys = 1500)
    $f = Join-Path $StateDir 'logon-memory.json'; $m = @{}; $cut = [datetime]::UtcNow.AddHours(-24)
    if (Test-Path -LiteralPath $f) { try { foreach ($p in ([IO.File]::ReadAllText($f) | ConvertFrom-Json).PSObject.Properties) { $m[$p.Name] = @{ t = @($p.Value.t | ForEach-Object { [long]$_ }); c = @($p.Value.c | Where-Object { $_ }); y = @($p.Value.y | Where-Object { $_ }) } } } catch { $m = @{} } }
    foreach ($k in $Groups.Keys) {
        $g = $Groups[$k]; if (-not $m.ContainsKey($k)) { $m[$k] = @{ t = @(); c = @(); y = @() } }
        $e = $m[$k]; $max = [long]0; foreach ($x in $e.t) { if ($x -gt $max) { $max = $x } }
        # the scan windows overlap: only attempts later than the last remembered one are new
        $new = @($g.Times | ForEach-Object { [long][math]::Floor(($_.ToUniversalTime() - [datetime]'1970-01-01').TotalSeconds) } | Where-Object { $_ -gt $max + 2 })
        $e.t = @(@($e.t) + $new); $e.c = @(@($e.c) + @($g.Codes) | Where-Object { $_ } | Select-Object -Unique -First 6); $e.y = @(@($e.y) + @($g.Types) | Where-Object { $_ } | Select-Object -Unique -First 6)
    }
    $c0 = [long][math]::Floor(($cut - [datetime]'1970-01-01').TotalSeconds)
    foreach ($k in @($m.Keys)) { $m[$k].t = @($m[$k].t | Where-Object { $_ -ge $c0 } | Sort-Object | Select-Object -Last 60); if (-not $m[$k].t.Count) { $m.Remove($k) } }
    if ($m.Count -gt $MaxKeys) { foreach ($k in @($m.Keys | Sort-Object { $m[$_].t[-1] } | Select-Object -First ($m.Count - $MaxKeys))) { $m.Remove($k) } }
    try { $tmp = "$f.$PID.tmp"; [IO.File]::WriteAllText($tmp, (ConvertTo-Json -InputObject $m -Depth 4 -Compress), (New-Object Text.UTF8Encoding($false))); Move-Item -LiteralPath $tmp -Destination $f -Force } catch { }
    return $m
}
function ConvertFrom-LBUnix { param([long]$S) return ([datetime]::SpecifyKind([datetime]'1970-01-01', 'Utc')).AddSeconds($S).ToLocalTime() }

# text of a finding: conclusion first, then the reasons, then the raw facts
function Format-LBVerdictDetails {
    param($V, [string]$Machine, [string]$User, [string]$Source, [string]$Facts)
    $n = $V.Name -split ' \| ', 2
    $L = @("نتیجه: $($n[0]) (امتیاز خطر: $($V.Score) از ۱۰۰) | Verdict: $($n[1]) (risk: $($V.Score) of 100)")
    foreach ($w in $V.Why) { $p = $w -split ' \| ', 2; $L += "- $($p[0]) | - $($p[1])" }
    $d = $V.Do -split ' \| ', 2; $L += "چه کنم: $($d[0]) | What to do: $($d[1])"
    if ($V.Success) { $s = $V.Success.ToString('yyyy-MM-dd HH:mm:ss', $script:Inv); $L += "ورود موفق در $s | successful sign-in at $s" }
    return (($L -join "`n") + $(if ($Facts) { "`n" + $Facts } else { '' }))
}
function Get-LBVerdictTitle {
    param($V, [string]$User, [string]$Source)
    $n = $V.Attempts
    switch ($V.Verdict) {
        'breach' { "احتمال نفوذ: ورود موفق $User از $Source بعد از حمله | possible break-in: $User signed in from $Source after an attack" }
        'attack' { "حمله حدس رمز: $n تلاش ناموفق برای $User از $Source | password guessing: $n failed attempts for $User from $Source" }
        'stale'  { "رمز قدیمی: چیزی روی $Source با رمز قدیمی $User تلاش می‌کند | old password: something on $Source keeps using an old password of $User" }
        default  { "کاربر $User رمز را $n بار از $Source اشتباه زد | user $User mistyped the password $n times from $Source" }
    }
}

# --- report: one row per account and source ------------------------------------------------------------
function Get-LBLogonVerdictRows {
    param($Records, $SuccessRecords, $Config, [int]$Threshold = 10, [double]$WindowMinutes = 15)
    $fld = { param($r, $n) $x = ''; try { $x = [string]$r.d.$n } catch { }; if ($x -eq '-') { '' } else { $x } }
    $src = { param($r) $i = ([string]$r.ip) -replace '^::ffff:', ''; if ($i -in '', '-', '::1', '127.0.0.1') { $i = & $fld $r 'WorkstationName' }; if (-not $i) { $i = & $fld $r 'Workstation' }; if (-not $i) { $i = [string]$r.host }; return ($i -replace '^\\\\', '').ToLowerInvariant() }
    $g = @{}; $by = @{}
    foreach ($r in $Records) {
        $id = [int]$r.id; $u = [string]$r.user; if (-not $u -or $u -like '*$') { continue }
        $st = & $fld $r 'SubStatus'; if (-not $st -or $st -eq '0x0') { $st = & $fld $r 'Status' }
        if ($id -eq 4776 -and (-not $st -or $st -eq '0x0')) { continue }
        $s = & $src $r; $k = $u.ToLowerInvariant() + '|' + $s
        if (-not $g.ContainsKey($k)) { $g[$k] = @{ u = $u; s = $s; e = @{}; c = @{}; y = @{}; h = @{} } }
        $x = $g[$k]; $hk = [string]$r.host; if (-not $x.e.ContainsKey($hk)) { $x.e[$hk] = New-Object System.Collections.Generic.List[object] }
        $x.e[$hk].Add([pscustomobject]@{ T = $r.time; Id = $id }); if ($st) { $x.c[$st] = 1 }; $lt = & $fld $r 'LogonType'; if ($lt) { $x.y[$lt] = 1 }; $x.h[[string]$r.host] = 1
        if (-not $by.ContainsKey($s)) { $by[$s] = @{} }; $by[$s][$u.ToLowerInvariant()] = 1
    }
    $ok = @{}
    foreach ($r in $SuccessRecords) { $k = ([string]$r.user).ToLowerInvariant() + '|' + (& $src $r); if ($g.ContainsKey($k)) { if (-not $ok.ContainsKey($k)) { $ok[$k] = New-Object System.Collections.Generic.List[datetime] }; $ok[$k].Add($r.time) } }
    $out = @()
    foreach ($k in $g.Keys) {
        # the same attempt is recorded on the computer and on the domain controller: use the computer that saw the most
        $x = $g[$k]; $t = $null; foreach ($hk in $x.e.Keys) { $q = Get-LBAttemptTimes $x.e[$hk]; if ($null -eq $t -or $q.Count -gt $t.Count) { $t = $q } }
        if ($t.Count -lt 3) { continue }
        $s1 = $null; if ($ok.ContainsKey($k)) { $s1 = $ok[$k] | Sort-Object | Where-Object { $_ -gt $t[2] } | Select-Object -First 1 }
        $v = Get-LBLogonVerdict -User $x.u -Source $x.s -Times $t -Codes @($x.c.Keys) -Types @($x.y.Keys) -Success $s1 -OtherUsers ($by[$x.s].Count - 1) -Threshold $Threshold -WindowMinutes $WindowMinutes -Config $Config
        $out += [pscustomobject]@{ User = $x.u; Source = $x.s; Hosts = ((@($x.h.Keys) | Sort-Object | Select-Object -First 4) -join ', '); V = $v }
    }
    return @($out | Sort-Object { - $_.V.Score }, { - $_.V.Attempts })
}
Export-ModuleMember -Function Get-LBLogonVerdict, Get-LBAttemptTimes, Get-LBPeak, Get-LBRhythm, Test-LBOutsideIp, Test-LBPrivName, Update-LBLogonMemory, ConvertFrom-LBUnix, Format-LBVerdictDetails, Get-LBVerdictTitle, Get-LBLogonVerdictRows
