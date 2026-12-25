# ==========================================================================
#  LogBok.AdminWatch.psm1 - learns how every administrator account normally signs in (v2.1.31)
#  For each account: the computers it comes from and the hours it is used. After a learning time, a sign-in
#  from a new computer, at a new hour, or by an administrator account never seen before gives ONE finding.
#  Memory: state\admin-watch.json. Reads events only; changes nothing on any computer.
# ==========================================================================
$script:Inv = [Globalization.CultureInfo]::InvariantCulture

function Get-LBAdminWatchSettings {
    param($Config)
    $o = @{ Enabled = $true; LearnDays = 7 }
    try { if ($null -ne $Config.AdminWatch.Enabled) { $o.Enabled = [bool]$Config.AdminWatch.Enabled } } catch { }
    try { if ([int]$Config.AdminWatch.LearnDays -ge 1) { $o.LearnDays = [math]::Min(60, [int]$Config.AdminWatch.LearnDays) } } catch { }
    return $o
}
function Get-LBAdminWatchState {
    param([string]$StateDir)
    $s = @{ first = ''; users = @{} }
    $f = Join-Path $StateDir 'admin-watch.json'
    if (-not (Test-Path -LiteralPath $f)) { return $s }
    try {
        $j = [IO.File]::ReadAllText($f) | ConvertFrom-Json
        # PowerShell 7 turns ISO dates into [datetime]; keep them as text
        $s.first = ConvertTo-LBWatchStamp $j.first
        foreach ($p in $j.users.PSObject.Properties) {
            $u = $p.Value; $src = @{}; if ($u.src) { foreach ($q in $u.src.PSObject.Properties) { $src[$q.Name] = [int]$q.Value } }
            $h = New-Object int[] 24; $i = 0; foreach ($x in @($u.hrs)) { if ($i -lt 24) { $h[$i] = [int]$x }; $i++ }
            $s.users[$p.Name] = @{ first = (ConvertTo-LBWatchStamp $u.first); last = (ConvertTo-LBWatchStamp $u.last); src = $src; hrs = $h; days = @($u.days | Where-Object { $_ } | ForEach-Object { [int]$_ }); n = [int]$u.n; hn = [int]$u.hn }
        }
    } catch { }
    return $s
}
function ConvertTo-LBWatchStamp { param($v) if ($v -is [datetime]) { return $v.ToString('yyyy-MM-ddTHH:mm:ss', $script:Inv) }; return [string]$v }
function ConvertFrom-LBWatchStamp { param([string]$s) $d = [datetime]::MinValue; if ([datetime]::TryParse($s, $script:Inv, [Globalization.DateTimeStyles]::None, [ref]$d)) { return $d }; return $null }
function Save-LBAdminWatchState {
    param([string]$StateDir, $State)
    $f = Join-Path $StateDir 'admin-watch.json'; $tmp = "$f.$PID.tmp"
    try { [IO.File]::WriteAllText($tmp, (ConvertTo-Json -InputObject $State -Depth 6 -Compress), (New-Object Text.UTF8Encoding($false))); Move-Item -LiteralPath $tmp -Destination $f -Force } catch { }
}

# IP -> computer name, from the computers LogBok already knows (a DHCP address that changes stays the same computer)
function Get-LBKnownHostMap {
    param([string]$StateDir)
    $m = @{}
    try { foreach ($t in @(Get-LBTargetList -StateDir $StateDir)) { if ([string]$t.Address -match '^\d+(\.\d+){3}$' -and $t.Name) { $m[[string]$t.Address] = ([string]$t.Name).ToUpperInvariant() } } } catch { }
    $k = Join-Path $StateDir 'agent-keys.json'
    if (Test-Path -LiteralPath $k) { try { foreach ($p in ([IO.File]::ReadAllText($k) | ConvertFrom-Json).PSObject.Properties) { if ([string]$p.Value.Ip -match '^\d+(\.\d+){3}$') { $m[[string]$p.Value.Ip] = $p.Name.ToUpperInvariant() } } } catch { } }
    return $m
}

# --- the decision (pure: records in, findings out; the state object is updated) ---------------------------
#  Record = @{ T = datetime; User; Machine; Source (IP, or computer name); Hand = $true when a person sits behind it (types 2, 7, 10, 11) }
function Update-LBAdminWatch {
    param($State, $Records, [int]$LearnDays = 7, [hashtable]$HostMap = @{})
    $out = @(); $new = @{}
    if (-not $State.first) { $fst = Get-Date; foreach ($r in $Records) { if ($r.T -lt $fst) { $fst = $r.T } }; $State.first = $fst.ToString('yyyy-MM-ddTHH:mm:ss', $script:Inv) }
    $gFirst = ConvertFrom-LBWatchStamp $State.first
    foreach ($r in @($Records | Sort-Object { $_.T })) {
        $u = ([string]$r.User).ToLowerInvariant(); $ip = [string]$r.Source; if (-not $u -or -not $ip) { continue }
        $src = if ($HostMap.ContainsKey($ip)) { $HostMap[$ip] } else { $ip.ToUpperInvariant() }
        $day = [int]$r.T.ToString('yyyyMMdd', $script:Inv); $hr = [int]$r.T.Hour
        $outside = Test-LBOutsideIp $ip
        $fresh = -not $State.users.ContainsKey($u)
        if ($fresh) { $State.users[$u] = @{ first = $r.T.ToString('yyyy-MM-ddTHH:mm:ss', $script:Inv); last = ''; src = @{}; hrs = (New-Object int[] 24); days = @(); n = 0; hn = 0 } }
        $e = $State.users[$u]; $uf = ConvertFrom-LBWatchStamp $e.first
        $ready = ($uf -and ($r.T - $uf).TotalDays -ge $LearnDays -and $e.n -ge 5 -and @($e.days).Count -ge 3)
        $why = @()
        # an administrator account that was never used while everything else was being learned
        if ($fresh -and $gFirst -and ($r.T - $gFirst).TotalDays -ge [math]::Max(14, 2 * $LearnDays)) { $why += 'account' }
        if (-not $e.src.ContainsKey($src)) {
            # many addresses of one internal network without a known name = changing (DHCP) addresses, not a new computer
            $roam = $false
            if (-not $outside -and $src -eq $ip -and $ip -match '^(\d+\.\d+\.\d+)\.\d+$') { $net = $Matches[1] + '.'; $roam = (@($e.src.Keys | Where-Object { $_.StartsWith($net) }).Count -ge 4) }
            if (($ready -and -not $roam) -or $outside) { $why += 'source' }
        }
        if ($r.Hand -and $ready -and $e.hn -ge 15 -and -not ($e.hrs[$hr] + $e.hrs[($hr + 23) % 24] + $e.hrs[($hr + 1) % 24])) { $why += 'hour' }
        if ($why.Count) {
            $k = "$u|$src"
            if (-not $new.ContainsKey($k)) {
                $new[$k] = @{ User = [string]$r.User; Src = $src; Ip = $ip; Machine = [string]$r.Machine; T = $r.T; Why = @(); Outside = $outside; Ready = $ready; Known = @($e.src.Keys | Sort-Object { - $e.src[$_] } | Select-Object -First 5); Hours = (Get-LBHourText $e.hrs); Days = @($e.days).Count }
            }
            foreach ($w in $why) { if ($new[$k].Why -notcontains $w) { $new[$k].Why += $w } }
        }
        # learn: one finding per new thing, then it is known
        $e.src[$src] = $day; $e.n++; $e.last = $r.T.ToString('yyyy-MM-ddTHH:mm:ss', $script:Inv)
        if ($r.Hand) { $e.hrs[$hr]++; $e.hn++ }
        if (@($e.days) -notcontains $day) { $e.days = @(@($e.days) + $day | Sort-Object | Select-Object -Last 60) }
    }
    foreach ($k in $new.Keys) { $out += (New-LBAdminWatchFinding $new[$k]) }
    # a computer that was not used for 90 days is new again; at most 500 accounts are kept
    $old = [int](Get-Date).AddDays(-90).ToString('yyyyMMdd', $script:Inv)
    foreach ($u in @($State.users.Keys)) { $e = $State.users[$u]; foreach ($s in @($e.src.Keys)) { if ($e.src[$s] -lt $old) { $e.src.Remove($s) } }; if (-not $e.src.Count) { $State.users.Remove($u) } }
    if ($State.users.Count -gt 500) { foreach ($u in @($State.users.Keys | Sort-Object { $State.users[$_].last } | Select-Object -First ($State.users.Count - 500))) { $State.users.Remove($u) } }
    return $out
}
# "07-18, 22" from an hour histogram
function Get-LBHourText {
    param($Hours)
    $p = @(); $a = -1
    for ($h = 0; $h -le 24; $h++) {
        $on = ($h -lt 24 -and [int]$Hours[$h] -gt 0)
        if ($on -and $a -lt 0) { $a = $h }
        if (-not $on -and $a -ge 0) { $b = $h; $p += ('{0:00}:00-{1:00}:00' -f $a, $b); $a = -1 }
    }
    return ($p -join ', ')
}
function New-LBAdminWatchFinding {
    param($X)
    $u = $X.User; $s = $X.Src; $tm = $X.T.ToString('HH:mm', $script:Inv)
    $crit = ($X.Outside -and $X.Ready) -or ($X.Why -contains 'source' -and $X.Why -contains 'hour') -or ($X.Outside -and $X.Why -contains 'account')
    $t = if ($X.Outside) { "مدیر $u از بیرون شبکه وارد شد ($s) | administrator $u signed in from outside the network ($s)" }
         elseif ($X.Why -contains 'account') { "حساب مدیریتی تازه $u برای اولین بار از $s وارد شد | new administrator account $u signed in for the first time, from $s" }
         elseif ($X.Why -contains 'source' -and $X.Why -contains 'hour') { "مدیر $u از سیستم تازه $s و در ساعت غیرعادی $tm وارد شد | administrator $u signed in from a new computer $s at an unusual hour $tm" }
         elseif ($X.Why -contains 'source') { "مدیر $u برای اولین بار از $s وارد شد | administrator $u signed in from $s for the first time" }
         else { "مدیر $u در ساعت غیرعادی $tm وارد شد | administrator $u signed in at an unusual hour $tm" }
    $L = @()
    if ($X.Outside) { $L += '- نشانی مبدا بیرون از شبکه شماست | - the source address is outside your network' }
    if ($X.Why -contains 'account') { $L += '- این حساب در دوره یادگیری هیچ ورودی نداشت | - this account never signed in during the learning time' }
    if ($X.Why -contains 'source') { if (@($X.Known).Count) { $kn = @($X.Known) -join ', '; $L += "- سیستم‌های همیشگی این مدیر: $kn | - usual computers of this administrator: $kn" } }
    if ($X.Why -contains 'hour' -and $X.Hours) { $L += "- ساعت‌های همیشگی: $($X.Hours) | - usual hours: $($X.Hours)" }
    if (-not $X.Ready) { $L += '- این حساب هنوز در دوره یادگیری است | - this account is still being learned' }
    $L += 'چه کنم: از خود مدیر بپرسید. اگر او نبوده، نشست را ببندید، رمز را عوض کنید و سیستم مبدا را بررسی کنید | What to do: ask the administrator. If it was not him or her, close the session, change the password and check the source computer'
    $L += "سیستم | computer: $($X.Machine)"; $L += "کاربر | user: $u"; $L += "IP مبدأ | source IP: $($X.Ip)"
    $w = $X.T.ToString('yyyy-MM-dd HH:mm:ss', $script:Inv); $L += "زمان ورود: $w | sign-in time: $w"
    return [pscustomobject]@{ Category = 'Behavior'; Severity = $(if ($crit) { 'Critical' } else { 'Warning' }); Machine = $X.Machine; Time = $X.T; Title = $t; Details = ($L -join "`n")
        Key = ('ADMW|{0}|{1}|{2}|{3}' -f (@($X.Why) -join '+'), $u, $s, $X.T.ToString('yyyyMMdd', $script:Inv)); Mitre = '' }
}

# --- reads the sign-ins of this run ------------------------------------------------------------------------
function Get-LBAdminSignIns {
    param($Config, [datetime]$Start)
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($s in (Get-LogBokSecuritySources -Config $Config)) {
        $log = if ($Config.CollectionMode -eq 'Collector') { $Config.ForwardedLog } else { 'Security' }
        foreach ($e in @(Get-LogBokEvents -LogName $log -Id 4624 -StartTime $Start -ComputerName $s.Computer -Config $Config)) {
            $m = Get-LBEventDataMap -Event $e
            $u = [string]$m['TargetUserName']; $lt = [string]$m['LogonType']
            if (-not $u -or $u -like '*$' -or $u -eq '-' -or $lt -notin '2', '3', '7', '10', '11') { continue }
            if ($u -match '^(DWM|UMFD)-\d+$' -or $u -in 'SYSTEM', 'ANONYMOUS LOGON', 'LOCAL SERVICE', 'NETWORK SERVICE' -or [string]$m['TargetDomainName'] -in 'NT AUTHORITY', 'NT SERVICE', 'IIS APPPOOL', 'Window Manager', 'Font Driver Host') { continue }
            # administrator = an administrative name, or a sign-in with a full administrator token
            if (-not (Test-LBPrivName $u $Config) -and [string]$m['ElevatedToken'] -notin '%%1842', 'Yes') { continue }
            $ip = ([string]$m['IpAddress']) -replace '^::ffff:', ''; $ws = ([string]$m['WorkstationName']) -replace '^\\\\', ''; $mc = ([string]$e.MachineName -split '\.')[0].ToUpperInvariant()
            if ($ip -in '', '-', '::1', '127.0.0.1', '0.0.0.0') { if ($lt -eq '3') { if (-not $ws -or $ws -eq '-' -or $ws -eq $mc) { continue }; $ip = $ws } else { $ip = $mc } }
            $out.Add([pscustomobject]@{ T = $e.TimeCreated; User = $u; Machine = $mc; Source = $ip; Hand = ($lt -ne '3') })
        }
    }
    return , $out
}
function Invoke-DetectAdminWatch {
    param($Config, [datetime]$Start)
    $set = Get-LBAdminWatchSettings $Config; if (-not $set.Enabled) { return @() }
    if (-not (Get-Command Test-LBPrivName -ErrorAction SilentlyContinue)) { Import-Module (Join-Path $PSScriptRoot 'LogBok.LogonIntel.psm1') -DisableNameChecking -Global -ErrorAction Stop }
    $sd = Get-LBStateDir -Config $Config
    # a report looks back over many hours: it lists what was found then, and learns nothing twice
    if ($Start -lt (Get-Date).AddHours(-7)) {
        try {
            if (-not (Get-Command Get-LBFindings -ErrorAction SilentlyContinue)) { Import-Module (Join-Path $PSScriptRoot 'LogBok.Findings.psm1') -DisableNameChecking -Global -ErrorAction Stop }
            return @(@((Get-LBFindings -Config $Config -From $Start -To (Get-Date) -Text '"admw|' -Max 500).Items) | Where-Object { [string]$_.key -like 'ADMW|*' } | ForEach-Object {
                [pscustomobject]@{ Category = [string]$_.cat; Severity = [string]$_.sev; Machine = [string]$_.host; Time = (ConvertTo-LBLocal $_.t); Title = [string]$_.title; Details = [string]$_.det; Key = [string]$_.key; Mitre = [string]$_.mitre } })
        } catch { return @() }
    }
    $st = Get-LBAdminWatchState -StateDir $sd
    $rec = Get-LBAdminSignIns -Config $Config -Start $Start
    if (-not $rec.Count -and $st.first) { return @() }
    $f = @(Update-LBAdminWatch -State $st -Records $rec -LearnDays $set.LearnDays -HostMap (Get-LBKnownHostMap -StateDir $sd))
    Save-LBAdminWatchState -StateDir $sd -State $st
    return $f
}
# list for the console
function Get-LBAdminWatchList {
    param([string]$StateDir, $Config)
    $set = Get-LBAdminWatchSettings $Config; $s = Get-LBAdminWatchState -StateDir $StateDir; $rows = @()
    foreach ($u in $s.users.Keys) {
        $e = $s.users[$u]; $f = ConvertFrom-LBWatchStamp $e.first; $left = 0; if ($f) { $left = [int][math]::Max(0, [math]::Ceiling($set.LearnDays - ((Get-Date) - $f).TotalDays)) }
        $rows += [ordered]@{ user = $u; first = $e.first; last = $e.last; sources = @($e.src.Keys | Sort-Object { - $e.src[$_] }); hours = (Get-LBHourText $e.hrs); count = $e.n; ready = ($left -eq 0 -and $e.n -ge 5 -and @($e.days).Count -ge 3); daysLeft = $left }
    }
    return @($rows | Sort-Object { $_.last } -Descending)
}
Export-ModuleMember -Function Get-LBAdminWatchSettings, Get-LBAdminWatchState, Save-LBAdminWatchState, Get-LBKnownHostMap, Update-LBAdminWatch, Get-LBHourText, Get-LBAdminSignIns, Invoke-DetectAdminWatch, Get-LBAdminWatchList
