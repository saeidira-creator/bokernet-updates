# ==========================================================================
#  LogBok.Response.psm1 - what can be done about THIS finding, and doing it with one click (v2.1.31)
#  The plan is made from the kind of finding. Steps are only suggested; nothing runs before an administrator presses the
#  button. Work on other computers goes through the LogBok agent (no WinRM needed) and can be undone.
# ==========================================================================
$script:Inv = [Globalization.CultureInfo]::InvariantCulture

function Get-LBActiveAgents { param([string]$StateDir) $h = @{}; $k = Join-Path $StateDir 'agent-keys.json'; if (Test-Path -LiteralPath $k) { try { foreach ($p in ([IO.File]::ReadAllText($k) | ConvertFrom-Json).PSObject.Properties) { if ([string]$p.Value.Status -eq 'active') { $h[$p.Name.ToUpperInvariant()] = [string]$p.Value.Ip } } } catch { } }; return $h }
function Get-LBShortHost { param([string]$n) return (($n -split '[ (]')[0] -split '\.')[0].ToUpperInvariant() }
# open sessions of one account on this server and on every computer with an agent (their report of the last minutes)
function Get-LBUserSessions {
    param([string]$StateDir, [string]$User)
    $u = (($User -split '\\')[-1] -split '@')[0]; $out = @(); $me = ([string]$env:COMPUTERNAME).ToUpperInvariant()
    try { if (-not (Get-Command Get-LBLiveSessions -ErrorAction SilentlyContinue)) { Import-Module (Join-Path $PSScriptRoot 'LogBok.Sessions.psm1') -DisableNameChecking -Global -ErrorAction Stop }
        foreach ($x in @(Get-LBLiveSessions)) { if ((([string]$x.u) -split '\\')[-1] -eq $u) { $out += [pscustomobject]@{ Host = $me; Id = [int]$x.id; Self = $true } } } } catch { }
    $pd = Join-Path $StateDir 'push'
    if (Test-Path -LiteralPath $pd) {
        foreach ($d in @(Get-ChildItem -LiteralPath $pd -Directory)) {
            $f = Join-Path $d.FullName 'sessions.json'
            if (-not (Test-Path -LiteralPath $f) -or $d.Name -eq $me) { continue }
            if ((Get-Item -LiteralPath $f).LastWriteTime -lt (Get-Date).AddMinutes(-15)) { continue }
            try { foreach ($x in @(([IO.File]::ReadAllText($f) | ConvertFrom-Json).Data | Where-Object { $_ })) { if ((([string]$x.u) -split '\\')[-1] -eq $u -and [int]$x.id -gt 0) { $out += [pscustomobject]@{ Host = $d.Name.ToUpperInvariant(); Id = [int]$x.id; Self = $false } } } } catch { }
        }
    }
    return $out
}
function Get-LBFindingKind {
    param($R)
    $k = [string]$R.key
    if ($k -match '^BF\|(\w+)\|') { return $Matches[1] }
    if ($k -like 'SPRAY|*') { return 'attack' }
    if ($k -like 'ADMW|*') { return 'admin' }
    switch -Regex ([string]$R.cat) { '^Ransomware$' { return 'ransom' } '^(Defender|FileSuspicion|Malware)$' { return 'malware' } '^(BruteForce|Guard|SqlLogin|IISAttack|FtpAttack)$' { return 'attack' } '^(ADAttack|Correlation)$' { return 'breach' } }
    return 'other'
}
# --- the plan: steps with a stable key; Rec = recommended (pre-selected in the console)
function Get-LBResponsePlan {
    param([string]$StateDir, $Finding, $Entities, [string]$ConsoleUser, $Blocked = @())
    $kind = Get-LBFindingKind $Finding; $s = @(); $me = ([string]$env:COMPUTERNAME).ToUpperInvariant()
    $ag = Get-LBActiveAgents $StateDir; $hn = Get-LBShortHost ([string]$Finding.host); $dcs = @()
    try { $dcs = @(Get-LBADDomains -StateDir $StateDir | ForEach-Object { $_.DC; $_.Server } | Where-Object { $_ } | ForEach-Object { Get-LBShortHost ([string]$_) }) } catch { }
    foreach ($ip in @($Entities.Ips | Select-Object -First 3)) {
        $o = Test-LBOutsideIp $ip; if ($Blocked -contains $ip) { continue }
        $s += [ordered]@{ key = "block|$ip"; act = 'block'; text = "بستن نشانی $ip به مدت ۲۴ ساعت | block address $ip for 24 hours"; rec = ($o -and $kind -in 'breach', 'attack', 'admin'); note = $(if (-not $o) { 'این نشانی داخل شبکه است | this address is inside your network' } else { '' }) }
    }
    foreach ($u in @($Entities.Users | Select-Object -First 3)) {
        $sh = (($u -split '\\')[-1] -split '@')[0]; if ($sh -notmatch '^[A-Za-z0-9_.\- ]{1,64}$' -and $sh -notmatch '^[\p{L}\p{N}_.\- ]{1,64}$') { continue }
        $n = @(Get-LBUserSessions -StateDir $StateDir -User $sh).Count; $self = ($sh -eq (($ConsoleUser -split '\\')[-1]))
        if ($n) { $s += [ordered]@{ key = "sessions|$sh"; act = 'sessions'; text = "بستن $n نشست باز $sh | close $n open session(s) of $sh"; rec = ($kind -eq 'breach' -and -not $self); note = 'کار ذخیره‌نشده کاربر از دست می‌رود | unsaved work of the user is lost' } }
        if ($self -or $sh -in 'krbtgt', 'SYSTEM') { continue }
        $big = ($sh -eq 'Administrator')
        $s += [ordered]@{ key = "disable|$sh"; act = 'disable'; text = "غیرفعال کردن حساب $sh | disable the account $sh"; rec = ($kind -eq 'breach' -and -not $big); note = $(if ($big) { 'اول مطمئن شوید مدیر دیگری دارید | first make sure another administrator exists' } else { 'با دکمه فعال‌سازی برمی‌گردد | can be undone with the enable button' }) }
    }
    # isolate: the attacked/infected computer, and the source computer when it is one of ours
    $iso = @(); if ($hn) { $iso += $hn }
    foreach ($ip in @($Entities.Ips)) { foreach ($k in $ag.Keys) { if ($ag[$k] -eq $ip -and $iso -notcontains $k) { $iso += $k } } }
    foreach ($h in $iso) {
        if ($h -eq $me -or -not $ag.ContainsKey($h)) { continue }
        $dc = ($dcs -contains $h)
        $s += [ordered]@{ key = "isolate|$h"; act = 'isolate'; text = "جدا کردن سیستم $h از شبکه | isolate the computer $h from the network"; rec = ($kind -eq 'ransom' -and -not $dc); note = $(if ($dc) { 'این سیستم کنترل‌کننده دامنه است؛ جدا کردنش ورود همه را قطع می‌کند | this is a domain controller; isolating it stops every sign-in' } else { 'فقط ارتباط با سرور لاگ‌بوک باز می‌ماند | only the LogBok server stays reachable' }) }
        if ($kind -in 'malware', 'ransom') { $s += [ordered]@{ key = "scan|$h"; act = 'scan'; text = "اسکن ضدویروس $h | antivirus scan of $h"; rec = $true; note = '' } }
    }
    if ($s.Count) { $s += [ordered]@{ key = 'incident|'; act = 'incident'; text = 'ثبت رخداد به نام من و شروع بررسی | open an incident in my name and start the investigation'; rec = ($kind -in 'breach', 'attack', 'ransom', 'malware'); note = '' } }
    return [ordered]@{ kind = $kind; steps = @($s) }
}

# --- accounts: domain first (saved domain account, or the domain of this server), then the computer itself
function Find-LBDomainUser {
    param([string]$StateDir, [string]$User)
    $try = @()
    try { foreach ($d in @(Get-LBADDomains -StateDir $StateDir)) { $c = Get-LBADDomainConn -StateDir $StateDir -Id ([string]$d.Id); $try += , @([string]$c.Server, (ConvertTo-LBDomainCred -Credential $c.Credential -Domain ([string]$d.Fqdn))) } } catch { }
    try { if ((Get-CimInstance Win32_ComputerSystem -ErrorAction Stop).PartOfDomain) { $try += , @('', $null) } } catch { }
    $q = $User -replace '([\\*()\x00])', ''
    foreach ($t in $try) {
        try {
            $mk = { param($p) if ($t[1]) { New-Object DirectoryServices.DirectoryEntry($p, $t[1].UserName, $t[1].GetNetworkCredential().Password) } else { New-Object DirectoryServices.DirectoryEntry($p) } }
            $pre = if ($t[0]) { "LDAP://$($t[0])/" } else { 'LDAP://' }
            $base = [string](& $mk ($pre + 'RootDSE')).Properties['defaultNamingContext'].Value; if (-not $base) { continue }
            $ds = New-Object DirectoryServices.DirectorySearcher((& $mk ($pre + $base)), "(&(objectCategory=person)(objectClass=user)(sAMAccountName=$q))"); $ds.ClientTimeout = [TimeSpan]::FromSeconds(15)
            $hit = $ds.FindOne(); if ($hit) { return $hit.GetDirectoryEntry() }
        } catch { }
    }
    return $null
}
function Set-LBAccount {
    # Mode: disable | enable | unlock. Returns a bilingual sentence, or throws. Queued agent work gives its id in $global:LBLastActionId.
    param([string]$StateDir, [string]$InstallDir, [string]$User, [string]$Mode, [string]$HostName, [string]$By)
    $global:LBLastActionId = ''; $sh = (($User -split '\\')[-1] -split '@')[0]
    $fa = @{ disable = 'غیرفعال شد'; enable = 'فعال شد'; unlock = 'از قفل خارج شد' }[$Mode]; $en = @{ disable = 'disabled'; enable = 'enabled'; unlock = 'unlocked' }[$Mode]
    $de = Find-LBDomainUser -StateDir $StateDir -User $sh
    if ($de) {
        $uac = [int]$de.Properties['userAccountControl'].Value
        switch ($Mode) { 'disable' { $de.Properties['userAccountControl'].Value = ($uac -bor 2) } 'enable' { $de.Properties['userAccountControl'].Value = ($uac -band (-bnot 2)) } default { $de.Properties['lockoutTime'].Value = 0 } }
        $de.CommitChanges(); return "حساب $sh در دامنه $fa | the domain account $sh was $en"
    }
    $h = Get-LBShortHost $HostName; $me = ([string]$env:COMPUTERNAME).ToUpperInvariant()
    if (-not $h -or $h -eq $me) {
        $lu = Get-LocalUser -Name $sh -ErrorAction SilentlyContinue; if (-not $lu) { throw "حساب $sh پیدا نشد | the account $sh was not found" }
        Import-Module (Join-Path $InstallDir 'LogBok.Identity.psm1') -DisableNameChecking -Global
        switch ($Mode) { 'disable' { Disable-LogBokUser -User $sh } 'enable' { Enable-LogBokUser -User $sh } default { Unlock-LogBokUser -User $sh } }
        if ($Mode -ne 'unlock' -and (Get-LocalUser -Name $sh).Enabled -ne ($Mode -eq 'enable')) { throw "حساب $sh تغییر نکرد | the account $sh did not change" }
        return "حساب محلی $sh روی این سرور $fa | the local account $sh on this server was $en"
    }
    if (-not (Get-LBActiveAgents $StateDir).ContainsKey($h)) { throw "حساب $sh در دامنه نیست و $h ایجنت فعال ندارد | $sh is not a domain account and $h has no active agent" }
    $q = @(Add-LBAgentAction -StateDir $StateDir -Hosts @($h) -Type "$Mode-user" -Arguments @{ user = $sh } -By $By); if ($q.Count) { $global:LBLastActionId = [string]$q[0].Id }
    return "دستور به ایجنت $h داده شد | sent to the agent of $h"
}
# --- carry out the chosen steps; each step reports on its own, one failure does not stop the others
function Invoke-LBResponse {
    param([string]$StateDir, [string]$InstallDir, $Config, $Finding, $Plan, [string[]]$Keys, [string]$By)
    $out = @()
    foreach ($st in @($Plan.steps | Where-Object { $Keys -contains $_.key })) {
        $v = ($st.key -split '\|', 2)[1]; $r = [ordered]@{ key = $st.key; text = $st.text; ok = $true; msg = ''; ids = @() }
        try {
            switch ($st.act) {
                'block'    { [void](Add-LBGuardManualBlock -InstallDir $InstallDir -Ip $v -Minutes 1440); $r.msg = 'بسته شد | blocked' }
                'disable'  { $r.msg = Set-LBAccount -StateDir $StateDir -InstallDir $InstallDir -User $v -Mode 'disable' -HostName ([string]$Finding.host) -By $By; if ($global:LBLastActionId) { $r.ids = @($global:LBLastActionId) } }
                'sessions' {
                    $n = 0; $bad = ''; foreach ($x in @(Get-LBUserSessions -StateDir $StateDir -User $v)) {
                        try { if ($x.Self) { [void](Invoke-LBSessionAction -Id $x.Id -Action logoff) } else { $r.ids += @(Add-LBAgentAction -StateDir $StateDir -Hosts @($x.Host) -Type 'logoff-session' -Arguments @{ id = $x.Id } -By $By | ForEach-Object { [string]$_.Id }) }; $n++ } catch { $bad = $_.Exception.Message } }
                    if ($bad) { throw $bad }; $r.msg = "$n نشست | $n session(s)"
                }
                'isolate'  { $r.ids = @(Add-LBAgentAction -StateDir $StateDir -Hosts @($v) -Type 'isolate' -By $By | ForEach-Object { [string]$_.Id }); $r.msg = "دستور به ایجنت $v داده شد | sent to the agent of $v" }
                'scan'     { $r.ids = @(Add-LBAgentAction -StateDir $StateDir -Hosts @($v) -Type 'defender-scan' -By $By | ForEach-Object { [string]$_.Id }); $r.msg = "دستور به ایجنت $v داده شد | sent to the agent of $v" }
                'incident' {
                    $f = [pscustomobject]@{ Machine = [string]$Finding.host; Category = [string]$Finding.cat; Title = [string]$Finding.title; Severity = $(if ($Finding.sev -eq 'Info') { 'Warning' } else { [string]$Finding.sev }); Key = [string]$Finding.key }
                    $i = @(Get-LBIncidents -Config $Config | Where-Object { $_.Status -ne 'Closed' -and $_.Machine -eq $f.Machine -and $_.Category -eq $f.Category }) | Select-Object -First 1
                    if (-not $i) { $i = @(Update-LBIncidents -Config $Config -Findings @($f) | Where-Object { $_.Status -ne 'Closed' -and $_.Machine -eq $f.Machine -and $_.Category -eq $f.Category }) | Select-Object -First 1 }
                    [void](Set-LBIncident -Config $Config -Id ([string]$i.Id) -Status 'Investigating' -Owner $By); $r.msg = 'ثبت شد | recorded'
                }
            }
        } catch { $r.ok = $false; $r.msg = $_.Exception.Message }
        $out += $r
    }
    return $out
}
Export-ModuleMember -Function Get-LBActiveAgents, Get-LBUserSessions, Get-LBFindingKind, Get-LBResponsePlan, Find-LBDomainUser, Set-LBAccount, Invoke-LBResponse, Get-LBShortHost
