# ==========================================================================
#  LogBok.Core.psm1 - shared core of the LogBok engine
#  Includes: config loading, logging, state, email anti-flood, email sending,
#         event query helpers (local/remote/Collector) and the threshold engine.
# ==========================================================================

$script:Root = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }

# --- invariant culture ---------------------------------------------------
# on Windows with a Persian (fa-IR) calendar, Get-Date -Format and ToString write dates
# in the Persian calendar (e.g. 1405-07-16), breaking file names, licensing and time
# comparisons. The whole engine uses the invariant culture.
try {
    [System.Threading.Thread]::CurrentThread.CurrentCulture = [System.Globalization.CultureInfo]::InvariantCulture
} catch { }
$script:Inv = [System.Globalization.CultureInfo]::InvariantCulture

# invariant date formatting
function Get-LBDate {
    param([string]$Format = 'yyyy-MM-dd', [datetime]$Date = (Get-Date))
    return $Date.ToString($Format, [System.Globalization.CultureInfo]::InvariantCulture)
}
# invariant date parse; $null on failure
function ConvertTo-LBDate {
    param([string]$Text, [string[]]$Format = @('yyyy-MM-dd','yyyy-MM-dd HH:mm:ss','o','yyyy-MM-ddTHH:mm:ss'))
    if (-not $Text) { return $null }
    $d = [datetime]::MinValue
    if ([datetime]::TryParseExact($Text, $Format, [System.Globalization.CultureInfo]::InvariantCulture,
        [System.Globalization.DateTimeStyles]::AllowWhiteSpaces, [ref]$d)) { return $d }
    if ([datetime]::TryParse($Text, [System.Globalization.CultureInfo]::InvariantCulture,
        [System.Globalization.DateTimeStyles]::RoundtripKind, [ref]$d)) { return $d }
    return $null
}
# safe HTML encode (always available, no System.Web)
function ConvertTo-LBHtml {
    param($Text)
    if ($null -eq $Text) { return '' }
    return [System.Net.WebUtility]::HtmlEncode([string]$Text)
}

# --- config loading --------------------------------------------------------
function Get-LogBokConfig {
    param([string]$Path = (Join-Path $script:Root 'config.psd1'), [switch]$Raw)
    if (-not (Test-Path $Path)) { throw "Configuration file not found: $Path" }
    $cfg = Import-PowerShellDataFile -Path $Path
    if ($Raw) { return $cfg }
    # settings saved from the web/console (state\settings.json) overlay the config,
    # and registered log sources (state\targets.json) are added to the config lists.
    $sd = Get-LBStateDir -Config $cfg -Root (Split-Path -Parent $Path)
    try { $cfg = Merge-LBSettingsOverlay -Config $cfg -StateDir $sd } catch { }
    try { $cfg = Merge-LBTargetsIntoConfig -Config $cfg -StateDir $sd } catch { }
    # one language only: 'en' or 'fa' (the former 'both' means Persian)
    try { if ([string]$cfg.Language -ne 'en') { $cfg['Language'] = 'fa' } } catch { }
    return $cfg
}

# robust local time from an ISO string or DateTime (PS 5.1 gives a string, PS 7 a date)
function ConvertTo-LBLocal {
    param($Value)
    if ($null -eq $Value -or "$Value" -eq '') { return $null }
    if ($Value -is [datetime]) { if ($Value.Kind -eq [DateTimeKind]::Utc) { return $Value.ToLocalTime() } else { return $Value } }
    $t = [datetime]::MinValue
    if ([datetime]::TryParse([string]$Value, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind, [ref]$t)) {
        if ($t.Kind -eq [DateTimeKind]::Utc) { return $t.ToLocalTime() } else { return $t }
    }
    return $null
}

# state directory (config path if it exists, else <root>\state)
function Get-LBStateDir {
    param($Config, [string]$Root = $script:Root)
    if ($Config -and $Config.Paths -and $Config.Paths.State) {
        $p = [string]$Config.Paths.State
        if (Test-Path $p) { return $p }
    }
    $d = Join-Path $Root 'state'
    if (-not (Test-Path $d)) { try { New-Item -ItemType Directory -Path $d -Force | Out-Null } catch { } }
    return $d
}

# --- JSON -> Hashtable (PS 5.1 compatible), recursive conversion -------------
function ConvertTo-LBHashtable {
    param($InputObject)
    if ($null -eq $InputObject) { return $null }
    if ($InputObject -is [System.Collections.IDictionary]) {
        $h = @{}; foreach ($k in @($InputObject.Keys)) { $h[[string]$k] = ConvertTo-LBHashtable $InputObject[$k] }; return $h
    }
    if ($InputObject -is [string]) { return $InputObject }
    # order matters: in PS 5.1 "-is [pscustomobject]" is also true for arrays (accelerator = PSObject)
    # order matters: in PS 5.1 '-is [pscustomobject]' is also true for wrapped arrays, so test arrays first
    if ($InputObject -is [System.Collections.IEnumerable]) {
        $arr = @(); foreach ($x in $InputObject) { $arr += ,(ConvertTo-LBHashtable $x) }; return ,$arr
    }
    if ($InputObject.GetType().FullName -eq 'System.Management.Automation.PSCustomObject') {
        $h = @{}; foreach ($p in $InputObject.PSObject.Properties) { $h[$p.Name] = ConvertTo-LBHashtable $p.Value }; return $h
    }
    return $InputObject
}

# --- settings overlay from the UI (state\settings.json) ---------------------
function Get-LBSettingsOverlay {
    param([string]$StateDir)
    $f = Join-Path $StateDir 'settings.json'
    if (-not (Test-Path $f)) { return @{} }
    try { $h = ConvertTo-LBHashtable ((Get-Content $f -Raw -Encoding UTF8) | ConvertFrom-Json); if ($h -is [hashtable]) { return $h } } catch { }
    return @{}
}
function Merge-LBHash {
    param([hashtable]$Base, [hashtable]$Over)
    foreach ($k in @($Over.Keys)) {
        if ($Base.ContainsKey($k) -and $Base[$k] -is [hashtable] -and $Over[$k] -is [hashtable]) { Merge-LBHash -Base $Base[$k] -Over $Over[$k] | Out-Null }
        else { $Base[$k] = $Over[$k] }
    }
    return $Base
}
function Merge-LBSettingsOverlay {
    param($Config, [string]$StateDir)
    $o = Get-LBSettingsOverlay -StateDir $StateDir
    if ($o.Count) { [void](Merge-LBHash -Base $Config -Over $o) }
    return $Config
}
# write a value into the saved settings; dotted path, e.g. 'Mail.To'
function Set-LBSetting {
    param([Parameter(Mandatory)][string]$Path, $Value, [string]$StateDir, [switch]$Remove)
    if (-not $StateDir) { $StateDir = Get-LBStateDir -Config (Get-LogBokConfig -Raw) }
    $o = Get-LBSettingsOverlay -StateDir $StateDir
    $parts = $Path -split '\.'
    $cur = $o
    for ($i = 0; $i -lt $parts.Count - 1; $i++) {
        if (-not ($cur[$parts[$i]] -is [hashtable])) { $cur[$parts[$i]] = @{} }
        $cur = $cur[$parts[$i]]
    }
    $leaf = $parts[-1]
    if ($Remove) { $cur.Remove($leaf) } else { $cur[$leaf] = $Value }
    $f = Join-Path $StateDir 'settings.json'
    $tmp = "$f.tmp"
    [IO.File]::WriteAllText($tmp, (ConvertTo-Json -InputObject $o -Depth 12), (New-Object Text.UTF8Encoding($false)))
    Move-Item -Path $tmp -Destination $f -Force
    return $o
}

# --- registered log sources (state\targets.json) ----------------------------
function Get-LBTargetsFile { param([string]$StateDir) Join-Path $StateDir 'targets.json' }
function Get-LBTargetList {
    param([string]$StateDir)
    $f = Get-LBTargetsFile -StateDir $StateDir
    if (-not (Test-Path $f)) { return @() }
    try {
        $h = ConvertTo-LBHashtable ((Get-Content $f -Raw -Encoding UTF8) | ConvertFrom-Json)
        if ($h -is [hashtable]) { return @($h) }
        return @($h | Where-Object { $_ -is [hashtable] })
    } catch { return @() }
}
# --- store of events pushed by agents ----------------------------------------
#  state\push\<HOST>\<log>\yyyyMMddHH.ndjson; each line: l,i,t,r,p,v,m,s,x (log, id, time, record, provider, level, machine, message, XML)
function Get-LBPushDir { param([string]$StateDir, [string]$HostName) $d = Join-Path $StateDir 'push'; if ($HostName) { $d = Join-Path $d ((Get-LBSafeName $HostName).ToUpperInvariant()) }; return $d }
function Get-LBPushLogDir { param([string]$StateDir, [string]$HostName, [string]$LogName) return (Join-Path (Get-LBPushDir -StateDir $StateDir -HostName $HostName) ($LogName -replace '[^A-Za-z0-9]', '_')) }
function Get-LBPushLast {
    param([string]$StateDir, [string]$HostName)
    $f = Join-Path (Get-LBPushDir -StateDir $StateDir -HostName $HostName) 'last.json'
    if (-not (Test-Path $f)) { return $null }
    try { return (Get-Content $f -Raw -Encoding UTF8 | ConvertFrom-Json) } catch { return $null }
}
function New-LBPushEvent {
    param($o, [string]$HostName)
    $t = $null; try { $t = [datetime]::Parse([string]$o.t, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).ToLocalTime() } catch { $t = Get-Date }
    $e = [pscustomobject]@{ Id = [int]$o.i; TimeCreated = $t; MachineName = $(if ($o.m) { [string]$o.m } else { $HostName }); RecordId = [long]$o.r; LogName = [string]$o.l
                            ProviderName = [string]$o.p; LevelDisplayName = [string]$o.v; Message = [string]$o.s; _xml = [string]$o.x }
    $e | Add-Member -MemberType ScriptMethod -Name ToXml -Value { $this._xml }
    return $e
}
# Index of the received event files (v2.1.29). The daily report asks for the same files dozens of times; reading them
# line by line in PowerShell took more than the job's one-hour limit, so the report never finished on a server with
# many agents. Each file is now scanned once per process (only what was added since) and later reads go straight to
# the wanted lines. If the C# part cannot be compiled, the old way of reading is used.
$script:LBPushIndexCs = @"
using System; using System.IO; using System.Text; using System.Collections.Generic;
public static class LBPushIndex2 {
  class F { public long Pos; public List<long> Off = new List<long>(); public List<int> Len = new List<int>(); public List<int> Id = new List<int>(); public List<long> T = new List<long>(); }
  static Dictionary<string, F> files = new Dictionary<string, F>(StringComparer.OrdinalIgnoreCase);
  static FileStream Open(string p) { return new FileStream(p, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 65536, FileOptions.SequentialScan); }
  static int FindId(byte[] b, int s, int e) {
    for (int i = s; i + 4 < e; i++) if (b[i] == 34 && b[i+1] == 105 && b[i+2] == 34 && b[i+3] == 58) {
      int v = 0; bool any = false; for (int k = i + 4; k < e && b[k] >= 48 && b[k] <= 57; k++) { v = v * 10 + (b[k] - 48); any = true; }
      return any ? v : -1; }
    return -1; }
  static int D2(byte[] b, int i) { int x = b[i] - 48, y = b[i+1] - 48; return (x < 0 || x > 9 || y < 0 || y > 9) ? -1 : x * 10 + y; }
  // the "t" field as UTC ticks; 0 = not readable (then the event is always handed over and checked by the caller)
  static long FindT(byte[] b, int s, int e) {
    for (int i = s; i + 26 < e; i++) if (b[i] == 34 && b[i+1] == 116 && b[i+2] == 34 && b[i+3] == 58 && b[i+4] == 34) {
      int p = i + 5; int c = D2(b, p), y = D2(b, p+2), mo = D2(b, p+5), d = D2(b, p+8), h = D2(b, p+11), mi = D2(b, p+14), se = D2(b, p+17);
      if (c < 0 || y < 0 || mo < 1 || mo > 12 || d < 1 || d > 31 || h < 0 || h > 23 || mi < 0 || mi > 59 || se < 0 || se > 59) return 0;
      int q = p + 19; if (q < e && b[q] == 46) { q++; while (q < e && b[q] >= 48 && b[q] <= 57) q++; }
      if (q >= e || b[q] != 90) return 0;
      try { return new DateTime(c * 100 + y, mo, d, h, mi, se, DateTimeKind.Utc).Ticks; } catch { return 0; } }
    return 0; }
  static F Scan(string p, FileStream fs) {
    F f; if (!files.TryGetValue(p, out f)) { f = new F(); files[p] = f; }
    long len = fs.Length;
    if (len < f.Pos) { f = new F(); files[p] = f; }
    if (len == f.Pos) return f;
    fs.Position = f.Pos; byte[] buf = new byte[1 << 20]; int have = 0; long baseOff = f.Pos;
    while (true) {
      if (have == buf.Length) Array.Resize(ref buf, buf.Length * 2);
      int n = fs.Read(buf, have, buf.Length - have);
      if (n <= 0) break;
      int end = have + n, st = 0, from = have;
      while (true) {
        int nl = Array.IndexOf(buf, (byte)10, from, end - from);
        if (nl < 0) break;
        int le = nl; if (le > st && buf[le-1] == 13) le--;
        if (le > st) { f.Off.Add(baseOff + st); f.Len.Add(le - st); f.Id.Add(FindId(buf, st, le)); f.T.Add(FindT(buf, st, le)); }
        st = nl + 1; from = st; f.Pos = baseOff + st;
      }
      have = end - st; if (st > 0 && have > 0) Buffer.BlockCopy(buf, st, buf, 0, have);
      baseOff += st;
    }
    return f; }
  // matching lines, newest (last written) first; skip/take let the caller stop early
  public static string[] Read(string path, int[] ids, int skip, int take, long from) {
    var res = new List<string>(); HashSet<int> want = (ids != null && ids.Length > 0) ? new HashSet<int>(ids) : null;
    using (FileStream fs = Open(path)) {
      F f = Scan(path, fs);
      for (int i = f.Off.Count - 1; i >= 0 && res.Count < take; i--) {
        if (want != null && !want.Contains(f.Id[i])) continue;
        if (f.T[i] != 0 && f.T[i] < from) continue;
        if (skip > 0) { skip--; continue; }
        byte[] b = new byte[f.Len[i]]; fs.Position = f.Off[i]; int got = 0;
        while (got < b.Length) { int n = fs.Read(b, got, b.Length - got); if (n <= 0) break; got += n; }
        res.Add(Encoding.UTF8.GetString(b, 0, got));
      } }
    return res.ToArray(); }
}
"@
function Test-LBPushIndex {
    if ($null -eq $script:LBPushIndexOk) {
        try { if (-not ('LBPushIndex2' -as [type])) { Add-Type -TypeDefinition $script:LBPushIndexCs -ErrorAction Stop }; $script:LBPushIndexOk = $true } catch { $script:LBPushIndexOk = $false }
    }
    return $script:LBPushIndexOk
}
function Get-LBPushEvents {
    param([Parameter(Mandatory)][string]$HostName, [Parameter(Mandatory)][string]$LogName, [int[]]$Id, [datetime]$StartTime, [int]$MaxEvents = 5000, [string]$StateDir)
    if (-not $StateDir) { $StateDir = Get-LBStateDir -Config (Get-LogBokConfig -Raw) }
    $dir = Get-LBPushLogDir -StateDir $StateDir -HostName $HostName -LogName $LogName
    if (-not (Test-Path $dir)) { return @() }
    # a report has a time budget ($global:LBDeadline): what is left after it is skipped, so the report is always produced
    if ($global:LBDeadline -and (Get-Date) -gt $global:LBDeadline) { $global:LBDeadlineHit = $true; return @() }
    $from = if ($PSBoundParameters.ContainsKey('StartTime') -and $StartTime) { $StartTime } else { (Get-Date).AddHours(-24) }
    $fromKey = $from.AddHours(-1).ToString('yyyyMMddHH', [Globalization.CultureInfo]::InvariantCulture)
    $ids = @{}; foreach ($x in @($Id | Where-Object { $null -ne $_ })) { $ids[[int]$x] = $true }
    $out = New-Object System.Collections.ArrayList
    $fromT = $from.ToUniversalTime().AddSeconds(-2).Ticks      # the index keeps whole seconds
    $fast = Test-LBPushIndex; $idArr = [int[]]@($ids.Keys)
    $seen = New-Object 'System.Collections.Generic.HashSet[string]'      # an event stored twice (agent retry) counts once
    foreach ($f in @(Get-ChildItem -Path $dir -Filter '*.ndjson' -File -ErrorAction SilentlyContinue | Where-Object { $_.BaseName -ge $fromKey } | Sort-Object Name -Descending)) {
        if ($fast) {
            $skip = 0
            try {
                while ($out.Count -lt $MaxEvents) {
                    $part = [LBPushIndex2]::Read($f.FullName, $idArr, $skip, 1000, $fromT); if (-not $part.Count) { break }
                    $skip += $part.Count
                    foreach ($ln in $part) {
                        $o = $null; try { $o = $ln | ConvertFrom-Json } catch { continue }
                        if ([long]$o.r -gt 0 -and -not $seen.Add([string]$o.r + '|' + [string]$o.i + '|' + [string]$o.t)) { continue }
                        $e = New-LBPushEvent -o $o -HostName $HostName
                        if ($e.TimeCreated -lt $from) { continue }
                        [void]$out.Add($e)
                        if ($out.Count -ge $MaxEvents) { break }
                    }
                    if ($part.Count -lt 1000) { break }
                    if ($global:LBDeadline -and (Get-Date) -gt $global:LBDeadline) { $global:LBDeadlineHit = $true; break }
                }
            } catch { }
            if ($out.Count -ge $MaxEvents) { break }
            continue
        }
        # خواندن با اشتراکِ نوشتن تا ایجنت‌این هم‌زمان بتواند بیفزاید | read with write-sharing so AgentIn can append at the same time
        $lines = @()
        try {
            $fs = New-Object IO.FileStream($f.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
            try { $sr = New-Object IO.StreamReader($fs, [Text.Encoding]::UTF8); $lines = @($sr.ReadToEnd() -split "`r?`n") } finally { $fs.Dispose() }
        } catch { continue }
        for ($i = $lines.Count - 1; $i -ge 0; $i--) {
            $ln = $lines[$i]; if (-not $ln) { continue }
            if ($ids.Count) { if ($ln -notmatch '"i":(\d+)') { continue }; if (-not $ids[[int]$Matches[1]]) { continue } }
            $o = $null; try { $o = $ln | ConvertFrom-Json } catch { continue }
            if ([long]$o.r -gt 0 -and -not $seen.Add([string]$o.r + '|' + [string]$o.i + '|' + [string]$o.t)) { continue }
            $e = New-LBPushEvent -o $o -HostName $HostName
            if ($e.TimeCreated -lt $from) { continue }
            [void]$out.Add($e)
            if ($out.Count -ge $MaxEvents) { break }
        }
        if ($out.Count -ge $MaxEvents) { break }
    }
    return @($out | Sort-Object TimeCreated -Descending)
}

function Merge-LBTargetsIntoConfig {
    param($Config, [string]$StateDir)
    $list = @(Get-LBTargetList -StateDir $StateDir | Where-Object { $_.Enabled -ne $false })
    if (-not $list.Count) { return $Config }
    function _addTo($key, $val) {
        if (-not $val) { return }
        $cur = @($Config[$key] | Where-Object { $_ })
        if ($cur -notcontains $val) { $Config[$key] = @($cur + $val) }
    }
    $remote = @(); $names = @{}; $custom = @(); $agents = @{}; $agentSrc = @()
    foreach ($t in $list) {
        $addr = if ($t.Address) { [string]$t.Address } else { [string]$t.Name }
        $roles = @($t.Roles | Where-Object { $_ })
        switch ([string]$t.Kind) {
            'Windows' {
                if ($t.Monitor -eq 'agent') { $agents[$addr] = [string]$t.Name; $agents[[string]$t.Name] = [string]$t.Name; $agentSrc += $addr }
                elseif ($t.Monitor -ne 'none') { $remote += $addr }
                if ($roles -contains 'SQL')    { _addTo 'SqlServers'    $addr }
                if ($roles -contains 'IIS')    { _addTo 'IISServers'    $addr }
                if ($roles -contains 'FTP')    { _addTo 'FtpServers'    $addr }
                if ($roles -contains 'DHCP')   { _addTo 'DhcpServers'   $addr }
                if ($roles -contains 'Apache') { _addTo 'ApacheServers' $addr }
            }
            'NetworkDevice' { $names[$addr] = [string]$t.Name }
            default { }
        }
        foreach ($c in @($t.Custom | Where-Object { $_ })) {
            $c2 = @{}; foreach ($k in $c.Keys) { $c2[$k] = $c[$k] }
            $c2.Host = $addr; $c2.Target = [string]$t.Name
            $custom += $c2
        }
    }
    if ($remote.Count) {
        $Config['RemoteHosts'] = @($remote | Select-Object -Unique)
        if ([string]$Config.CollectionMode -eq 'Remote') { foreach ($r in $remote) { _addTo 'Machines' $r } }
    }
    if ($agents.Count) { $Config['AgentHosts'] = $agents; $Config['AgentSources'] = @($agentSrc | Select-Object -Unique) }
    if ($names.Count) { $Config['SyslogNames'] = $names }
    if ($custom.Count) { $Config['CustomSources'] = $custom }
    return $Config
}

# --- per-source credentials (machine DPAPI) ---------------------------------
#  only SYSTEM and Administrators can read; "_default" applies to all sources.
function Get-LBCredDir { param([string]$StateDir) $d = Join-Path $StateDir 'creds'; if (-not (Test-Path $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null; try { & icacls.exe $d /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null } catch { } }; return $d }
function Get-LBSafeName { param([string]$Name) return (([string]$Name).Trim() -replace '[^A-Za-z0-9_.\-]', '_') }
function Set-LBTargetCredential {
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][pscredential]$Credential, [string]$StateDir)
    if (-not $StateDir) { $StateDir = Get-LBStateDir -Config (Get-LogBokConfig -Raw) }
    Add-Type -AssemblyName System.Security -ErrorAction SilentlyContinue
    $plain = $Credential.UserName + "`n" + $Credential.GetNetworkCredential().Password
    $enc = [Security.Cryptography.ProtectedData]::Protect([Text.Encoding]::UTF8.GetBytes($plain), $null, [Security.Cryptography.DataProtectionScope]::LocalMachine)
    $plain = $null
    $f = Join-Path (Get-LBCredDir -StateDir $StateDir) ((Get-LBSafeName $Name) + '.sec')
    [IO.File]::WriteAllText($f, [Convert]::ToBase64String($enc))
    try { & icacls.exe $f /inheritance:r /grant:r '*S-1-5-18:F' '*S-1-5-32-544:F' | Out-Null } catch { }
    return $f
}
function Remove-LBTargetCredential {
    param([Parameter(Mandatory)][string]$Name, [string]$StateDir)
    if (-not $StateDir) { $StateDir = Get-LBStateDir -Config (Get-LogBokConfig -Raw) }
    $f = Join-Path (Get-LBCredDir -StateDir $StateDir) ((Get-LBSafeName $Name) + '.sec')
    if (Test-Path $f) { Remove-Item $f -Force }
}
function Test-LBTargetCredential {
    param([string]$Name, [string]$StateDir)
    if (-not $StateDir) { $StateDir = Get-LBStateDir -Config (Get-LogBokConfig -Raw) }
    return (Test-Path (Join-Path (Join-Path $StateDir 'creds') ((Get-LBSafeName $Name) + '.sec')))
}
function Read-LBCredFile {
    param([string]$File)
    try {
        Add-Type -AssemblyName System.Security -ErrorAction SilentlyContinue
        $enc = [Convert]::FromBase64String((Get-Content $File -Raw).Trim())
        $plain = [Text.Encoding]::UTF8.GetString([Security.Cryptography.ProtectedData]::Unprotect($enc, $null, [Security.Cryptography.DataProtectionScope]::LocalMachine))
        $i = $plain.IndexOf("`n"); if ($i -lt 1) { return $null }
        $u = $plain.Substring(0, $i); $pw = $plain.Substring($i + 1); $plain = $null
        $sec = New-Object Security.SecureString; foreach ($ch in $pw.ToCharArray()) { $sec.AppendChar($ch) }; $pw = $null
        return New-Object System.Management.Automation.PSCredential($u, $sec)
    } catch { return $null }
}
# resolve a host credential: by its name or address in the source list, else "_default"
function Get-LBTargetCredential {
    param([string]$Computer, [string]$StateDir)
    if (-not $Computer) { return $null }
    if (-not $StateDir) { try { $StateDir = Get-LBStateDir -Config (Get-LogBokConfig -Raw) } catch { return $null } }
    $dir = Join-Path $StateDir 'creds'
    if (-not (Test-Path $dir)) { return $null }
    $cands = @($Computer)
    foreach ($t in (Get-LBTargetList -StateDir $StateDir)) { if ($t.Name -eq $Computer -or $t.Address -eq $Computer) { $cands += [string]$t.Name } }
    foreach ($n in ($cands + '_default' | Select-Object -Unique)) {
        $f = Join-Path $dir ((Get-LBSafeName $n) + '.sec')
        if (Test-Path $f) { $c = Read-LBCredFile -File $f; if ($c) { return $c } }
    }
    return $null
}

# hosts whose last connectivity test for reading events failed (the engine does not wait on them)
function Get-LBUnreachableHosts {
    param($Config)
    if ($script:UnreachCache -and $script:UnreachAt -gt (Get-Date).AddMinutes(-1)) { return $script:UnreachCache }
    $out = @()
    try {
        $f = Join-Path (Get-LBStateDir -Config $Config) 'connectivity.json'
        if (Test-Path $f) {
            $j = Get-Content $f -Raw -Encoding UTF8 | ConvertFrom-Json
            foreach ($t in @($j.Targets)) {
                if ($t.Self) { continue }
                $bad = @($t.Channels | Where-Object { ($_.Channel -eq 'eventlog' -or $_.Channel -eq 'dns') -and -not $_.Ok })
                if ($bad.Count) { $out += [string]$t.Target; if ($t.Address) { $out += [string]$t.Address } }
            }
        }
    } catch { }
    $script:UnreachCache = $out; $script:UnreachAt = Get-Date
    return $out
}

# --- internal engine log ---------------------------------------------------
# a bilingual text in the language of the interface (LogBok.Lang.psm1); the text itself if that is not possible
function Get-LBOne {
    param([string]$Text, $Config)
    try {
        if (-not (Get-Command ConvertTo-LBOneLang -ErrorAction SilentlyContinue)) { Import-Module (Join-Path $PSScriptRoot 'LogBok.Lang.psm1') -DisableNameChecking -Global -ErrorAction Stop }
        return (ConvertTo-LBOneLang $Text $(if ($Config -and [string]$Config.Language -eq 'en') { 'en' } else { 'fa' }))
    } catch { return $Text }
}
function Write-LogBokLog {
    param(
        [Parameter(Mandatory)][string]$Message,
        [ValidateSet('INFO','WARN','ERROR')][string]$Level = 'INFO',
        $Config
    )
    try {
        if (-not $Config) { $Config = Get-LogBokConfig }
        $Message = Get-LBOne $Message $Config
        $dir = $Config.Paths.Logs
        if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
        $file = Join-Path $dir ("logbok-{0}.log" -f (Get-LBDate))
        $line = '{0} [{1}] {2}' -f (Get-LBDate 'yyyy-MM-dd HH:mm:ss'), $Level, $Message
        Add-Content -Path $file -Value $line -Encoding UTF8
    } catch { }
    if ($Level -eq 'ERROR') { Write-Host $Message -ForegroundColor Red }
    elseif ($Level -eq 'WARN') { Write-Host $Message -ForegroundColor Yellow }
    else { Write-Host $Message }
}

# --- read/write state (JSON) -----------------------------------------------
# state keeps: the last processed RecordId and the last alert time per key.
function Get-LogBokState {
    param($Config)
    if (-not $Config) { $Config = Get-LogBokConfig }
    $dir = $Config.Paths.State
    if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $file = Join-Path $dir 'state.json'
    if (Test-Path $file) {
        try {
            $raw = Get-Content -Path $file -Raw -Encoding UTF8
            if ($raw.Trim()) {
                $obj = $raw | ConvertFrom-Json
                # convert to a Hashtable for easy editing
                $ht = @{}
                foreach ($p in $obj.PSObject.Properties) { $ht[$p.Name] = $p.Value }
                return $ht
            }
        } catch { }
    }
    return @{}
}

function Save-LogBokState {
    param($State, $Config)
    if (-not $Config) { $Config = Get-LogBokConfig }
    $dir = $Config.Paths.State
    if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $file = Join-Path $dir 'state.json'
    # prune expired anti-flood keys so state.json does not grow forever
    $keep = [Math]::Max(1500, [int]$Config.AlertThrottleMinutes * 4)   # >= 25 hours (for daily throttles)
    foreach ($k in @($State.Keys)) {
        if ($k -like 'throttle::*') {
            $v = $State[$k]
            $d = if ($v -is [datetime]) { $v } else { ConvertTo-LBDate ([string]$v) }
            if (-not $d -or $d -lt (Get-Date).AddMinutes(-$keep)) { $State.Remove($k) }
        }
    }
    $tmp = "$file.tmp"
    $State | ConvertTo-Json -Depth 6 | Set-Content -Path $tmp -Encoding UTF8
    Move-Item -Path $tmp -Destination $file -Force
}

# --- email anti-flood: has this key already alerted within the throttle window? ---
function Test-LogBokThrottle {
    param([string]$Key, $State, $Config, [int]$Minutes = 0)
    $minutes = if ($Minutes -gt 0) { $Minutes } else { [int]$Config.AlertThrottleMinutes }
    $stKey = "throttle::$Key"
    if ($State.ContainsKey($stKey)) {
        $v = $State[$stKey]
        $last = if ($v -is [datetime]) { $v } else { ConvertTo-LBDate ([string]$v) }
        if ($last -and (Get-Date) -lt $last.AddMinutes($minutes)) { return $false } # still within the window -> do not send
    }
    return $true
}
function Set-LogBokThrottle {
    param([string]$Key, $State)
    $State["throttle::$Key"] = (Get-Date).ToString('o', [System.Globalization.CultureInfo]::InvariantCulture)
}

# --- SMTP password: machine-level DPAPI encryption -------------------------
# it used to be stored with user DPAPI (cred.xml), which SYSTEM tasks could not
# read, so email failed silently. Now smtp.sec is readable only by SYSTEM and
# Administrators.
function Set-LogBokMailSecret {
    param([Parameter(Mandatory)][securestring]$Password, [string]$Root = $script:Root)
    Add-Type -AssemblyName System.Security -ErrorAction SilentlyContinue
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($Password)
    try {
        $plain = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
        $bytes = [Text.Encoding]::UTF8.GetBytes($plain)
        $enc = [Security.Cryptography.ProtectedData]::Protect($bytes, $null, [Security.Cryptography.DataProtectionScope]::LocalMachine)
    } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
    $f = Join-Path $Root 'smtp.sec'
    [IO.File]::WriteAllText($f, [Convert]::ToBase64String($enc))
    try { & icacls.exe $f /inheritance:r /grant:r '*S-1-5-18:F' '*S-1-5-32-544:F' | Out-Null } catch {}
    return $f
}
function Get-LogBokMailCredential {
    param([string]$User, [string]$Root = $script:Root)
    $f = Join-Path $Root 'smtp.sec'
    if (Test-Path $f) {
        try {
            Add-Type -AssemblyName System.Security -ErrorAction SilentlyContinue
            $enc = [Convert]::FromBase64String((Get-Content $f -Raw).Trim())
            $plain = [Text.Encoding]::UTF8.GetString([Security.Cryptography.ProtectedData]::Unprotect($enc, $null, [Security.Cryptography.DataProtectionScope]::LocalMachine))
            $sec = New-Object Security.SecureString
            foreach ($ch in $plain.ToCharArray()) { $sec.AppendChar($ch) }
            $plain = $null
            return New-Object System.Management.Automation.PSCredential($User, $sec)
        } catch { Write-LogBokLog -Message "خواندن گذرواژه ایمیل ناموفق بود | reading smtp.sec failed: $($_.Exception.Message)" -Level WARN }
    }
    $old = Join-Path $Root 'cred.xml'   # compatibility with old installs
    if (Test-Path $old) { try { return Import-Clixml -Path $old } catch {} }
    return $null
}

# --- send email ------------------------------------------------------------
# --- SMTP over implicit TLS (port 465) -------------------------------------
#  Send-MailMessage/SmtpClient only does STARTTLS. .NET builds the message (with attachments) as MIME
#  (pickup directory) and the same bytes are sent over a TLS connection from the start. The server certificate is validated.
#  Send-MailMessage/SmtpClient only do STARTTLS. .NET builds the MIME message (with attachments) via a pickup
#  directory and the exact bytes are sent over a connection that is TLS from the first byte. The server certificate is validated.
# one MIME message; $Inline = pictures shown inside the body (cid: links)
function New-LBMailMessage {
    param([string]$From, [string[]]$To, [string]$Subject, [string]$Body, [switch]$Html, [string[]]$Attachments, [object[]]$Inline)
    $msg = New-Object Net.Mail.MailMessage
    $msg.From = New-Object Net.Mail.MailAddress($From)
    foreach ($a in @($To | Where-Object { $_ })) { $msg.To.Add([string]$a) }
    $msg.Subject = $Subject; $msg.SubjectEncoding = [Text.Encoding]::UTF8
    if (@($Inline).Count -and $Inline[0]) {
        $view = [Net.Mail.AlternateView]::CreateAlternateViewFromString($Body, [Text.Encoding]::UTF8, 'text/html')
        foreach ($i in $Inline) {
            $res = New-Object Net.Mail.LinkedResource((New-Object IO.MemoryStream(, [byte[]]$i.Bytes)), [string]$i.Mime)
            $res.ContentId = [string]$i.Cid; $res.ContentType.Name = ([string]$i.Cid -replace '@.*$', '') + $(if ($i.Mime -eq 'image/jpeg') { '.jpg' } else { '.png' }); $res.TransferEncoding = [Net.Mime.TransferEncoding]::Base64
            $view.LinkedResources.Add($res)
        }
        $msg.AlternateViews.Add($view)
    } else { $msg.Body = $Body; $msg.BodyEncoding = [Text.Encoding]::UTF8; $msg.IsBodyHtml = [bool]$Html }
    foreach ($f in @($Attachments | Where-Object { $_ })) { $msg.Attachments.Add((New-Object Net.Mail.Attachment([string]$f))) }
    return $msg
}
function Send-LBSmtpInline {
    # port 25/587 with inline pictures (Send-MailMessage cannot carry them)
    param([hashtable]$P, [object[]]$Inline)
    $msg = New-LBMailMessage -From ([string]$P.From) -To @($P.To) -Subject $P.Subject -Body $P.Body -Html -Attachments $P.Attachments -Inline $Inline
    $sc = New-Object Net.Mail.SmtpClient([string]$P.SmtpServer, [int]$P.Port)
    try { $sc.EnableSsl = [bool]$P.UseSsl; if ($P.Credential) { $sc.UseDefaultCredentials = $false; $sc.Credentials = $P.Credential.GetNetworkCredential() }; $sc.Send($msg) } finally { $msg.Dispose(); $sc.Dispose() }
}
function Send-LBSmtpImplicitTls {
    param([Parameter(Mandatory)][string]$Server, [int]$Port = 465, [Parameter(Mandatory)][string]$From, [Parameter(Mandatory)][string[]]$To,
          [string]$Subject, [string]$Body, [switch]$Html, [string[]]$Attachments, [pscredential]$Credential, [int]$TimeoutMs = 30000, [object[]]$Inline)
    $tmp = Join-Path ([IO.Path]::GetTempPath()) ('lbmail-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
    New-Item -ItemType Directory -Path $tmp -Force | Out-Null
    $bytes = $null
    try {
        $msg = New-LBMailMessage -From $From -To $To -Subject $Subject -Body $Body -Html:$Html -Attachments $Attachments -Inline $Inline
        try {
            $pc = New-Object Net.Mail.SmtpClient('localhost')
            $pc.DeliveryMethod = [Net.Mail.SmtpDeliveryMethod]::SpecifiedPickupDirectory
            $pc.PickupDirectoryLocation = $tmp
            $pc.Send($msg)
        } finally { $msg.Dispose() }
        $eml = Get-ChildItem -Path $tmp -Filter '*.eml' -File | Select-Object -First 1
        if (-not $eml) { throw 'MIME message could not be built' }
        $bytes = [IO.File]::ReadAllBytes($eml.FullName)
    } finally { Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue }
    # Latin-1 keeps every byte as-is
    $l1 = [Text.Encoding]::GetEncoding(28591)
    $lines = New-Object System.Collections.Generic.List[string]
    $hdr = $true
    foreach ($ln in ($l1.GetString($bytes) -split "`r`n")) {
        if ($hdr -and $ln -match '^X-(Sender|Receiver):') { continue }   # pickup-only headers
        if ($hdr -and $ln -eq '') { $hdr = $false }
        $lines.Add($(if ($ln.StartsWith('.')) { '.' + $ln } else { $ln }))   # dot-stuffing
    }
    if (-not ($lines | Where-Object { $_ -match '^Date:' } | Select-Object -First 1)) { $lines.Insert(0, 'Date: ' + [datetime]::UtcNow.ToString('r', [Globalization.CultureInfo]::InvariantCulture)) }
    while ($lines.Count -and $lines[$lines.Count - 1] -eq '') { $lines.RemoveAt($lines.Count - 1) }
    $data = $l1.GetBytes((($lines.ToArray()) -join "`r`n") + "`r`n.`r`n")

    $tcp = New-Object Net.Sockets.TcpClient
    try {
        $ar = $tcp.BeginConnect($Server, $Port, $null, $null)
        if (-not $ar.AsyncWaitHandle.WaitOne($TimeoutMs)) { throw ("could not connect to {0}:{1} (timeout)" -f $Server, $Port) }
        try { $tcp.EndConnect($ar) } catch { $ie = $_.Exception; while ($ie.InnerException) { $ie = $ie.InnerException }; throw ("could not connect to {0}:{1} ({2})" -f $Server, $Port, $ie.Message) }
        $tcp.ReceiveTimeout = $TimeoutMs; $tcp.SendTimeout = $TimeoutMs
        $ssl = New-Object Net.Security.SslStream($tcp.GetStream(), $false)
        $ssl.AuthenticateAsClient($Server, $null, [Security.Authentication.SslProtocols]::Tls12, $true)   # certificate validated
        $rd = New-Object IO.StreamReader($ssl, [Text.Encoding]::ASCII)
        $read = {
            $code = 0; $txt = New-Object Text.StringBuilder
            while ($true) {
                $l = $rd.ReadLine(); if ($null -eq $l) { throw 'SMTP server closed the connection' }
                [void]$txt.Append($l + ' ')
                if ($l.Length -ge 4 -and $l[3] -ne '-') { $code = [int]$l.Substring(0, 3); break }
                if ($l.Length -eq 3) { $code = [int]$l; break }
            }
            return @{ Code = $code; Text = $txt.ToString().Trim() }
        }
        $send = { param([string]$c) $b = [Text.Encoding]::ASCII.GetBytes($c + "`r`n"); $ssl.Write($b, 0, $b.Length); $ssl.Flush() }
        $expect = { param($r, [int[]]$ok, [string]$step) if ($ok -notcontains $r.Code) { throw ("SMTP {0}: {1}" -f $step, $r.Text) } }
        & $expect (& $read) @(220) 'greeting'
        & $send ('EHLO ' + $(if ($env:COMPUTERNAME) { $env:COMPUTERNAME } else { 'logbok' }))
        $eh = & $read; & $expect $eh @(250) 'EHLO'
        if ($Credential) {
            $u = $Credential.UserName; $p = $Credential.GetNetworkCredential().Password
            if ($eh.Text -match 'AUTH[ =][^\r\n]*LOGIN') {
                & $send 'AUTH LOGIN'; & $expect (& $read) @(334) 'AUTH'
                & $send ([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($u))); & $expect (& $read) @(334) 'AUTH user'
                & $send ([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($p))); & $expect (& $read) @(235) 'AUTH (user name or password rejected)'
            } else {
                & $send ('AUTH PLAIN ' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("`0$u`0$p"))); & $expect (& $read) @(235) 'AUTH (user name or password rejected)'
            }
        }
        & $send ('MAIL FROM:<' + ([Net.Mail.MailAddress]$From).Address + '>'); & $expect (& $read) @(250) 'MAIL FROM'
        foreach ($a in @($To | Where-Object { $_ })) { & $send ('RCPT TO:<' + ([Net.Mail.MailAddress]([string]$a)).Address + '>'); & $expect (& $read) @(250, 251) ("RCPT TO " + $a) }
        & $send 'DATA'; & $expect (& $read) @(354) 'DATA'
        $ssl.Write($data, 0, $data.Length); $ssl.Flush()
        & $expect (& $read) @(250) 'message'
        try { & $send 'QUIT' } catch { }
        try { $ssl.Dispose() } catch { }
    } finally { try { $tcp.Close() } catch { } }
    return $true
}

function Get-LBLastMailError { return [string]$script:LBLastMailError }
function Send-LogBokMail {
    param(
        [Parameter(Mandatory)][string]$Subject,
        [Parameter(Mandatory)][string]$Body,
        [string[]]$Attachments,
        [switch]$Html,
        [string[]]$To,
        $Config
    )
    if (-not $Config) { $Config = Get-LogBokConfig }
    $m = $Config.Mail
    $Subject = (Get-LBOne $Subject $Config) -replace '\s*[\r\n]+\s*', ' '
    if (-not $Html) { $Body = Get-LBOne $Body $Config }
    $subj = ('{0} {1}' -f $m.SubjectTag, $Subject).Trim()
    # report theme (v2.1.28): {{img:name}} becomes an inline picture; the mail still goes out if that fails
    $inline = @()
    if ($Html -and $Body.Contains('{{img:')) {
        try {
            if (-not (Get-Command ConvertTo-LBThemeMail -ErrorAction SilentlyContinue)) { Import-Module (Join-Path $PSScriptRoot 'LogBok.ReportTheme.psm1') -DisableNameChecking -Global -ErrorAction Stop }
            $tm = ConvertTo-LBThemeMail -Html $Body; $Body = $tm.Html; $inline = @($tm.Inline)
        } catch { $inline = @() }
        $Body = [regex]::Replace($Body, '\{\{img:[\w-]+\}\}', '')
    }

    $params = @{
        SmtpServer = $m.SmtpServer
        Port       = $m.Port
        From       = $m.From
        To         = $(if ($To) { $To } else { @($m.To) })
        Subject     = $subj
        Body        = $Body
        Encoding    = [System.Text.Encoding]::UTF8
    }
    if ($m.UseSsl) { $params.UseSsl = $true }
    if ($Html)     { $params.BodyAsHtml = $true }
    if ($Attachments) { $params.Attachments = $Attachments }

    # SMTP password (machine-level encryption; readable by SYSTEM tasks)
    if ($m.User) {
        $cr = Get-LogBokMailCredential -User $m.User
        if ($cr) { $params.Credential = $cr }
        else { Write-LogBokLog -Message "گذرواژه ایمیل پیدا نشد؛ ارسال بدون احراز هویت | mail password not found; sending without sign-in (set it in the console)" -Level WARN -Config $Config }
    }
    if ($m.UseSsl) { try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch {} }
    $script:LBLastMailError = ''
    try {
        if ([int]$m.Port -eq 465) {
            # port 465: implicit TLS
            [void](Send-LBSmtpImplicitTls -Server ([string]$m.SmtpServer) -Port 465 -From ([string]$m.From) -To @($params.To) -Subject $subj -Body $Body -Html:$Html -Attachments $Attachments -Credential $params.Credential -Inline $inline)
        } else {
            if ($inline.Count) { Send-LBSmtpInline -P $params -Inline $inline } else { Send-MailMessage @params -ErrorAction Stop }
        }
        Write-LogBokLog -Message "$(if ([string]$Config.Language -eq 'en') { 'mail sent' } else { 'ایمیل ارسال شد' }): $subj" -Config $Config
        return $true
    } catch {
        $em = $_.Exception.Message
        if ($_.Exception.InnerException -and $em -notlike ('*' + $_.Exception.InnerException.Message + '*')) { $em += ' — ' + $_.Exception.InnerException.Message }
        # the submission port (587/25) is often blocked on the way out while 465 (implicit TLS)
        # is open, or the reverse: on a connection failure try the other common port once
        if ($em -match 'Unable to connect|could not connect|timed out|actively refused|connection attempt failed') {
            $alt = if ([int]$m.Port -eq 465) { 587 } else { 465 }
            try {
                if ($alt -eq 465) {
                    [void](Send-LBSmtpImplicitTls -Server ([string]$m.SmtpServer) -Port 465 -From ([string]$m.From) -To @($params.To) -Subject $subj -Body $Body -Html:$Html -Attachments $Attachments -Credential $params.Credential -Inline $inline)
                } else {
                    $p2 = $params.Clone(); $p2.Port = 587; $p2.UseSsl = $true
                    if ($inline.Count) { Send-LBSmtpInline -P $p2 -Inline $inline } else { Send-MailMessage @p2 -ErrorAction Stop }
                }
                Write-LogBokLog -Message ("ایمیل از پورتِ جایگزینِ {0} ارسال شد (پورتِ {1} در دسترس نبود): {2} | mail sent via fallback port {0} (port {1} unreachable)" -f $alt, $m.Port, $subj) -Level WARN -Config $Config
                return $true
            } catch {
                $em2 = $_.Exception.Message; if ($_.Exception.InnerException) { $em2 += ' — ' + $_.Exception.InnerException.Message }
                $em += (' | fallback port {0}: {1}' -f $alt, $em2)
            }
            try { $ips = @([Net.Dns]::GetHostAddresses([string]$m.SmtpServer) | ForEach-Object { $_.IPAddressToString }) -join ', '; $em += ' | ' + [string]$m.SmtpServer + ' = ' + $ips } catch { $em += ' | DNS: ' + $_.Exception.Message }
        }
        $script:LBLastMailError = $em
        Write-LogBokLog -Message "$(if ([string]$Config.Language -eq 'en') { 'mail could not be sent' } else { 'خطا در ارسال ایمیل' }) '$subj' : $em" -Level ERROR -Config $Config
        return $false
    }
}

# --- alert email template (bilingual per config.Language) ------------------
function New-LogBokAlertHtml {
    param($Finding, $Config)
    # a readable plain-language email: what happened / where / why it matters / what to do / if it is normal
    # a readable alert: what happened / where / why it matters / what to do / if this is normal
    $lang = if ($Config.Language -eq 'en') { 'en' } else { 'fa' }
    $isEn = ($lang -eq 'en')
    $E = { param($t) [System.Net.WebUtility]::HtmlEncode([string]$t) }
    $one = { param($t) Get-LBOne ([string]$t) $Config }
    $dir = if ($isEn) { 'ltr' } else { 'rtl' }; $al = if ($isEn) { 'left' } else { 'right' }
    $b = if ($Config.Brand) { $Config.Brand } else { @{} }
    $ink = if ($b.InkTeal) { $b.InkTeal } else { '#0E2529' }
    $brass = if ($b.Brass) { $b.Brass } else { '#C9A24B' }
    $name = if ($b.NameEn) { $b.NameEn } else { 'LogBok' }
    $sevColor = switch ([string]$Finding.Severity) { 'Critical' { '#C53030' } 'Warning' { '#B7791F' } default { '#2B6CB0' } }
    $sevTxt = switch ([string]$Finding.Severity) { 'Critical' { $(if ($isEn) { 'Critical' } else { 'بحرانی' }) } 'Warning' { $(if ($isEn) { 'Warning' } else { 'هشدار' }) } default { $(if ($isEn) { 'Info' } else { 'اطلاع' }) } }
    $t = if ($Finding.Time -is [datetime]) { $Finding.Time.ToString('yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture) } else { [string]$Finding.Time }
    $pb = $null
    try { if (-not (Get-Command Get-LBPlaybook -ErrorAction SilentlyContinue)) { Import-Module (Join-Path $PSScriptRoot 'LogBok.Playbook.psm1') -DisableNameChecking -ErrorAction Stop }; $pb = Get-LBPlaybook -Category ([string]$Finding.Category) -Title ([string]$Finding.Title) -Lang $lang } catch { }
    $L = @{
        what = $(if ($isEn) { 'What happened' } else { 'چه اتفاقی افتاده؟' }); where = $(if ($isEn) { 'Where and when' } else { 'کجا و کِی؟' }); why = $(if ($isEn) { 'Why it matters' } else { 'چرا مهم است؟' })
        do = $(if ($isEn) { 'What to do' } else { 'چه کار کنیم؟' }); normal = $(if ($isEn) { 'When this is normal' } else { 'اگر عادی است' }); det = $(if ($isEn) { 'Technical details' } else { 'جزئیاتِ فنی' })
        host = $(if ($isEn) { 'Computer' } else { 'سیستم' }); time = $(if ($isEn) { 'Time' } else { 'زمان' }); cat = $(if ($isEn) { 'Type' } else { 'نوع' })
        urg = @{ now = $(if ($isEn) { 'Act now' } else { 'همین حالا اقدام کنید' }); today = $(if ($isEn) { 'Check today' } else { 'امروز بررسی کنید' }); week = $(if ($isEn) { 'Fix this week' } else { 'این هفته درست کنید' }) }
        mute = $(if ($isEn) { 'Too many of these? Open the incident in the console and press Mute, or change the alert profile under Alerts.' } else { 'این هشدار زیاد می‌آید؟ در کنسول رخداد را باز کنید و «بی‌صدا» را بزنید، یا در بخشِ هشدارها پروفایلش را تغییر دهید.' })
        foot = $(if ($isEn) { 'Automated alert' } else { 'هشدارِ خودکار' })
    }
    $urgKey = $(if ($pb -and $pb.Urgency) { [string]$pb.Urgency } elseif ([string]$Finding.Severity -eq 'Critical') { 'now' } else { 'today' })
    $urgColor = switch ($urgKey) { 'now' { '#C53030' } 'today' { '#B7791F' } default { '#2B6CB0' } }
    $sec = { param($h, $body, $color) "<div style='margin:14px 0 0'><div style='font-size:12px;font-weight:700;color:$color;letter-spacing:.2px;margin-bottom:4px'>$h</div><div style='font-size:14px;line-height:1.7;color:#22343a'>$body</div></div>" }
    $kv = { param($k, $v) "<tr><td style='padding:5px 10px;color:#6b7c80;white-space:nowrap'>$k</td><td style='padding:5px 10px;font-weight:600'>$v</td></tr>" }
    $title = & $one $Finding.Title
    $catTitle = & $one ([string]$Finding.Category)
    $steps = ''
    if ($pb -and @($pb.Do).Count) { $steps = '<ol style="margin:4px 0 0;padding-' + $(if ($isEn) { 'left' } else { 'right' }) + ':22px">' + ((@($pb.Do) | ForEach-Object { "<li style='margin:3px 0'>$(& $E $_)</li>" }) -join '') + '</ol>' }
    $details = Get-LBOne ([string]$Finding.Details) $Config
    if ($details.Length -gt 1500) { $details = $details.Substring(0, 1500) + '…' }
    # v2.1.28: shared light theme; the previous plain page stays as the fallback
    $ff = 'Vazirmatn,Segoe UI,Tahoma,sans-serif'
    $sd = if ($isEn) { 'left' } else { 'right' }
    $inner = "<div style='font:800 20px/30px $ff;color:#14213D;border-$($sd):4px solid $sevColor;padding-$($sd):12px'>$(& $E $title)</div>" +
        "<div style='margin:10px 0 0;display:inline-block;background:$urgColor;color:#fff;border-radius:8px;padding:3px 12px;font:700 13px/20px $ff'>$($L.urg[$urgKey])</div>" +
        $(if ($pb) { & $sec $L.what (& $E $pb.What) '#14213D' }) +
        (& $sec $L.where ("<table style='border-collapse:collapse;font-size:13px'>" + (& $kv $L.host (& $E $Finding.Machine)) + (& $kv $L.time (& $E $t)) + (& $kv $L.cat (& $E $catTitle)) + "</table>") '#14213D') +
        $(if ($pb) { & $sec $L.why (& $E $pb.Why) '#14213D' }) + $(if ($steps) { & $sec $L.do $steps '#129A4B' }) +
        $(if ($pb -and $pb.Normal -and $pb.Normal -ne '—') { & $sec $L.normal (& $E $pb.Normal) '#6B7690' }) +
        "<div style='margin-top:16px;color:#6B7690;font:600 12px/18px $ff'>$($L.det)$(if ($Finding.Mitre) { ' · MITRE ' + (& $E $Finding.Mitre) })</div><pre style='background:#EDF2FA;border-radius:10px;padding:12px;white-space:pre-wrap;font-family:Consolas,monospace;font-size:12px;color:#1F2B46;margin:6px 0 0;text-align:left;direction:ltr'>$(& $E $details)</pre>" +
        "<div style='margin-top:12px;font:500 12px/18px $ff;color:#6B7690'>$($L.mute)</div>"
    try {
        if (-not (Get-Command New-LBThemePage -ErrorAction SilentlyContinue)) { Import-Module (Join-Path $PSScriptRoot 'LogBok.ReportTheme.psm1') -DisableNameChecking -Global -ErrorAction Stop }
        $kd = switch ([string]$Finding.Severity) { 'Critical' { 'crit' } 'Warning' { 'warn' } default { 'info' } }
        return (New-LBThemePage -En:$isEn -Width 820 -Title @($(if ($isEn) { 'Security ' } else { 'هشدار ' }), $(if ($isEn) { 'Alert' } else { 'امنیتی' })) -Subtitle $title -Meta @(@{ icon = 'cal'; v = $t; l = $L.time }, @{ icon = 'srv'; v = [string]$Finding.Machine; l = $L.host }) -Foot ($L.foot + ' · ' + $env:COMPUTERNAME) -Body (New-LBThemeCard -En:$isEn -Icon (Get-LBThemeCategoryIcon ([string]$Finding.Category)) -Title $catTitle -Side (New-LBThemePill $sevTxt $kd) -Body $inner))
    } catch { }
    $html = @"
<!DOCTYPE html><html dir="$dir"><head><meta charset="utf-8"></head>
<body style="margin:0;padding:18px;background:#f2f5f6;font-family:Vazirmatn,'Segoe UI',Tahoma,sans-serif;direction:$dir;text-align:$al">
<div style="max-width:680px;margin:0 auto;background:#fff;border-radius:12px;overflow:hidden;border:1px solid #e1e7e9">
 <div style="background:$ink;padding:14px 20px;color:#fff;font-weight:700;font-size:15px">
   <span style="color:$brass">&#9679;</span> $name
   <span style="float:$(if($isEn){'right'}else{'left'});background:$sevColor;color:#fff;border-radius:20px;padding:2px 12px;font-size:12px">$sevTxt</span>
 </div>
 <div style="padding:18px 20px 14px">
  <div style="font-size:18px;font-weight:700;color:#13272B;border-$(if($isEn){'left'}else{'right'}):4px solid $sevColor;padding-$(if($isEn){'left'}else{'right'}):10px">$(& $E $title)</div>
  <div style="margin:8px 0 0;display:inline-block;background:$urgColor;color:#fff;border-radius:6px;padding:3px 10px;font-size:12px;font-weight:700">$($L.urg[$urgKey])</div>
  $(if ($pb) { & $sec $L.what (& $E $pb.What) '#13272B' })
  $(& $sec $L.where ("<table style='border-collapse:collapse;font-size:13px'>" + (& $kv $L.host (& $E $Finding.Machine)) + (& $kv $L.time (& $E $t)) + (& $kv $L.cat (& $E $catTitle)) + "</table>") '#13272B')
  $(if ($pb) { & $sec $L.why (& $E $pb.Why) '#13272B' })
  $(if ($steps) { & $sec $L.do $steps '#1f7a3a' })
  $(if ($pb -and $pb.Normal -and $pb.Normal -ne '—') { & $sec $L.normal (& $E $pb.Normal) '#6b7c80' })
  <details style="margin-top:14px"><summary style="cursor:pointer;color:#6b7c80;font-size:12px">$($L.det) · MITRE $(& $E $Finding.Mitre)</summary>
   <pre style="background:#f6f8f9;border-radius:8px;padding:12px;white-space:pre-wrap;font-family:Consolas,monospace;font-size:12px;color:#22343a;margin:8px 0 0;text-align:left;direction:ltr">$(& $E $details)</pre></details>
  <div style="margin-top:12px;font-size:12px;color:#8a999c">$($L.mute)</div>
 </div>
 <div style="padding:10px 20px;background:#fafbfb;color:#8a999c;font-size:11px;border-top:1px solid #eef1f2">$($L.foot) · $name · $(& $E $env:COMPUTERNAME)</div>
</div></body></html>
"@
    return $html
}

# Remote collection (RPC 135 / SMB 445 / WinRM 5985) is OFF by design: LogBok talks to computers only
# through its own encrypted agent channel. Only an explicit console switch (Agent.RemotePush) turns it on.
function Test-LBRemoteAccessAllowed {
    param($Config)
    if ($null -ne $script:LBRemoteAllowed -and $script:LBRemoteAllowedAt -and ((Get-Date) - $script:LBRemoteAllowedAt).TotalSeconds -lt 60) { return $script:LBRemoteAllowed }
    $ok = $false
    try { $o = Get-LBSettingsOverlay -StateDir (Get-LBStateDir -Config $Config); if ($o.Agent -is [hashtable] -and $o.Agent.RemotePush -eq $true) { $ok = $true } } catch { }
    $script:LBRemoteAllowed = $ok; $script:LBRemoteAllowedAt = Get-Date
    return $ok
}

# --- event query (with error handling and local/remote/Collector support) --
# returns: an array of events (may be empty).
function Get-LogBokEvents {
    param(
        [Parameter(Mandatory)][string]$LogName,
        [int[]]$Id,
        [datetime]$StartTime,
        [string]$ComputerName,
        [int]$MaxEvents = 5000,
        $Config
    )
    # push-agent hosts read from the received store
    if ($ComputerName -and $Config -and $Config.AgentHosts -and $Config.AgentHosts.ContainsKey($ComputerName)) {
        $pp = @{ HostName = [string]$Config.AgentHosts[$ComputerName]; LogName = $LogName; MaxEvents = $MaxEvents; StateDir = (Get-LBStateDir -Config $Config) }
        if ($Id) { $pp.Id = $Id }
        if ($PSBoundParameters.ContainsKey('StartTime')) { $pp.StartTime = $StartTime }
        return @(Get-LBPushEvents @pp)
    }
    # Get-WinEvent rejects more than ~23 IDs per filter; we query in chunks
    if ($Id -and $Id.Count -gt 20) {
        $all = @()
        for ($i = 0; $i -lt $Id.Count; $i += 20) {
            $chunk = @($Id[$i..([math]::Min($i + 19, $Id.Count - 1))])
            $cp = @{ LogName = $LogName; Id = $chunk; MaxEvents = $MaxEvents; Config = $Config }
            if ($PSBoundParameters.ContainsKey('StartTime')) { $cp.StartTime = $StartTime }
            if ($ComputerName) { $cp.ComputerName = $ComputerName }
            $all += @(Get-LogBokEvents @cp)
        }
        return @($all | Sort-Object TimeCreated -Descending | Select-Object -First $MaxEvents)
    }
    $filter = @{ LogName = $LogName }
    if ($Id)        { $filter.Id = $Id }
    if ($StartTime) { $filter.StartTime = $StartTime }

    $p = @{ FilterHashtable = $filter; MaxEvents = $MaxEvents; ErrorAction = 'Stop' }
    if ($ComputerName -and $ComputerName -ne 'localhost' -and $ComputerName -ne $env:COMPUTERNAME) {
        # no agent on that computer and remote access is off: never open RPC/WinRM to it
        if (-not (Test-LBRemoteAccessAllowed -Config $Config)) { return @() }
        $p.ComputerName = $ComputerName
        # stored credential for this host (or the default)
        try { $cr = Get-LBTargetCredential -Computer $ComputerName -StateDir (Get-LBStateDir -Config $Config); if ($cr) { $p.Credential = $cr } } catch { }
    }
    try {
        return @(Get-WinEvent @p)
    } catch {
        # "No events were found" is a normal error -> empty array
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*' -or $_.Exception.Message -match 'No events were found|هیچ رویدادی') { return @() }
        # a harmless Windows error rendering the event text (message template not installed); it repeated every cycle and filled the log
        # v2.1.27: one event whose text Windows cannot render (e.g. "description string for parameter reference (%1) could not be found")
        # used to abort the WHOLE query, so every event in it was lost (PowerShell/Operational every cycle). Read again, skipping only that event.
        if ($_.Exception.Message -match 'message text for message number|message file for|find message text|description string for parameter reference|parameter reference') {
            try { $p.ErrorAction = 'SilentlyContinue'; return @(Get-WinEvent @p 2>$null) } catch { return @() }
        }
        Write-LogBokLog -Message "خواندن لاگ «$LogName» روی «$ComputerName» ناموفق بود | could not read log '$LogName' on '$ComputerName': $($_.Exception.Message)" -Level WARN -Config $Config
        return @()
    }
}

# returns which sources the Security log should be read from in the current mode.
# returns: an array of @{ Log=...; Computer=... }
function Get-LogBokSecuritySources {
    param($Config)
    $skip = @(Get-LBUnreachableHosts -Config $Config)
    $extra = @()
    foreach ($h in @($Config.RemoteHosts | Where-Object { $_ })) { if ($skip -notcontains $h) { $extra += @{ Log = 'Security'; Computer = $h } } }
    # push agents that send events themselves - no remote access needed
    foreach ($h in @($Config.AgentSources | Where-Object { $_ })) { $extra += @{ Log = 'Security'; Computer = $h } }
    switch ($Config.CollectionMode) {
        'Collector' { return @( @{ Log = $Config.ForwardedLog; Computer = 'localhost' } ) + $extra }
        'Remote'    {
            $out = @()
            foreach ($mch in @($Config.Machines | Select-Object -Unique)) { if ($mch -and $skip -notcontains $mch) { $out += @{ Log = 'Security'; Computer = $mch } } }
            if (-not $out) { $out = @( @{ Log = 'Security'; Computer = 'localhost' } ) }
            return $out
        }
        default     { return @( @{ Log = 'Security'; Computer = 'localhost' } ) + $extra }  # Local + registered sources
    }
}

# extract one value from the event XML (EventData) by name
function Get-LogBokEventField {
    param($Event, [string]$Name)
    try {
        $xml = [xml]$Event.ToXml()
        $node = $xml.Event.EventData.Data | Where-Object { $_.Name -eq $Name }
        if ($node) { return [string]$node.'#text' }
    } catch { }
    return $null
}

# all EventData/UserData fields, parsing the XML once
function Get-LBEventDataMap {
    param($Event)
    $m = @{}
    try {
        $xml = [xml]$Event.ToXml()
        foreach ($n in @($xml.Event.EventData.Data)) { if ($n -and $n.Name) { $m[[string]$n.Name] = [string]$n.'#text' } }
        if ($xml.Event.UserData) { foreach ($c in @($xml.Event.UserData.ChildNodes)) { foreach ($n in @($c.ChildNodes)) { if ($n.LocalName -and -not $m.ContainsKey($n.LocalName)) { $m[[string]$n.LocalName] = [string]$n.InnerText } } } }
    } catch { }
    return $m
}

# build a unique key to avoid processing an event twice
function Get-LogBokRecordKey {
    param($Event, [string]$Computer)
    return ('{0}|{1}|{2}' -f $Computer, $Event.LogName, $Event.RecordId)
}

# ============================================================================================
#  نگهبانِ فضای دیسک | storage guard  (v2.1.27)
#  LogBok must never fill the server's disk. Every few minutes (watchdog) this:
#   1) keeps the agent push buffer to PushRetentionDays (default 3),
#   2) keeps the log archive under ArchiveMaxGB (default 25% of the disk, at most 100 GB),
#   3) keeps at least MinFreeGB free on the drive (default the larger of 10 GB and 10% of the disk):
#      old push files go first, then the oldest archive days, reports, logs and finding history.
#   Today's and yesterday's archive are never removed. If the drive is still nearly full (< 1 GB),
#   archive writing pauses (detection and alerts keep running) until space is back.
# ============================================================================================
function Get-LBDiskInfo {
    param([string]$Path)
    try {
        $q = [IO.Path]::GetPathRoot((Resolve-Path -LiteralPath $Path -ErrorAction Stop).Path)
        $d = New-Object IO.DriveInfo($q)
        return [pscustomobject]@{ Drive = $q; FreeGB = [math]::Round($d.AvailableFreeSpace / 1GB, 2); TotalGB = [math]::Round($d.TotalSize / 1GB, 2); FreeBytes = [long]$d.AvailableFreeSpace; TotalBytes = [long]$d.TotalSize }
    } catch { return $null }
}
function Get-LBFolderBytes { param([string]$Path) if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { return [long]0 }; $s = [long]0; try { foreach ($f in [IO.Directory]::EnumerateFiles($Path, '*', [IO.SearchOption]::AllDirectories)) { try { $s += (New-Object IO.FileInfo($f)).Length } catch { } } } catch { }; return $s }
function Get-LBStorageDirs {
    param($Config)
    $root = $script:Root
    $st = Get-LBStateDir -Config $Config
    $arch = if ($Config -and $Config.Paths -and $Config.Paths.Archive -and (Test-Path ([string]$Config.Paths.Archive))) { [string]$Config.Paths.Archive } else { Join-Path (Split-Path -Parent $st) 'archive' }
    $logs = if ($Config -and $Config.Paths -and $Config.Paths.Logs -and (Test-Path ([string]$Config.Paths.Logs))) { [string]$Config.Paths.Logs } else { Join-Path $root 'logs' }
    $rep  = if ($Config -and $Config.Paths -and $Config.Paths.Reports -and (Test-Path ([string]$Config.Paths.Reports))) { [string]$Config.Paths.Reports } else { Join-Path $root 'reports' }
    return [pscustomobject]@{ State = $st; Archive = $arch; Logs = $logs; Reports = $rep; Push = (Join-Path $st 'push'); Findings = (Join-Path $st 'findings') }
}
function Test-LBStorageCritical {
    param($Config)
    try { $dirs = Get-LBStorageDirs -Config $Config; $di = Get-LBDiskInfo -Path $dirs.State; if ($di) { return ($di.FreeBytes -lt 1GB) } } catch { }
    return $false
}
# Marks closed event files as NTFS-compressed; limited per run so the server stays responsive. Returns the number of files done.
function Compress-LBOldFiles {
    param($Dirs, [int]$MaxMB = 600, [int]$MaxSeconds = 60)
    if (-not $env:SystemRoot) { return 0 }
    $exe = Join-Path $env:SystemRoot 'System32\compact.exe'
    if (-not (Test-Path $exe)) { return 0 }
    $today = (Get-Date).ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture); $n = 0; $mb = 0.0; $t0 = Get-Date
    foreach ($d in @($Dirs.Push, $Dirs.Archive)) {
        if (-not $d -or -not (Test-Path -LiteralPath $d)) { continue }
        foreach ($fi in @(Get-ChildItem -LiteralPath $d -Recurse -File -Filter '*.ndjson' -ErrorAction SilentlyContinue | Where-Object { $_.Length -gt 64KB -and $_.LastWriteTime -lt (Get-Date).AddHours(-2) -and $_.Name -notlike "*$today*" -and -not ($_.Attributes -band [IO.FileAttributes]::Compressed) } | Sort-Object Length -Descending)) {
            if ($mb -ge $MaxMB -or ((Get-Date) - $t0).TotalSeconds -ge $MaxSeconds) { return $n }
            $w = $fi.LastWriteTime
            & $exe /c /q $fi.FullName 2>&1 | Out-Null
            $fi.Refresh()
            if (-not ($fi.Attributes -band [IO.FileAttributes]::Compressed)) { return $n }      # the drive does not support it
            try { if ($fi.LastWriteTime -ne $w) { $fi.LastWriteTime = $w } } catch { }
            $n++; $mb += $fi.Length / 1MB
        }
    }
    return $n
}
function Invoke-LBStorageGuard {
    param($Config, [switch]$Force)
    $dirs = Get-LBStorageDirs -Config $Config
    $stamp = Join-Path $dirs.State 'last-storage.txt'
    if (-not $Force -and (Test-Path $stamp)) { try { if (((Get-Date) - (Get-Item $stamp).LastWriteTime).TotalMinutes -lt 10) { return $null } } catch { } }
    $di = Get-LBDiskInfo -Path $dirs.State
    if (-not $di) { return $null }
    $sg = if ($Config -and $Config.Storage) { $Config.Storage } else { @{} }
    # v2.1.28: 10 GB is far too much on a small drive (it erased logs while a 30 GB drive was one third free): never more than 15% of the drive
    $minFree = if ($sg.MinFreeGB) { [math]::Min([double]$sg.MinFreeGB, $di.TotalGB * 0.40) } else { [math]::Min([math]::Max(10.0, [double]$di.TotalGB * 0.10), $di.TotalGB * 0.15) }
    $archMax = if ($sg.ArchiveMaxGB) { [double]$sg.ArchiveMaxGB } elseif ($Config -and $Config.ArchiveMaxGB) { [double]$Config.ArchiveMaxGB } else { [math]::Min(100.0, [double]$di.TotalGB * 0.25) }
    $pushDays = if ($sg.PushRetentionDays) { [int]$sg.PushRetentionDays } else { 3 }
    $freed = [long]0; $gone = New-Object System.Collections.ArrayList
    function _del([IO.FileInfo]$fi, [string]$why) { try { $len = $fi.Length; Remove-Item -LiteralPath $fi.FullName -Force -ErrorAction Stop; $script:sgFreed += $len; [void]$gone.Add($why + ':' + $fi.Name) } catch { } }
    $script:sgFreed = [long]0
    function _free { $d = Get-LBDiskInfo -Path $dirs.State; if ($d) { return $d.FreeGB } else { return 999 } }
    # 1) push buffer age
    if (Test-Path $dirs.Push) { foreach ($fi in @(Get-ChildItem -LiteralPath $dirs.Push -Recurse -File -Filter '*.ndjson' -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-$pushDays) })) { _del $fi 'push' } }
    # archive files, oldest first; today and yesterday are protected
    $keepDays = @((Get-Date).ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture), (Get-Date).AddDays(-1).ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture))
    $arch = @()
    if (Test-Path $dirs.Archive) { $arch = @(Get-ChildItem -LiteralPath $dirs.Archive -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^(events|syslog)-(\d{4}-\d{2}-\d{2})' -and $keepDays -notcontains $Matches[2] } | Sort-Object { ($_.Name -replace '^(events|syslog)-', '') }) }
    # 2) archive size cap
    $archBytes = [long]0; foreach ($a in $arch) { $archBytes += $a.Length }
    foreach ($k in $keepDays) { foreach ($n in "events-$k.ndjson", "syslog-$k.ndjson") { $p = Join-Path $dirs.Archive $n; if (Test-Path $p) { $archBytes += (Get-Item $p).Length } } }
    $i = 0
    while ($archBytes -gt ($archMax * 1GB) -and $i -lt $arch.Count) { $archBytes -= $arch[$i].Length; _del $arch[$i] 'archive-cap'; $i++ }
    # 2b) closed event files are stored compressed by Windows (NTFS): same content, about a third of the space, readable as before
    try { [void](Compress-LBOldFiles -Dirs $dirs) } catch { }
    # 3) minimum free space
    if ((_free) -lt $minFree) {
        # v2.1.29: the agents' buffer goes first (Security, System and Application events are already kept, shorter, in the archive); archive days only if that is not enough
        if ((_free) -lt $minFree -and (Test-Path $dirs.Push)) { foreach ($fi in @(Get-ChildItem -LiteralPath $dirs.Push -Recurse -File -Filter '*.ndjson' -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -lt (Get-Date).AddHours(-26) } | Sort-Object LastWriteTime)) { _del $fi 'push-lowdisk'; if ((_free) -ge $minFree) { break } } }
        while ($i -lt $arch.Count -and (_free) -lt $minFree) { _del $arch[$i] 'archive-lowdisk'; $i++ }
        foreach ($pair in @(@($dirs.Reports, 30, '*'), @($dirs.Logs, 30, '*.log'), @($dirs.Findings, 90, '*.ndjson'))) {
            if ((_free) -ge $minFree) { break }
            if (Test-Path $pair[0]) { foreach ($fi in @(Get-ChildItem -LiteralPath $pair[0] -Recurse -File -Filter $pair[2] -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-[int]$pair[1]) } | Sort-Object LastWriteTime)) { _del $fi 'old-lowdisk'; if ((_free) -ge $minFree) { break } } }
        }
    }
    try { Set-Content -LiteralPath $stamp -Value (Get-Date -Format s) -ErrorAction SilentlyContinue } catch { }
    $after = Get-LBDiskInfo -Path $dirs.State
    $res = [pscustomobject]@{ Drive = $di.Drive; FreeGBBefore = $di.FreeGB; FreeGB = $(if ($after) { $after.FreeGB } else { $di.FreeGB }); TotalGB = $di.TotalGB; MinFreeGB = [math]::Round($minFree, 1); ArchiveMaxGB = [math]::Round($archMax, 1); FreedMB = [math]::Round($script:sgFreed / 1MB, 1); Files = $gone.Count; Low = ($after -and $after.FreeGB -lt $minFree) }
    if ($gone.Count) {
        $oldest = @($gone | Where-Object { $_ -like 'archive*' } | Select-Object -Last 1)
        try { Write-LogBokLog -Message ("نگهبانِ فضای دیسک {0} فایل ({1} MB) را پاک کرد؛ فضای آزاد {2} از {3} GB | storage guard removed {0} file(s), {1} MB; free {2} of {3} GB{4}" -f $gone.Count, $res.FreedMB, $res.FreeGB, $res.TotalGB, $(if ($oldest) { '; last archive removed ' + ($oldest[0] -replace '^[^:]+:', '') } else { '' })) -Level WARN -Config $Config } catch { }
    }
    if ($res.Low) {
        # one email a day while the drive stays low (it is not LogBok's data any more — someone must look)
        $mf = Join-Path $dirs.State 'storage-low-mail.txt'
        $due = $true; if (Test-Path $mf) { try { $due = ((Get-Date) - (Get-Item $mf).LastWriteTime).TotalHours -ge 24 } catch { } }
        try { Write-LogBokLog -Message ("فضای دیسکِ {0} کم است: {1} GB آزاد (حداقلِ لازم {2} GB)؛ داده‌های قدیمیِ لاگ‌بوک پاک شده و بقیه مالِ برنامه‌های دیگر است | drive {0} is low: {1} GB free (needs {2} GB); LogBok's old data is already removed — the rest belongs to other programs" -f $res.Drive, $res.FreeGB, $res.MinFreeGB) -Level WARN -Config $Config } catch { }
        if ($due) {
            try {
                $lb = Get-LBFolderBytes $dirs.Archive; $ps = Get-LBFolderBytes $dirs.Push
                $en = ([string]$Config.Language -eq 'en'); $g1 = [math]::Round($lb/1GB,2); $g2 = [math]::Round($ps/1GB,2)
                $txt = if ($en) { "<p>Drive $($res.Drive) has only $($res.FreeGB) GB free of $($res.TotalGB) GB (needed: $($res.MinFreeGB) GB).</p><p>LogBok has already removed its own old data. LogBok now uses: log archive $g1 GB, agent buffer $g2 GB. The rest belongs to other programs. Please enlarge the drive or remove files you do not need.</p>" }
                       else { "<p>درایو $($res.Drive): فقط $($res.FreeGB) گیگابایت از $($res.TotalGB) گیگابایت آزاد است (حداقل لازم: $($res.MinFreeGB)).</p><p>لاگ‌بوک داده‌های قدیمی خودش را پاک کرده است. حجم فعلی لاگ‌بوک: انبار لاگ $g1 گیگابایت، بافر ایجنت‌ها $g2 گیگابایت. بقیه فضا را برنامه‌های دیگر گرفته‌اند؛ لطفا دیسک را بزرگ‌تر کنید یا فایل‌های اضافه را پاک کنید.</p>" }
                $txt = "<div style='font:500 15px/26px Vazirmatn,Segoe UI,Tahoma,sans-serif;color:#1F2B46'>$txt</div>"
                try {
                    if (-not (Get-Command New-LBThemePage -ErrorAction SilentlyContinue)) { Import-Module (Join-Path $PSScriptRoot 'LogBok.ReportTheme.psm1') -DisableNameChecking -Global -ErrorAction Stop }
                    $body = New-LBThemePage -En:$en -Width 820 -Title @($(if ($en) { 'Low ' } else { 'کمبود ' }), $(if ($en) { 'Disk Space' } else { 'فضای دیسک' })) -Subtitle ([string]$env:COMPUTERNAME) -Meta @(@{ icon = 'cal'; v = (Get-Date).ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture); l = $(if ($en) { 'Time' } else { 'زمان' }) }) -Body (New-LBThemeCard -En:$en -Icon 'c_db' -Title $(if ($en) { 'Drive' } else { 'درایو' }) -Body $txt)
                } catch { $body = "<div dir='$(if ($en) { 'ltr' } else { 'rtl' })'>$txt</div>" }
                [void](Send-LogBokMail -Subject $(if ($en) { "Low disk space on $($env:COMPUTERNAME) ($($res.FreeGB) GB free)" } else { "فضای دیسک $($env:COMPUTERNAME) کم است ($($res.FreeGB) گیگابایت آزاد)" }) -Body $body -Html -Config $Config)
                Set-Content -LiteralPath $mf -Value (Get-Date -Format s) -ErrorAction SilentlyContinue
            } catch { }
        }
    }
    return $res
}

Export-ModuleMember -Function *
