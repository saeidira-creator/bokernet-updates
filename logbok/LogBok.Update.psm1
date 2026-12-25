# ==========================================================================
#  LogBok.Update.psm1 - به‌روزرسانی خودکارِ سبک (سمت ایجنت)
#  ابتدا فقط یک مانیفست کوچک (version.json) از Collector خوانده می‌شود؛ اگر
#  نسخه عوض نشده باشد، هیچ فایلی دانلود نمی‌شود (بار شبکه ≈ صفر). فقط وقتی
#  نسخه فرق کند، آن هم فقط فایل‌هایی که هَش‌شان تغییر کرده از شبکهٔ محلی کپی
#  می‌شوند. اجرای تسک‌ها چون اسکریپت‌اند، دفعهٔ بعد خودکار کد جدید را می‌خوانند.
#  Lightweight agent self-update: manifest-first, hash-diff, LAN copy, jittered.
# ==========================================================================

function Get-LogBokUpdateSource {
    param($Config)
    if ($Config.Update -and $Config.Update.Source) { return $Config.Update.Source }
    # اشتراکِ فقط‌خواندنیِ LogBokDist$ که نصّابِ سرور می‌سازد (حسابِ کامپیوترِ
    # ایجنت‌ها به C$ دسترسی ندارد؛ قبلاً به‌روزرسانی هرگز اعمال نمی‌شد)
    if ($Config.CollectorFqdn) { return "\\$($Config.CollectorFqdn)\LogBokDist`$" }
    return $null
}

# تأییدِ امضای مانیفست با کلیدِ عمومیِ محصول | verify manifest signature
#  version.json + version.sig (امضای RSA-SHA256 روی بایت‌های دقیقِ version.json)
function Test-LogBokManifest {
    param([string]$Src, [string]$InstallDir)
    $mf = Join-Path $Src 'version.json'; $sg = Join-Path $Src 'version.sig'
    if (-not (Test-Path $mf) -or -not (Test-Path $sg)) { return $null }
    try {
        Import-Module (Join-Path $InstallDir 'LogBok.License.psm1') -DisableNameChecking -ErrorAction Stop
        $bytes = [IO.File]::ReadAllBytes($mf)
        $sig = [Convert]::FromBase64String(([IO.File]::ReadAllText($sg)).Trim())
        if (-not (Test-LogBokSignature -Data $bytes -Signature $sig)) { return $null }
        $txt = [Text.Encoding]::UTF8.GetString($bytes).TrimStart([char]0xFEFF)
        return ($txt | ConvertFrom-Json)
    } catch { return $null }
}

# --- v2.1.28: no downgrade -----------------------------------------------------------------
#  Every old package still carries a valid vendor signature, so "signed" alone would let anyone
#  who can write to the feed push customers back to an old, weaker version. Only a NEWER build is
#  accepted. Old date-style versions (2026.10.28.2227) count as older than the 2.x series.
function ConvertTo-LBBuildVersion {
    param([string]$Text)
    $s = ([string]$Text).Trim().TrimStart('v', 'V')
    if ($s -notmatch '^\d{1,9}(\.\d{1,9}){1,3}$') { return $null }
    $v = [version]$s
    if ($v.Major -ge 2000) { return [version]'0.0' }
    return $v
}
function Test-LBVersionNewer {
    param([string]$Remote, [string]$Local)
    $r = ConvertTo-LBBuildVersion $Remote
    if (-not $r) { return $false }
    $l = ConvertTo-LBBuildVersion $Local
    if (-not $l) { return $true }       # fresh or unknown install: any signed version is fine
    return ($r -gt $l)
}

function Write-LBUpdateEvent {
    param([int]$Id, [string]$Type, [string]$Msg)
    try { if (-not [System.Diagnostics.EventLog]::SourceExists('LogBok')) { New-EventLog -LogName Application -Source 'LogBok' } } catch {}
    try { Write-EventLog -LogName Application -Source 'LogBok' -EventId $Id -EntryType $Type -Message $Msg } catch {}
}

function Invoke-LogBokSelfUpdate {
    param([string]$InstallDir,$Config)
    if (-not $Config.Update -or $Config.Update.Enabled -eq $false) { return $null }
    $src = Get-LogBokUpdateSource -Config $Config
    if (-not $src -or -not (Test-Path $src)) { return $null }
    if (-not (Test-Path (Join-Path $src 'version.json'))) { return $null }

    $verFile = Join-Path $InstallDir 'state\version.txt'
    $localVer = if (Test-Path $verFile) { (Get-Content $verFile -Raw).Trim() } else { '' }

    # مسیرِ کم‌هزینه: نسخه را بدونِ تأییدِ امضا مقایسه می‌کنیم؛ اگر عوض نشده، خروج
    try { $peek = Get-Content (Join-Path $src 'version.json') -Raw -Encoding UTF8 | ConvertFrom-Json } catch { return $null }
    if ([string]$peek.Version -eq $localVer) { return $null }

    # نسخهٔ جدید → فقط با امضای معتبرِ سازنده پذیرفته می‌شود
    #  (بدونِ امضا، هر کسی با دسترسیِ نوشتن به dist می‌توانست کد را روی همهٔ
    #   ایجنت‌ها با SYSTEM اجرا کند یا ماژولِ لایسنس را عوض کند)
    $remote = Test-LogBokManifest -Src $src -InstallDir $InstallDir
    if (-not $remote) {
        Write-LBUpdateEvent 9001 Warning "LogBok update rejected on ${env:COMPUTERNAME}: version.json signature missing/invalid at $src"
        return $null
    }

    if (-not (Test-LBVersionNewer -Remote ([string]$remote.Version) -Local $localVer)) { return $null }   # signed but older: ignored

    $changed = @(); $failed = 0
    $root = [IO.Path]::GetFullPath($InstallDir).TrimEnd('\') + '\'
    foreach ($p in $remote.Files.PSObject.Properties) {
        $name = [string]$p.Name; $hash = [string]$p.Value
        # جلوگیری از پیمایشِ مسیر | path traversal guard
        if (-not $name -or [IO.Path]::IsPathRooted($name) -or $name -match '\.\.|[:*?"<>|]' -or $name -notmatch '\.(psm1|ps1|psd1|svg|json)$') { $failed++; continue }
        $dst = [IO.Path]::GetFullPath((Join-Path $InstallDir $name))
        if (-not $dst.StartsWith($root, [StringComparison]::OrdinalIgnoreCase)) { $failed++; continue }
        $localHash = if (Test-Path -LiteralPath $dst) { (Get-FileHash -LiteralPath $dst -Algorithm SHA256).Hash } else { '' }
        if ($localHash -eq $hash) { continue }
        $tmp = "$dst.new"
        try {
            Copy-Item -LiteralPath (Join-Path $src $name) -Destination $tmp -Force -ErrorAction Stop
            if ((Get-FileHash -LiteralPath $tmp -Algorithm SHA256).Hash -ne $hash) { throw "hash mismatch" }
            Move-Item -LiteralPath $tmp -Destination $dst -Force -ErrorAction Stop
            $changed += $name
        } catch {
            $failed++
            Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
        }
    }
    # فید تهدیدِ امضاشده (امضایش جداگانه هنگامِ اعمال بررسی می‌شود)
    $feedSrc = Join-Path $src 'threatfeed.json'
    if (Test-Path $feedSrc) {
        $feedDst = Join-Path $InstallDir 'threatfeed.json'
        $sh = if (Test-Path $feedDst) { (Get-FileHash $feedDst -Algorithm SHA256).Hash } else { '' }
        $rh = (Get-FileHash $feedSrc -Algorithm SHA256).Hash
        if ($sh -ne $rh) { try { Copy-Item $feedSrc -Destination $feedDst -Force; $changed += 'threatfeed.json' } catch {} }
    }
    # نسخه فقط وقتی ثبت می‌شود که همهٔ فایل‌ها موفق بوده‌اند (وگرنه دفعهٔ بعد دوباره تلاش)
    if ($failed -eq 0) { Set-Content -Path $verFile -Value $remote.Version -Encoding ASCII }
    if ($changed.Count -gt 0) {
        Write-LBUpdateEvent 9010 Information ("Agent updated to v{0} on {1}: {2}{3}" -f $remote.Version,$env:COMPUTERNAME,($changed -join ','),$(if($failed){" (failed: $failed, will retry)"}))
    }
    return $changed
}

# ==========================================================================
#  به‌روزرسانیِ خودکارِ «سرورِ شرکت» از فیدِ سازنده (HTTPS یا پوشهٔ اشتراکی)
#  Server self-update: pulls the vendor's SIGNED server package, verifies it,
#  backs up, applies atomically, HEALTH-CHECKS the result, and ROLLS BACK on
#  any problem — so a bad push can never break a client server. Then it mirrors
#  the code-only package into the local dist share so this server's own agents
#  update as usual. config/policies/license are never touched.
# ==========================================================================

# یک فایل را از فید بگیر (HTTPS یا مسیر/اشتراک) و در مقصد بنویس
function Get-LBFeedToFile {
    param([string]$Feed, [string]$Rel, [string]$OutFile)
    try {
        if ($Feed -match '^https?://') {
            $rel2 = ($Rel -replace '\\', '/')
            $urls = @(($Feed.TrimEnd('/')) + '/' + $rel2)
            # mirror of the official feed (the same signed files on GitHub) for networks
            # that can't reach update.bokernet.ir
            if ($Feed -match '^https?://update\.bokernet\.ir/(\w+)') { $urls += ('https://raw.githubusercontent.com/saeidira-creator/bokernet-updates/main/' + $Matches[1] + '/' + $rel2) }
            try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { }
            foreach ($u in $urls) {
                # second try tolerates an outdated root-certificate store (old servers):
                # safe, because every file is checked against the vendor's RSA-signed manifest
                foreach ($lax in @($false, $true)) {
                    $old = [Net.ServicePointManager]::ServerCertificateValidationCallback
                    try {
                        if ($lax) { [Net.ServicePointManager]::ServerCertificateValidationCallback = { $true } }
                        $wc = New-Object Net.WebClient
                        $wc.DownloadFile($u + '?t=' + [DateTime]::UtcNow.Ticks, $OutFile)
                        if ((Test-Path -LiteralPath $OutFile) -and (Get-Item -LiteralPath $OutFile).Length -gt 0) { $script:LBFeedError = ''; return $true }
                    }
                    catch { $script:LBFeedError = $u + ' : ' + $_.Exception.Message }
                    finally { [Net.ServicePointManager]::ServerCertificateValidationCallback = $old }
                }
            }
            return $false
        }
        else {
            $p = Join-Path $Feed ($Rel -replace '/', '\')
            if (-not (Test-Path -LiteralPath $p)) { $script:LBFeedError = 'not found: ' + $p; return $false }
            Copy-Item -LiteralPath $p -Destination $OutFile -Force -ErrorAction Stop
            return $true
        }
    }
    catch { $script:LBFeedError = $_.Exception.Message; return $false }
}

# پس از اعمال، بستهٔ «فقط کد» را در dist محلی آینه کن تا ایجنت‌های همین سرور آپدیت شوند
function Publish-LBAgentMirror {
    param([string]$InstallDir, [string]$Feed)
    $dist = Join-Path $InstallDir 'dist'
    if (-not (Test-Path $dist)) { New-Item -ItemType Directory -Path $dist -Force | Out-Null }
    $vj = Join-Path $dist 'version.json'; $vs = Join-Path $dist 'version.sig'
    if (-not (Get-LBFeedToFile -Feed $Feed -Rel 'version.json' -OutFile $vj)) { return }
    if (-not (Get-LBFeedToFile -Feed $Feed -Rel 'version.sig' -OutFile $vs)) { return }
    try {
        $m = Get-Content $vj -Raw -Encoding UTF8 | ConvertFrom-Json
        foreach ($p in $m.Files.PSObject.Properties) {
            $n = [string]$p.Name; $src = Join-Path $InstallDir $n
            if (Test-Path -LiteralPath $src) { Copy-Item -LiteralPath $src -Destination (Join-Path $dist $n) -Force -ErrorAction SilentlyContinue }
        }
    } catch { }
}

# ==========================================================================
#  تمدیدِ خودکارِ لایسنس از فیدِ سازنده | automatic license renewal from the vendor feed
#  سازنده لایسنسِ تمدیدشده را رمزگذاری‌شده در <feed>/licenses/<id>.lic می‌گذارد.
#  id و کلید هر دو از «کدِ دستگاهِ» همین سرور ساخته می‌شوند، پس فقط همین سرور پیدایش می‌کند و
#  بازش می‌کند؛ امضای RSA و قفلِ دستگاه هم مثلِ فعال‌سازیِ دستی بررسی می‌شود.
#  Only installs a license that is valid for THIS device and expires later than the current one.
# ==========================================================================
function Get-LBLicenseFeedId { param([string]$Device) $h = [Security.Cryptography.SHA256]::Create(); try { return (-join ($h.ComputeHash([Text.Encoding]::UTF8.GetBytes('LBLIC-ID|' + $Device.ToUpperInvariant())) | Select-Object -First 16 | ForEach-Object { $_.ToString('x2') })) } finally { $h.Dispose() } }
function Get-LBLicenseFeedKey { param([string]$Device) $h = [Security.Cryptography.SHA256]::Create(); try { return $h.ComputeHash([Text.Encoding]::UTF8.GetBytes('LBLIC-KEY|' + $Device.ToUpperInvariant())) } finally { $h.Dispose() } }
function Update-LBLicenseFromFeed {
    param([string]$InstallDir, $Config, [string]$Feed)
    try {
        $sd = Join-Path $InstallDir 'state'
        $stamp = Join-Path $sd 'license-feed-check.txt'
        if (Test-Path $stamp) { if ((Get-Item $stamp).LastWriteTime -gt (Get-Date).AddMinutes(-30)) { return } }
        Set-Content -Path $stamp -Value (Get-Date -Format 's') -Encoding ASCII
        if (-not (Get-Command Install-LogBokLicense -ErrorAction SilentlyContinue)) { Import-Module (Join-Path $InstallDir 'LogBok.License.psm1') -DisableNameChecking -Global -ErrorAction Stop }
        $dev = [string](Get-LogBokDeviceCode); if (-not $dev) { return }
        $tmp = Join-Path $sd 'license-feed.tmp'
        if (-not (Get-LBFeedToFile -Feed $Feed -Rel ('licenses/' + (Get-LBLicenseFeedId $dev) + '.lic') -OutFile $tmp)) { return }   # nothing for this server
        $raw = [IO.File]::ReadAllBytes($tmp); Remove-Item $tmp -Force -ErrorAction SilentlyContinue
        if ($raw.Length -lt 48) { return }
        $aes = [Security.Cryptography.Aes]::Create(); $aes.Mode = 'CBC'; $aes.Padding = 'PKCS7'; $aes.Key = (Get-LBLicenseFeedKey $dev)
        $aes.IV = $raw[0..15]
        $plain = $aes.CreateDecryptor().TransformFinalBlock($raw, 16, $raw.Length - 16); $aes.Dispose()
        $text = [Text.Encoding]::UTF8.GetString($plain)
        $new = Test-LogBokLicense -Config $Config -Text $text -NoClockUpdate
        if (-not $new.Valid) { return }
        $cur = Test-LogBokLicense -Config $Config -Path (Join-Path $InstallDir 'license.key') -NoClockUpdate
        if ($cur.Valid -and $cur.LicenseId -eq $new.LicenseId) { return }
        $later = (-not $cur.Valid) -or $new.Permanent -or ($cur.ExpiryDate -and $new.ExpiryDate -and $new.ExpiryDate -gt $cur.ExpiryDate)
        if (-not $later) { return }
        $r = Install-LogBokLicense -Text $text -Root $InstallDir -Config $Config
        if ($r -and $r.Valid) {
            Write-LBUpdateEvent 9026 Information ("LogBok license renewed automatically on {0}: expires {1}" -f $env:COMPUTERNAME, $(if ($r.Expiry) { $r.Expiry } else { 'never' }))
            try { Add-Content -Path (Join-Path $InstallDir 'logs\license-renewals.txt') -Value ((Get-Date -Format 's') + ' renewed from feed, expires ' + $r.Expiry) -Encoding UTF8 } catch { }
        }
    } catch { }
}

# فقط یک به‌روزرسانی در هر لحظه (Watchdog، Realtime و کنسول هم‌زمان صدا می‌زنند) | one update at a time (Watchdog, Realtime and the console may call it together)
function Invoke-LBServerUpdate {
    param([string]$InstallDir, $Config)
    $mx = $null; $own = $false
    try { $mx = New-Object System.Threading.Mutex($false, 'Global\LogBokServerUpdate') } catch { $mx = $null }
    if ($mx) {
        try { $own = $mx.WaitOne(0) } catch [System.Threading.AbandonedMutexException] { $own = $true } catch { $own = $false }
        if (-not $own) { $mx.Dispose(); return $null }
    }
    try { return (Invoke-LBServerUpdateCore -InstallDir $InstallDir -Config $Config) }
    finally { if ($mx) { if ($own) { try { $mx.ReleaseMutex() } catch { } }; $mx.Dispose() } }
}

function Invoke-LBServerUpdateCore {
    param([string]$InstallDir, $Config)
    $feed = ''; try { $feed = [string]$Config.Update.ServerFeed } catch { }
    # engine server installed from an older setup (no feed set): use the official BokerNet feed
    if (-not $feed -and (Test-Path (Join-Path $InstallDir 'engine.flag')) -and -not (Test-Path (Join-Path $InstallDir 'Tools\privatekey.xml'))) { $feed = 'https://update.bokernet.ir/logbok' }
    if (-not $feed) { return $null }
    Update-LBLicenseFromFeed -InstallDir $InstallDir -Config $Config -Feed $feed
    if ($Config.Update -and $Config.Update.Enabled -eq $false) { return $null }

    $sd = Join-Path $InstallDir 'state'
    $work = Join-Path $sd 'update-work'
    if (-not (Test-Path $work)) { New-Item -ItemType Directory -Path $work -Force | Out-Null }
    $mfFile = Join-Path $work 'server.json'; $sgFile = Join-Path $work 'server.sig'
    if (-not (Get-LBFeedToFile -Feed $feed -Rel 'server.json' -OutFile $mfFile)) {
        try { Set-Content -Path (Join-Path $sd 'update-status.txt') -Value ((Get-Date -Format 's') + ' feed unreachable: ' + $script:LBFeedError) -Encoding UTF8 } catch { }
        return $null
    }
    if (-not (Get-LBFeedToFile -Feed $feed -Rel 'server.sig' -OutFile $sgFile)) { return $null }

    # مسیرِ کم‌هزینه: مقایسهٔ نسخه قبل از تأییدِ امضا
    $verFile = Join-Path $sd 'server-version.txt'
    $localVer = if (Test-Path $verFile) { (Get-Content $verFile -Raw).Trim() } else { '' }
    $peek = $null; try { $peek = Get-Content $mfFile -Raw -Encoding UTF8 | ConvertFrom-Json } catch { return $null }
    try { Set-Content -Path (Join-Path $sd 'update-status.txt') -Value ((Get-Date -Format 's') + ' feed ok, latest v' + [string]$peek.Version + ', installed v' + $localVer) -Encoding UTF8 } catch { }
    if ([string]$peek.Version -eq $localVer) {
        # same version: remember its signed file list once, so the installed files can be checked against it
        if (-not (Test-Path (Join-Path $sd 'installed-manifest.json'))) { Save-LBInstalledManifest -InstallDir $InstallDir -Manifest $mfFile -Signature $sgFile }
        return $null
    }

    # تأییدِ امضا با کلیدِ عمومیِ سازنده (هیچ آپدیتِ بدونِ امضای معتبر اعمال نمی‌شود)
    try { if (-not (Get-Command Test-LogBokSignature -ErrorAction SilentlyContinue)) { Import-Module (Join-Path $InstallDir 'LogBok.License.psm1') -DisableNameChecking -Global -ErrorAction Stop } } catch { return $null }
    $bytes = [IO.File]::ReadAllBytes($mfFile)
    $sig = $null; try { $sig = [Convert]::FromBase64String((Get-Content $sgFile -Raw).Trim()) } catch { return $null }
    if (-not (Test-LogBokSignature -Data $bytes -Signature $sig)) {
        Write-LBUpdateEvent 9021 Warning "LogBok server update REJECTED on ${env:COMPUTERNAME}: bad/missing signature from $feed"
        return $null
    }
    $remote = ([Text.Encoding]::UTF8.GetString($bytes).TrimStart([char]0xFEFF) | ConvertFrom-Json)

    # v2.1.28: a signed but OLDER package is refused (no downgrade)
    if (-not (Test-LBVersionNewer -Remote ([string]$remote.Version) -Local $localVer)) {
        $dgf = Join-Path $sd 'update-downgrade.txt'
        if (-not (Test-Path $dgf) -or (Get-Item $dgf).LastWriteTime -lt (Get-Date).AddHours(-24)) {
            Write-LBUpdateEvent 9001 Warning ("LogBok downgrade REFUSED on {0}: the feed offers v{1}, installed v{2} ({3})" -f $env:COMPUTERNAME, $remote.Version, $localVer, $feed)
            try { Set-Content -Path $dgf -Value ((Get-Date -Format 's') + ' v' + $remote.Version) -Encoding ASCII } catch { }
        }
        return $null
    }

    # فقط فایل‌های مجاز (کد + رابطِ وب)؛ هر چیزِ دیگری نادیده گرفته می‌شود
    # LogBok.exe (compiled program): accepted from v2.1.31 on, so that a later version can deliver it
    $allow = '^(LogBok\.exe|LogBok\.[\w.]+\.psm1|Run-[\w-]+\.ps1|Search-Logs\.ps1|compliance-templates\.psd1|Web\\(app\.js|app\.css|index\.html|logo\.svg))$'
    $root = [IO.Path]::GetFullPath($InstallDir).TrimEnd('\') + '\'
    $staged = @(); $failed = 0
    foreach ($p in $remote.Files.PSObject.Properties) {
        $name = [string]$p.Name; $hash = [string]$p.Value
        if ($name -notmatch $allow) { continue }
        $dst = [IO.Path]::GetFullPath((Join-Path $InstallDir $name))
        if (-not $dst.StartsWith($root, [StringComparison]::OrdinalIgnoreCase)) { $failed++; continue }
        $localHash = if (Test-Path -LiteralPath $dst) { (Get-FileHash -LiteralPath $dst -Algorithm SHA256).Hash } else { '' }
        if ($localHash -eq $hash) { continue }
        $tmp = "$dst.new"
        $pdir = Split-Path $dst -Parent; if (-not (Test-Path $pdir)) { New-Item -ItemType Directory -Path $pdir -Force | Out-Null }
        if (-not (Get-LBFeedToFile -Feed $feed -Rel $name -OutFile $tmp)) { $failed++; continue }
        if ((Get-FileHash -LiteralPath $tmp -Algorithm SHA256).Hash -ne $hash) { $failed++; Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue; continue }
        $staged += [pscustomobject]@{ name = $name; dst = $dst; tmp = $tmp }
    }
    # هر فایلِ ناموفق → کلِ آپدیت لغو (همه-یا-هیچ) تا نیمه‌کاره اعمال نشود
    if ($failed -gt 0) {
        foreach ($s in $staged) { Remove-Item -LiteralPath $s.tmp -Force -ErrorAction SilentlyContinue }
        Write-LBUpdateEvent 9022 Warning "LogBok server update aborted on ${env:COMPUTERNAME}: $failed file(s) failed to fetch/verify (will retry)"
        return $null
    }
    if (-not $staged.Count) { Set-Content -Path $verFile -Value $remote.Version -Encoding ASCII; Save-LBInstalledManifest -InstallDir $InstallDir -Manifest $mfFile -Signature $sgFile; return @() }

    # پشتیبان قبل از اعمال | backup
    $bdir = Join-Path $InstallDir ('_Backups\pre-update-{0}-{1}' -f ($remote.Version -replace '[^0-9A-Za-z._\-]', '_'), (Get-Date).ToString('yyyyMMdd-HHmmss'))
    New-Item -ItemType Directory -Path $bdir -Force | Out-Null
    foreach ($s in $staged) {
        if (Test-Path -LiteralPath $s.dst) {
            $bd = Split-Path (Join-Path $bdir $s.name) -Parent; if (-not (Test-Path $bd)) { New-Item -ItemType Directory -Path $bd -Force | Out-Null }
            Copy-Item -LiteralPath $s.dst -Destination (Join-Path $bdir $s.name) -Force -ErrorAction SilentlyContinue
        }
    }
    # اعمال (جابه‌جایی همه) | apply
    $applied = @()
    foreach ($s in $staged) {
        try {
            # a running program cannot be overwritten, but it can be renamed
            if ($s.name -like '*.exe' -and (Test-Path -LiteralPath $s.dst)) { $of = "$($s.dst).old"; Remove-Item -LiteralPath $of -Force -ErrorAction SilentlyContinue; if (Test-Path -LiteralPath $of) { $of = "$($s.dst).$((Get-Date).Ticks).old" }; Move-Item -LiteralPath $s.dst -Destination $of -Force -ErrorAction Stop }
            Move-Item -LiteralPath $s.tmp -Destination $s.dst -Force -ErrorAction Stop; $applied += $s
        } catch { break }
    }

    # بررسیِ سلامت: ماژول‌های حیاتی باید بدونِ خطا تجزیه شوند | health check
    $healthy = $true; $badmsg = ''
    foreach ($crit in @('LogBok.Core.psm1', 'LogBok.Web.psm1', 'LogBok.Detectors.psm1', 'LogBok.License.psm1', 'LogBok.Findings.psm1')) {
        $cf = Join-Path $InstallDir $crit; if (-not (Test-Path $cf)) { continue }
        $te = $null; $tt = $null
        try { [void][System.Management.Automation.Language.Parser]::ParseFile($cf, [ref]$tt, [ref]$te) } catch { $healthy = $false; $badmsg = "$crit parse crash"; break }
        if ($te -and $te.Count) { $healthy = $false; $badmsg = ("{0}: {1}" -f $crit, $te[0].Message); break }
    }
    if ($applied.Count -ne $staged.Count -or -not $healthy) {
        foreach ($s in $applied) { $bk = Join-Path $bdir $s.name; if (Test-Path -LiteralPath $bk) { Copy-Item -LiteralPath $bk -Destination $s.dst -Force -ErrorAction SilentlyContinue } }
        foreach ($s in $staged) { Remove-Item -LiteralPath $s.tmp -Force -ErrorAction SilentlyContinue }
        Write-LBUpdateEvent 9023 Error ("LogBok server update v{0} ROLLED BACK on {1}: {2}" -f $remote.Version, $env:COMPUTERNAME, $(if ($badmsg) { $badmsg } else { 'apply incomplete' }))
        return $null
    }
    Set-Content -Path $verFile -Value $remote.Version -Encoding ASCII
    Save-LBInstalledManifest -InstallDir $InstallDir -Manifest $mfFile -Signature $sgFile
    # phase 1 of the new update key: check the second signature with the just-installed key and report it (diagnostics)
    try {
        Import-Module (Join-Path $InstallDir 'LogBok.License.psm1') -DisableNameChecking -Force -Global
        $s2 = Join-Path $work 'server.sig2'; $st2 = 'no second signature'
        if (Get-LBFeedToFile -Feed $feed -Rel 'server.sig2' -OutFile $s2) {
            $k2 = Test-LBUpdateKeySignature -Data $bytes -Signature ([Convert]::FromBase64String(([IO.File]::ReadAllText($s2)).Trim()))
            $st2 = if ($null -eq $k2) { 'key not known yet' } elseif ($k2) { 'new key OK' } else { 'new key MISMATCH' }
        }
        Set-Content -Path (Join-Path $sd 'update-key-status.txt') -Value ((Get-Date -Format 's') + ' v' + $remote.Version + ' ' + $st2) -Encoding ASCII
    } catch { }
    # آینهٔ بستهٔ ایجنت در dist محلی | mirror the agent (code-only) package for this server's agents
    try { Publish-LBAgentMirror -InstallDir $InstallDir -Feed $feed } catch { }
    Write-LBUpdateEvent 9024 Information ("LogBok server updated to v{0} on {1}: {2}" -f $remote.Version, $env:COMPUTERNAME, (@($staged | ForEach-Object { $_.name }) -join ', '))
    return @($staged | ForEach-Object { $_.name })
}

# ==========================================================================
#  v2.1.28: installed-file integrity (server)
#  The signed file list of the installed version is kept in state\installed-manifest.json(.sig).
#  Every 10 minutes the watchdog compares the code on disk with it. A changed or missing file is
#  reported (event 9001 -> alert mail), the changed copy is kept as evidence under
#  _Backups\tampered-*, and the genuine file is fetched from the feed and put back.
#  The list is signed with the vendor key, so editing the list does not help an attacker.
#  Honest limit: someone with full administrator rights on the server can still disable LogBok.
# ==========================================================================
function Save-LBInstalledManifest {
    param([string]$InstallDir, [string]$Manifest, [string]$Signature)
    try {
        $sd = Join-Path $InstallDir 'state'
        $bytes = [IO.File]::ReadAllBytes($Manifest)
        $sig = [Convert]::FromBase64String(([IO.File]::ReadAllText($Signature)).Trim())
        if (-not (Get-Command Test-LogBokSignature -ErrorAction SilentlyContinue)) { Import-Module (Join-Path $InstallDir 'LogBok.License.psm1') -DisableNameChecking -Global -ErrorAction Stop }
        if (-not (Test-LogBokSignature -Data $bytes -Signature $sig)) { return }
        [IO.File]::WriteAllBytes((Join-Path $sd 'installed-manifest.json'), $bytes)
        [IO.File]::WriteAllText((Join-Path $sd 'installed-manifest.sig'), [Convert]::ToBase64String($sig))
    } catch { }
}
function Get-LBInstallTamper {
    # returns $null when it cannot be checked, otherwise the list of files that differ
    param([string]$InstallDir)
    $sd = Join-Path $InstallDir 'state'
    $mf = Join-Path $sd 'installed-manifest.json'; $sg = Join-Path $sd 'installed-manifest.sig'
    if (-not (Test-Path $mf) -or -not (Test-Path $sg)) { return $null }
    if (-not (Get-Command Test-LogBokSignature -ErrorAction SilentlyContinue)) { Import-Module (Join-Path $InstallDir 'LogBok.License.psm1') -DisableNameChecking -Global -ErrorAction Stop }
    $bytes = [IO.File]::ReadAllBytes($mf)
    $sig = $null; try { $sig = [Convert]::FromBase64String(([IO.File]::ReadAllText($sg)).Trim()) } catch { }
    if (-not $sig -or -not (Test-LogBokSignature -Data $bytes -Signature $sig)) {
        return [pscustomobject]@{ Version = ''; BadManifest = $true; Files = @() }
    }
    $m = [Text.Encoding]::UTF8.GetString($bytes).TrimStart([char]0xFEFF) | ConvertFrom-Json
    # updated by hand with the offline updater: this list belongs to another version, nothing to compare
    $vf = Join-Path $sd 'server-version.txt'
    $lv = if (Test-Path $vf) { ([string](Get-Content $vf -Raw)).Trim() } else { '' }
    if ($lv -ne [string]$m.Version) { return $null }
    $bad = @()
    foreach ($p in $m.Files.PSObject.Properties) {
        $f = Join-Path $InstallDir ([string]$p.Name)
        if (-not (Test-Path -LiteralPath $f)) { $bad += [pscustomobject]@{ Name = [string]$p.Name; Hash = [string]$p.Value; State = 'missing' }; continue }
        $h = ''; try { $h = (Get-FileHash -LiteralPath $f -Algorithm SHA256 -ErrorAction Stop).Hash } catch { continue }   # locked right now: next time
        if ($h -ne [string]$p.Value) { $bad += [pscustomobject]@{ Name = [string]$p.Name; Hash = [string]$p.Value; State = 'changed' } }
    }
    return [pscustomobject]@{ Version = [string]$m.Version; BadManifest = $false; Files = $bad }
}
function Repair-LBInstall {
    param([string]$InstallDir, $Config, [switch]$Force)
    if (Test-Path (Join-Path $InstallDir 'Tools\privatekey.xml')) { return $null }        # the vendor computer edits its own files
    if (-not (Test-Path (Join-Path $InstallDir 'engine.flag'))) { return $null }          # servers only; agents verify their own package
    $sd = Join-Path $InstallDir 'state'; $stamp = Join-Path $sd 'last-integrity.txt'
    if (-not $Force -and (Test-Path $stamp) -and (Get-Item $stamp).LastWriteTime -gt (Get-Date).AddMinutes(-10)) { return $null }
    # never during an update (same lock as the updater)
    $mx = $null; $own = $false
    try { $mx = New-Object System.Threading.Mutex($false, 'Global\LogBokServerUpdate') } catch { $mx = $null }
    if ($mx) { try { $own = $mx.WaitOne(0) } catch [System.Threading.AbandonedMutexException] { $own = $true } catch { $own = $false }; if (-not $own) { $mx.Dispose(); return $null } }
    try {
        $r = Get-LBInstallTamper -InstallDir $InstallDir
        if ($null -eq $r) { return $null }
        $fixed = @(); $left = @()
        $gone = @($r.Files | Where-Object { $_.Name -eq 'LogBok.exe' -and $_.State -eq 'missing' })
        if ($gone.Count) {
            $r.Files = @($r.Files | Where-Object { $_.Name -ne 'LogBok.exe' }); $gs = Join-Path $sd 'engine-fetch.txt'
            if (-not (Test-Path $gs) -or (Get-Item $gs).LastWriteTime -lt (Get-Date).AddHours(-6)) {
                try { Set-Content -Path $gs -Value (Get-Date -Format 's') -Encoding ASCII } catch { }
                $feed = ''; try { $feed = [string]$Config.Update.ServerFeed } catch { }; if (-not $feed) { $feed = 'https://update.bokernet.ir/logbok' }
                $gd = Join-Path $InstallDir 'LogBok.exe'
                try { if ((Get-LBFeedToFile -Feed $feed -Rel 'LogBok.exe' -OutFile "$gd.new") -and (Get-FileHash -LiteralPath "$gd.new" -Algorithm SHA256).Hash -eq $gone[0].Hash) { Move-Item -LiteralPath "$gd.new" -Destination $gd -Force -ErrorAction Stop } } catch { }
                if (Test-Path -LiteralPath "$gd.new") { Remove-Item -LiteralPath "$gd.new" -Force -ErrorAction SilentlyContinue }
            }
        }
        if ($r.BadManifest) {
            Write-LBUpdateEvent 9001 Warning "Tamper on ${env:COMPUTERNAME}: the signed LogBok file list (state\installed-manifest.json) was changed; it is fetched again"
            Remove-Item (Join-Path $sd 'installed-manifest.json'), (Join-Path $sd 'installed-manifest.sig') -Force -ErrorAction SilentlyContinue
        }
        elseif (@($r.Files).Count) {
            $feed = ''; try { $feed = [string]$Config.Update.ServerFeed } catch { }
            if (-not $feed) { $feed = 'https://update.bokernet.ir/logbok' }
            $bdir = Join-Path $InstallDir ('_Backups\tampered-' + (Get-Date).ToString('yyyyMMdd-HHmmss', [Globalization.CultureInfo]::InvariantCulture))
            foreach ($f in $r.Files) {
                $dst = Join-Path $InstallDir $f.Name; $tmp = "$dst.new"; $ok = $false
                try {
                    if ((Get-LBFeedToFile -Feed $feed -Rel $f.Name -OutFile $tmp) -and (Get-FileHash -LiteralPath $tmp -Algorithm SHA256).Hash -eq $f.Hash) {
                        if (Test-Path -LiteralPath $dst) {
                            $bk = Join-Path $bdir $f.Name; $bp = Split-Path $bk -Parent
                            if (-not (Test-Path $bp)) { New-Item -ItemType Directory -Path $bp -Force | Out-Null }
                            Copy-Item -LiteralPath $dst -Destination $bk -Force
                        }
                        if ($f.Name -like '*.exe' -and (Test-Path -LiteralPath $dst)) { Move-Item -LiteralPath $dst -Destination "$dst.$((Get-Date).Ticks).old" -Force -ErrorAction Stop }      # it may be running
                        Move-Item -LiteralPath $tmp -Destination $dst -Force -ErrorAction Stop; $ok = $true
                    }
                } catch { }
                if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
                if ($ok) { $fixed += $f.Name } else { $left += $f.Name }
            }
            # one alert per different result, at most once an hour (no mail flood while the feed is unreachable)
            $msg = "Tamper on ${env:COMPUTERNAME}: LogBok program files differed from the signed v$($r.Version): $((@($r.Files) | ForEach-Object { $_.Name + ' (' + $_.State + ')' }) -join ', '). Restored: $(if ($fixed) { $fixed -join ', ' } else { 'none' }).$(if ($left) { ' Not restored yet: ' + ($left -join ', ') + '.' })$(if (Test-Path $bdir) { ' Changed copies kept in ' + $bdir })"
            $key = (@($r.Files) | ForEach-Object { $_.Name }) -join ','; $af = Join-Path $sd 'integrity-alert.txt'
            $same = $false; if (Test-Path $af) { try { $same = (([string](Get-Content $af -Raw)).Trim() -eq $key) -and ((Get-Item $af).LastWriteTime -gt (Get-Date).AddHours(-1)) } catch { } }
            if ($fixed.Count -or -not $same) { Write-LBUpdateEvent 9001 Warning $msg; try { Set-Content -Path $af -Value $key -Encoding UTF8 } catch { } }
        }
        $line = (Get-Date -Format 's') + $(if ($r.BadManifest) { ' file list damaged' } elseif (@($r.Files).Count) { " changed=$(@($r.Files).Count) restored=$($fixed.Count)" } else { " OK v$($r.Version)" })
        try { Set-Content -Path $stamp -Value $line -Encoding ASCII } catch { }
        return [pscustomobject]@{ Changed = @($r.Files | ForEach-Object { $_.Name }); Restored = $fixed; Remaining = $left; BadManifest = $r.BadManifest }
    } finally { if ($mx) { if ($own) { try { $mx.ReleaseMutex() } catch { } }; $mx.Dispose() } }
}

Export-ModuleMember -Function ConvertTo-LBBuildVersion, Test-LBVersionNewer, Save-LBInstalledManifest, Get-LBInstallTamper, Repair-LBInstall, Get-LogBokUpdateSource, Test-LogBokManifest, Invoke-LogBokSelfUpdate, Invoke-LBServerUpdate, Get-LBFeedToFile, Publish-LBAgentMirror
