# ==========================================================================
#  Run-Realtime.ps1 - اجراکنندهٔ بلادرنگ (هر ۲ دقیقه توسط Task Scheduler)
#  یافته‌های بحرانی (حمله، خاموشی فایروال/دیفندر، قفل کاربر، توقف سرویس،
#  حذف انبوه فایل) را بلافاصله و با ضدِسیل ایمیل می‌کند.
# ==========================================================================
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Import-Module (Join-Path $root 'LogBok.Core.psm1')      -Force
Import-Module (Join-Path $root 'LogBok.Detectors.psm1') -Force
Import-Module (Join-Path $root 'LogBok.License.psm1')   -Force

$cfg   = Get-LogBokConfig
$state = Get-LogBokState -Config $cfg

# --- بررسی لایسنس | license gate ---
$lic = Test-LogBokLicense -Config $cfg
if (-not $lic.Valid) {
    # ساعتی یک خط کافی است (نه هر ۲ دقیقه) | one log line per hour is enough (was every 2 minutes)
    if (Test-LogBokThrottle -Key "license-log::$($lic.Reason)" -State $state -Config $cfg -Minutes 60) {
        Write-LogBokLog -Message "لایسنس نامعتبر ($($lic.Reason)) — موتور متوقف شد. | License invalid: $($lic.Reason)" -Level ERROR -Config $cfg
        Set-LogBokThrottle -Key "license-log::$($lic.Reason)" -State $state; Save-LogBokState -State $state -Config $cfg
    }
    # مشکلِ لایسنس روزی یک‌بار ایمیل می‌شود (نه هر ۱۵ دقیقه)؛ خطای موقتِ خواندنِ سخت‌افزار فقط اگر بیش از ۲۴ ساعت ادامه یابد
    $mailIt = $true
    if ($lic.Reason -eq 'DeviceUnknown') {
        if (-not $state.ContainsKey('DeviceUnknownSince')) { $state['DeviceUnknownSince'] = (Get-Date).ToString('o', [Globalization.CultureInfo]::InvariantCulture); Save-LogBokState -State $state -Config $cfg }
        $since = ConvertTo-LBDate ([string]$state['DeviceUnknownSince'])
        if ($since -and $since -gt (Get-Date).AddHours(-24)) { $mailIt = $false }
    }
    if ($mailIt -and (Test-LogBokThrottle -Key "license::$($lic.Reason)" -State $state -Config $cfg -Minutes 1440)) {
        $lg = if ([string]$cfg.Language -eq 'en') { 'en' } else { 'fa' }
        $msg = (Get-LogBokLicenseReasonText -License $lic -Lang $lg) + "`r`n`r`n" + $(if ($lg -eq 'en') { 'Activate: LogBok console, Activation page.' } else { 'فعال‌سازی: کنسول لاگ‌بوک، صفحه فعال‌سازی.' })
        Send-LogBokMail -Subject 'مشکل لایسنس | License problem' -Body $msg -Config $cfg | Out-Null
        Set-LogBokThrottle -Key "license::$($lic.Reason)" -State $state
        Save-LogBokState -State $state -Config $cfg
    }
    return
}

if ($state.ContainsKey('DeviceUnknownSince')) { $state.Remove('DeviceUnknownSince') }

# بازهٔ بررسی: از زمان آخرین اجرا (یا ۱۰ دقیقهٔ اخیر در اولین بار)
$lastRun = $null
if ($state.ContainsKey('LastRealtimeRun')) { $v = $state['LastRealtimeRun']; $lastRun = if ($v -is [datetime]) { $v } else { ConvertTo-LBDate ([string]$v) } }
# انبارِ لاگ بعد از وقفه (لایسنس/خاموشی) عقب‌ماندگی را تا ۷ روز جبران می‌کند (بدونِ هشدارِ قدیمی)
# after a gap (license, downtime) the log archive catches up to 7 days back (no alerts for old events)
$archStart = $null
if ($lastRun -and $lastRun -lt (Get-Date).AddHours(-6)) { $archStart = $lastRun; if ($archStart -lt (Get-Date).AddDays(-7)) { $archStart = (Get-Date).AddDays(-7) } }
if (-not $lastRun -or $lastRun -lt (Get-Date).AddHours(-6)) { $lastRun = (Get-Date).AddMinutes(-10) }   # خاموشیِ طولانی: سیلِ رویدادِ قدیمی نه
# کمی هم‌پوشانی برای از دست نرفتن رویداد
$start = $lastRun.AddMinutes(-1)

Write-LogBokLog -Message "اجرای بلادرنگ؛ بازه از $start | realtime run; from $start" -Config $cfg

$runT0 = Get-Date; $global:LBTiming = @{}
try {
    # همیشه آرایه؛ با یک یافتهٔ تنها، += بعدی خطای op_Addition می‌داد | always an array: a single finding made later += fail (op_Addition)
    $findings = @(Invoke-LogBokDetectors -Config $cfg -Start $start)
} catch {
    Write-LogBokLog -Message "خطا در آشکارسازها | detectors failed: $($_.Exception.Message)" -Level ERROR -Config $cfg
    $findings = @()
}

# تحلیل رفتار (UEBA) — فقط خواندن خط‌پایه، بدون به‌روزرسانی | read-only anomalies
if ($cfg.Enabled.Behavior -ne $false) {
    try {
        Import-Module (Join-Path $root 'LogBok.Behavior.psm1') -Force
        $findings += @(Get-LogBokAnomalies -Config $cfg -Start $start)
    } catch { Write-LogBokLog -Message "خطا در تحلیل رفتار | behavior analysis failed: $($_.Exception.Message)" -Level WARN -Config $cfg }
}

# لاگ‌های فایلیِ سفارشی (افزوده از کنسول/وب) | custom text-file logs
if (@($cfg.CustomSources | Where-Object { $_ -and [string]$_.Type -eq 'File' }).Count) {
    try { Import-Module (Join-Path $root 'LogBok.CustomSources.psm1') -Force -DisableNameChecking; $findings += @(Invoke-LBCustomFiles -Config $cfg) }
    catch { Write-LogBokLog -Message "خطا در لاگ‌های فایلیِ سفارشی | custom file logs failed: $($_.Exception.Message)" -Level WARN -Config $cfg }
}

# سلامت و امنیتِ سیستم‌های دارای ایجنت (هر مشکل روزی یک‌بار) | endpoint health & security findings
if (Test-Path (Join-Path (Get-LBStateDir -Config $cfg) 'push')) {
    try { Import-Module (Join-Path $root 'LogBok.Reports.psm1') -Force -DisableNameChecking; $findings += @(Get-LBEndpointFindings -Config $cfg) }
    catch { Write-LogBokLog -Message "خطا در سلامتِ سیستم‌ها | endpoint health failed: $($_.Exception.Message)" -Level WARN -Config $cfg }
}

# the compiled program: an antivirus that blocks it is reported with the name of the computer (once a day)
try {
    Import-Module (Join-Path $root 'LogBok.Engine.psm1') -Force -DisableNameChecking
    $ef = Get-LBEngineFinding -InstallDir $root
    if ($ef -and (Test-LBSeenOnce -Config $cfg -Bucket 'engine' -Key $ef.Key -Hours 24)) { $findings += (New-Finding -Category 'EndpointHealth' -Severity 'Warning' -Machine $ef.Machine -Time (Get-Date) -Title $ef.Title -Details $ef.Details -Key $ef.Key) }
} catch { Write-LogBokLog -Message "بررسی برنامه کامپایل‌شده انجام نشد | compiled program check failed: $($_.Exception.Message)" -Level WARN -Config $cfg }

# امنیتِ ایمیل (Exchange) — فقط روی سروری که Exchange نصب دارد | Mail Security (runs only on an Exchange server)
if ($cfg.Enabled.MailSec -ne $false) {
    try {
        Import-Module (Join-Path $root 'LogBok.MailSecurity.psm1') -Force -DisableNameChecking
        foreach ($x in @(Invoke-LBMailSecurityCycle -StateDir (Get-LBStateDir -Config $cfg) -Config $cfg -Start $start)) {
            $ft = $start; if (-not [datetime]::TryParse([string]$x.Time, [ref]$ft)) { $ft = Get-Date }
            $findings += (New-Finding -Category $x.Category -Severity $x.Severity -Machine $x.Machine -Time $ft -Title $x.Title -Details $x.Details -Key $x.Key)
        }
    } catch { Write-LogBokLog -Message "خطا در امنیتِ ایمیل | mail security failed: $($_.Exception.Message)" -Level WARN -Config $cfg }
}

# به‌روزرسانیِ خودکارِ سرور از فیدِ سازنده (HTTPS یا اشتراک) — امضاشده، با پشتیبان و بازگشتِ خودکار
# server self-update from the vendor feed (signed, backed up, auto-rollback on failure)
try {
    $feed = ''; try { $feed = [string]$cfg.Update.ServerFeed } catch { }
    if ($feed -and $cfg.Update.Enabled -ne $false) {
        $iv = if ($cfg.Update -and [int]$cfg.Update.IntervalHours -gt 0) { [int]$cfg.Update.IntervalHours } else { 6 }
        if (Test-LogBokThrottle -Key 'server-update' -State $state -Config $cfg -Minutes ($iv * 60)) {
            Import-Module (Join-Path $root 'LogBok.Update.psm1') -Force -DisableNameChecking
            $upd = Invoke-LBServerUpdate -InstallDir $root -Config $cfg
            if ($upd -and $upd.Count) { Write-LogBokLog -Message ("سرور به‌روزرسانی شد: {0} فایل | server self-updated: {1}" -f $upd.Count, ($upd -join ',')) -Config $cfg }
            Set-LogBokThrottle -Key 'server-update' -State $state; Save-LogBokState -State $state -Config $cfg
        }
    }
} catch { Write-LogBokLog -Message "خطا در به‌روزرسانیِ سرور | server update failed: $($_.Exception.Message)" -Level WARN -Config $cfg }

# موتور همبستگی: ترکیبِ چند یافته در یک الگوی حمله | multi-stage correlation
if ($cfg.Enabled.Correlation -ne $false) {
    try {
        Import-Module (Join-Path $root 'LogBok.Correlation.psm1') -Force
        $corr = @(Invoke-LBCorrelation -Findings $findings)
        if ($corr.Count) { $findings += $corr }
    } catch { Write-LogBokLog -Message "خطا در همبستگی | correlation failed: $($_.Exception.Message)" -Level WARN -Config $cfg }
}

# غنی‌سازیِ شهرت/جغرافیای IP روی یافته‌های حمله | threat-intel IP enrichment
if ($cfg.Intel -and $cfg.Intel.Enabled) {
    try {
        Import-Module (Join-Path $root 'LogBok.Intel.psm1') -Force
        $attackCats = 'BruteForce','SqlLogin','IISAttack','FtpAttack'
        $findings = @($findings | ForEach-Object { if ($_.Category -in $attackCats) { Add-LBIntel -Config $cfg -Finding $_ } else { $_ } })
    } catch { Write-LogBokLog -Message "خطا در غنی‌سازیِ IP | IP enrichment failed: $($_.Exception.Message)" -Level WARN -Config $cfg }
}

# برچسبِ MITRE روی یافته‌ها | tag findings with MITRE techniques
try { Import-Module (Join-Path $root 'LogBok.Mitre.psm1') -Force; $findings = @($findings | Add-LBMitreTag) } catch {}

# سپرِ مشترک: IPی که روی یک سیستم بلاک شد، برای همهٔ سیستم‌ها منتشر می‌شود (dist)
if ($cfg.Enabled.Guard -ne $false -and -not ($cfg.Guard -and $cfg.Guard.ShareBlocks -eq $false)) {
    try {
        Import-Module (Join-Path $root 'LogBok.Guard.psm1') -Force -DisableNameChecking
        $sharedN = Publish-LBGuardShared -InstallDir $root -Findings $findings -Config $cfg
    } catch { Write-LogBokLog -Message "خطا در سپرِ مشترک | shared guard failed: $($_.Exception.Message)" -Level WARN -Config $cfg }
}

# امتیازِ ریسکِ کاربر/سیستم (UEBA) | risk scoring
if ($cfg.Enabled.Risk -ne $false) {
    try { Import-Module (Join-Path $root 'LogBok.Risk.psm1') -Force; Update-LBRisk -Config $cfg -Findings $findings | Out-Null }
    catch { Write-LogBokLog -Message "خطا در امتیازِ ریسک | risk score failed: $($_.Exception.Message)" -Level WARN -Config $cfg }
}

# میزِ رخداد: گروه‌بندیِ یافته‌ها در رخدادها | incident workbench
if ($cfg.Enabled.Incidents -ne $false) {
    try { Update-LBIncidents -Config $cfg -Findings $findings | Out-Null }
    catch { Write-LogBokLog -Message "خطا در میزِ رخداد | incident desk failed: $($_.Exception.Message)" -Level WARN -Config $cfg }
}

# انبارِ جست‌وجوپذیرِ لاگ | searchable log archive
if ($cfg.Enabled.Archive -ne $false) {
    try {
        Import-Module (Join-Path $root 'LogBok.Archive.psm1') -Force
        $n = Invoke-LBArchiveIngest -Config $cfg -Start $(if ($archStart) { $archStart } else { $start })
        Write-LogBokLog -Message "انبار لاگ: $n رویداد افزوده شد | log archive: $n event(s) added" -Config $cfg
    } catch { Write-LogBokLog -Message "خطا در انبارِ لاگ | log archive failed: $($_.Exception.Message)" -Level WARN -Config $cfg }
}

# تاریخچهٔ یافته‌ها با شناسه (برای باز کردنِ جزئیات در کنسولِ وب) | findings history
# فقط یافته‌های تازه هشدار می‌شوند: بازهٔ اسکن یک دقیقه هم‌پوشانی دارد و همان رویداد دوباره خوانده می‌شود
# only NEW findings are alerted: the scan window overlaps by a minute, so the same event is read twice (v2.1.26)
$fresh = $findings
try { Import-Module (Join-Path $root 'LogBok.Findings.psm1') -Force -DisableNameChecking; $fresh = @(Save-LBFindings -Config $cfg -Findings $findings -PassThru) }
catch { Write-LogBokLog -Message "خطا در ذخیرهٔ تاریخچهٔ یافته‌ها | saving the finding history failed: $($_.Exception.Message)" -Level WARN -Config $cfg }

# ارسالِ هشدار طبقِ پروفایل‌های هشدار (گیرنده‌ها، شدت، دسته، سیستم، ساعتِ کاری)؛
# بدونِ پروفایل: مثلِ قبل، موارد بحرانی به Mail.To | routed alerts per alert profile
$critical = @($fresh | Where-Object { $_.Severity -eq 'Critical' })
$sent = 0
try {
    Import-Module (Join-Path $root 'LogBok.Alerts.psm1') -Force -DisableNameChecking
    $sent = Send-LBRoutedAlerts -Config $cfg -Findings $fresh -State $state
} catch { Write-LogBokLog -Message "خطا در ارسالِ هشدار | sending alerts failed: $($_.Exception.Message)" -Level WARN -Config $cfg }

# how long this run took and which checks were the slowest (for support)
try {
    $tm = [ordered]@{ at = 'at ' + (Get-Date).ToString('yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture); seconds = [int]((Get-Date) - $runT0).TotalSeconds; host = [Diagnostics.Process]::GetCurrentProcess().ProcessName; slowest = [ordered]@{} }
    foreach ($k in @($global:LBTiming.Keys | Sort-Object { - $global:LBTiming[$_] } | Select-Object -First 8)) { $tm.slowest[$k] = $global:LBTiming[$k] }
    [IO.File]::WriteAllText((Join-Path (Get-LBStateDir -Config $cfg) 'realtime-timing.json'), (ConvertTo-Json -InputObject $tm -Depth 4), (New-Object Text.UTF8Encoding($false)))
} catch { }

# sensitive actions that wait for a second administrator (only when two-person approval is on)
if ($cfg.Approval -and $cfg.Approval.Enabled -eq $true) {
    try { Import-Module (Join-Path $root 'LogBok.Approval.psm1') -Force -DisableNameChecking; [void](Send-LBApprovalMails -StateDir (Get-LBStateDir -Config $cfg) -Config $cfg) }
    catch { Write-LogBokLog -Message "ارسال ایمیل تاییدها انجام نشد | approval mail failed: $($_.Exception.Message)" -Level WARN -Config $cfg }
}

$state['LastRealtimeRun'] = (Get-Date).ToString('o', [Globalization.CultureInfo]::InvariantCulture)
Save-LogBokState -State $state -Config $cfg
Write-LogBokLog -Message "پایان اجرای بلادرنگ؛ یافته=$($findings.Count) بحرانی=$($critical.Count) ایمیل=$sent | realtime run finished; findings=$($findings.Count) critical=$($critical.Count) mails=$sent" -Config $cfg
