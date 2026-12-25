# ==========================================================================
#  Run-Report.ps1 - گزارش‌گیر دوره‌ای (روزانه توسط جابِ DailyReport)
#  برای هر دسته‌ای که یافته دارد یک گزارش HTML جداگانه می‌سازد و:
#   - Report.Mode = 'Summary'     → یک ایمیلِ خلاصهٔ همهٔ دسته‌ها + پیوستِ گزارش‌های جداگانه (پیش‌فرض)
#   - Report.Mode = 'PerCategory' → برای هر دستهٔ دارای یافته یک ایمیلِ جداگانه
#  دسته‌های بدونِ یافته ایمیل نمی‌شوند (قبلاً روزانه ~۳۰ ایمیلِ خالی می‌رفت).
#  اجرای دستی برای بازهٔ دلخواه:  .\Run-Report.ps1 -Hours 168   (هفت روز)
# ==========================================================================
param([int]$Hours = 24, [switch]$NoMail)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Import-Module (Join-Path $root 'LogBok.Core.psm1')      -Force -DisableNameChecking
Import-Module (Join-Path $root 'LogBok.Detectors.psm1') -Force -DisableNameChecking
Import-Module (Join-Path $root 'LogBok.License.psm1')   -Force -DisableNameChecking
Import-Module (Join-Path $root 'LogBok.Lang.psm1')      -Force -DisableNameChecking
function Enc($s){ if($null -eq $s){return ''}; return [System.Net.WebUtility]::HtmlEncode([string]$s) }

$cfg = Get-LogBokConfig
$licGate = Test-LogBokLicense -Config $cfg
if (-not $licGate.Valid) { Write-LogBokLog -Message "License invalid ($($licGate.Reason)) — report aborted." -Level ERROR -Config $cfg; return }

$lang = Get-LogBokLang -Config $cfg
$isEn = $lang -eq 'en'
function L($fa,$en){ if ($isEn) { $en } else { $fa } }
$dir = if ($isEn) { 'ltr' } else { 'rtl' }; $al = if ($isEn) { 'left' } else { 'right' }; $opp = if ($isEn) { 'right' } else { 'left' }
$b = if ($cfg.Brand) { $cfg.Brand } else { @{} }
$ink = if ($b.InkTeal) { $b.InkTeal } else { '#0E2529' }; $brass = if ($b.Brass) { $b.Brass } else { '#C9A24B' }; $mint = if ($b.Mint) { $b.Mint } else { '#4FD1B5' }
$bname = if ($b.NameEn) { $b.NameEn } else { 'LogBok' }
$mode = if ($cfg.Report -and $cfg.Report.Mode) { [string]$cfg.Report.Mode } else { 'Summary' }

$start = (Get-Date).AddHours(-$Hours)
$now = Get-LBDate 'yyyy-MM-dd HH:mm'
Write-LogBokLog -Message "گزارش‌گیری برای $Hours ساعت اخیر | report for the last $Hours hours" -Config $cfg

# time budget: Windows stops this job after one hour; the checks may use 30 minutes, then the report is made with what is there
$global:LBDeadline = (Get-Date).AddMinutes(30); $global:LBDeadlineHit = $false; $incomplete = $false
try { $findings = @(Invoke-LogBokDetectors -Config $cfg -Start $start) }
catch { Write-LogBokLog -Message "خطا در آشکارسازها | detectors failed: $($_.Exception.Message)" -Level ERROR -Config $cfg; $findings = @() }

# تحلیل رفتار (UEBA) + به‌روزرسانیِ روزانهٔ خط‌پایه | anomalies + baseline learning
if ($cfg.Enabled.Behavior -ne $false -and (Get-Date) -lt $global:LBDeadline) {
    try { Import-Module (Join-Path $root 'LogBok.Behavior.psm1') -Force -DisableNameChecking
          $findings += Get-LogBokAnomalies -Config $cfg -Start $start -UpdateBaseline }
    catch { Write-LogBokLog -Message "خطا در تحلیل رفتار | behavior analysis failed: $($_.Exception.Message)" -Level WARN -Config $cfg }
}
if ($global:LBDeadlineHit) {
    Write-LogBokLog -Message "زمان گزارش تمام شد و بخشی از رویدادها بررسی نشد | the report ran out of time; some events were not checked" -Level WARN -Config $cfg
    $incomplete = $true
}
$global:LBDeadline = $null
try { Import-Module (Join-Path $root 'LogBok.Mitre.psm1') -Force -DisableNameChecking; $findings = @($findings | Add-LBMitreTag) } catch {}

# --- look: the shared light report theme (v2.1.28) ---
Import-Module (Join-Path $root 'LogBok.ReportTheme.psm1') -Force -DisableNameChecking
function Pick($s) { return ([string](ConvertTo-LBOneLang ([string]$s) $(if ($isEn) { 'en' } else { 'fa' }))).Trim() }
$sevTxt  = @{ Critical=(L 'بحرانی' 'Critical'); Warning=(L 'هشدار' 'Warning'); Info=(L 'اطلاع' 'Info') }
$sevKind = @{ Critical='crit'; Warning='warn'; Info='info' }
$inv = [Globalization.CultureInfo]::InvariantCulture
function Num($n) { return ([long]$n).ToString('N0', $inv) }
$runAt = Get-Date
$dateTxt = if ($isEn) { $runAt.ToString('MMMM d, yyyy', $inv) } else { $runAt.ToString('yyyy-MM-dd', $inv) }
$timeTxt = if ($isEn) { $runAt.ToString('hh:mm tt', $inv) } else { $runAt.ToString('HH:mm', $inv) }
$envTxt = ''; try { $envTxt = [string]$licGate.Company } catch { }
if (-not $envTxt) { $envTxt = L 'سازمانی' 'Enterprise' }
$meta = @(@{ icon='cal'; v=$dateTxt; l=$timeTxt }, @{ icon='srv'; v=[string]$env:COMPUTERNAME; l=(L 'سرور گزارش' 'Report server') }, @{ icon='env'; v=$envTxt; l=(L 'محیط' 'Environment') })
$rangeTxt = L "بازه $Hours ساعت اخیر" "Last $Hours hours"

# share of monitored computers that are reachable or sending events
$prot = $null
try {
    $cf = Join-Path $cfg.Paths.State 'connectivity.json'
    if (Test-Path $cf) { $tg = @((Get-Content $cf -Raw -Encoding UTF8 | ConvertFrom-Json).Targets | Where-Object { $_ }); if ($tg.Count) { $prot = [math]::Round(100.0 * @($tg | Where-Object { [string]$_.Status -ne 'Fail' }).Count / $tg.Count, 1) } }
} catch { }

# numbers of the previous period (for the arrows)
$histFile = Join-Path $cfg.Paths.State 'report-history.json'; $hist = @(); $prev = $null
try { if (Test-Path $histFile) { $hist = @(Get-Content $histFile -Raw -Encoding UTF8 | ConvertFrom-Json | ForEach-Object { $_ }) } } catch { $hist = @() }
$prev = @($hist | Where-Object { [int]$_.hours -eq $Hours -and (ConvertTo-LBDate ([string]$_.t)) -lt $runAt.AddHours(-0.5 * $Hours) }) | Select-Object -Last 1
function Delta($now, $old, [switch]$Points) {
    if ($null -eq $old -or $null -eq $now) { return '&nbsp;' }
    $d = if ($Points) { [math]::Round([double]$now - [double]$old, 1) } elseif ([double]$old -eq 0) { if ([double]$now -eq 0) { 0 } else { return '&nbsp;' } } else { [math]::Round(100.0 * ([double]$now - [double]$old) / [double]$old) }
    $ar = if ($d -gt 0) { '&#8593;' } elseif ($d -lt 0) { '&#8595;' } else { '=' }
    return "<span dir='ltr' title='$(L 'نسبت به دوره قبل' 'compared with the previous period')'>$ar $([math]::Abs($d).ToString($inv))%</span>"
}

if (-not (Test-Path $cfg.Paths.Reports)) { New-Item -ItemType Directory -Path $cfg.Paths.Reports -Force | Out-Null }
$stamp = Get-LBDate 'yyyy-MM-dd_HH-mm'
$files = @(); $sentCount = 0; $catRows = @(); $catStats = @()

foreach ($cat in (Get-LBCategoryKeys)) {
    $items = @($findings | Where-Object { $_.Category -eq $cat } | Sort-Object Time -Descending)
    if ($items.Count -eq 0) { continue }
    $title = if ($lang -eq 'both') { (Get-LBCategoryTitle -Category $cat -Config @{ Language = 'fa' }) } else { Get-LBCategoryTitle -Category $cat -Config $cfg }
    $crit = @($items | Where-Object Severity -eq 'Critical').Count; $warn = @($items | Where-Object Severity -eq 'Warning').Count
    $rows = foreach ($it in ($items | Select-Object -First 2000)) {
        $t = if ($it.Time -is [datetime]) { Get-LBDate 'yyyy-MM-dd HH:mm:ss' $it.Time } else { [string]$it.Time }
        $mt = if ($it.Mitre) { "<br><span dir='ltr' style='font-size:11px;color:#1766D0'>$(Enc $it.Mitre)</span>" } else { '' }
        , @((New-LBThemePill $sevTxt[[string]$it.Severity] $sevKind[[string]$it.Severity]), "<span dir='ltr' style='white-space:nowrap'>$t</span>", "<span dir='ltr'>$(Enc $it.Machine)</span>", "<b>$(Enc (Pick $it.Title))</b>$mt", "<div dir='auto' style='white-space:pre-wrap;word-break:break-word;font-size:12px;color:#4B5672'>$(Enc (Pick $it.Details))</div>")
    }
    $k = New-LBThemeKpis -En:$isEn -Items @(@{ kind='crit'; v=(Num $crit); l=(L 'بحرانی' 'Critical'); d='&nbsp;' }, @{ kind='warn'; v=(Num $warn); l=(L 'هشدار' 'Warnings'); d='&nbsp;' }, @{ kind='info'; v=(Num $items.Count); l=(L 'کل رویدادها' 'Total Events'); d='&nbsp;' })
    $tbl = New-LBThemeTable -En:$isEn -Size 13 -Head @((L 'سطح' 'Severity'), (L 'زمان' 'Time'), (L 'سیستم' 'Computer'), (L 'رویداد' 'Event'), (L 'جزئیات' 'Details')) -Align @('center', '', '', '', '') -Rows @($rows)
    if ($items.Count -gt 2000) { $tbl += "<div style='padding:8px;color:#6B7690'>$(L '۲۰۰۰ مورد آخر نشان داده شده است' 'The latest 2000 items are shown')</div>" }
    $html = New-LBThemePage -En:$isEn -Title @("$title") -Subtitle $rangeTxt -Meta $meta -Body ($k + (New-LBThemeGap) + (New-LBThemeCard -En:$isEn -Icon 'list' -Title (L 'رویدادها' 'Events') -Body $tbl))
    $file = Join-Path $cfg.Paths.Reports ("{0}_{1}.html" -f $cat,$stamp)
    ConvertTo-LBThemeFile -Html $html -Root $root -NoFont | Set-Content -Path $file -Encoding UTF8
    $files += $file
    $last = $items | Select-Object -First 1
    $pill = if ($cat -eq 'Connectivity' -and [string]$last.Severity -eq 'Info' -and $warn) { New-LBThemePill (L 'برطرف شد' 'Resolved') 'ok' }
            elseif ($crit) { New-LBThemePill $sevTxt.Critical 'crit' } elseif ($warn) { New-LBThemePill $sevTxt.Warning 'warn' }
            elseif ($cat -eq 'Defender') { New-LBThemePill (L 'سالم' 'OK') 'ok' } else { New-LBThemePill $sevTxt.Info 'info' }
    $gap = if ($isEn) { 'margin-right:14px' } else { 'margin-left:14px' }
    $lt = Pick $last.Title; if ($lt.Length -gt 110) { $lt = $lt.Substring(0, 110) + '…' }
    $catRows += , @("$(Get-LBThemeImg (Get-LBThemeCategoryIcon $cat) 0 0 $gap)$(Enc $title)", "<b style='font-size:17px;color:#D9252A'>$(Num $crit)</b>", "<b style='font-size:17px;color:#DD8A12'>$(Num $warn)</b>", "<b style='font-size:17px'>$(Num $items.Count)</b>", "<span dir='auto'>$(Enc $lt)</span>", $pill)
    $catStats += [pscustomobject]@{ Key=$cat; Title=$title; Crit=$crit; Warn=$warn; Total=$items.Count; Alerts=($crit + $warn); LastCrit=(Pick (($items | Where-Object Severity -eq 'Critical' | Select-Object -First 1).Title)) }
    if ($mode -eq 'PerCategory' -and -not $NoMail) {
        if (Send-LogBokMail -Subject ("{0} — {1}:{2} {3}:{4}" -f $title,(L 'بحرانی' 'critical'),$crit,(L 'هشدار' 'warning'),$warn) -Body $html -Html -Attachments @($file) -Config $cfg) { $sentCount++ }
    }
}

# --- the daily summary ---
$c = @($findings | Where-Object Severity -eq 'Critical').Count; $w = @($findings | Where-Object Severity -eq 'Warning').Count; $tot = @($findings).Count
$alerts = $c + $w
$ok = ($c -eq 0 -and -not $incomplete)
$sumTxt = if ($tot -eq 0) { L 'در این بازه هیچ موردی ثبت نشد.' 'No findings were recorded in this period.' }
    else {
        $x1 = L "در این بازه لاگ‌بوک $(Num $alerts) هشدار امنیتی ثبت کرد که $(Num $c) مورد آن بحرانی است." "In this reporting period, LogBok detected $(Num $alerts) security alert(s), including $(Num $c) critical."
        $x2 = if ($c) { L 'موارد بحرانی باید امروز بررسی شوند.' 'The critical items need attention today.' } else { L 'مورد بحرانی وجود ندارد.' 'There are no critical incidents.' }
        "$x1<br>$x2" }
if ($incomplete) { $sumTxt += '<br><b>' + (L 'این گزارش کامل نیست: حجم رویدادها زیاد بود و بخشی از آن‌ها بررسی نشد.' 'This report is incomplete: there were too many events and some were not checked.') + '</b>' }
$body = New-LBThemeSummary -En:$isEn -Ok:$ok -Title (L 'خلاصه مدیریتی' 'Executive Summary') -Text $sumTxt -StatusLabel (L 'وضعیت امنیتی' 'Security Status') -Status $(if ($ok) { L 'عادی' 'Normal' } else { L 'نیازمند توجه' 'Attention' })
$body += New-LBThemeGap
$body += New-LBThemeKpis -En:$isEn -Items @(
    @{ kind='crit'; v=(Num $c); l=(L 'بحرانی' 'Critical'); d=(Delta $c $prev.crit); s=$(if ($c) { L 'نیازمند رسیدگی' 'Requires Attention' }) },
    @{ kind='warn'; v=(Num $w); l=(L 'هشدار' 'Warnings'); d=(Delta $w $prev.warn) },
    @{ kind='info'; v=(Num $tot); l=(L 'کل رویدادها' 'Total Events'); d=(Delta $tot $prev.total) },
    @{ kind='ok'; v=$(if ($null -ne $prot) { $prot.ToString($inv) + '%' } else { '—' }); l=(L 'سیستم‌های در پوشش' 'System Protected'); d=(Delta $prot $prev.prot -Points) })
$body += New-LBThemeGap

# distribution (warnings + critical by category)
$al = if ($isEn) { 'left' } else { 'right' }; $op = if ($isEn) { 'right' } else { 'left' }
$top = @($catStats | Where-Object Alerts -gt 0 | Sort-Object Alerts -Descending)
$cols = @('#1E73E8', '#F09A2A', '#13B5B8', '#9AA5B5'); $parts = @($top | Select-Object -First 3 | ForEach-Object { [pscustomobject]@{ n=$_.Title; v=$_.Alerts } })
if ($top.Count -gt 3) { $parts += [pscustomobject]@{ n=(L 'سایر' 'Others'); v=(($top | Select-Object -Skip 3 | Measure-Object Alerts -Sum).Sum) } }
$legend = ''; $n = 0
foreach ($p in $parts) { $legend += "<tr><td valign='middle' style='padding:10px 0;padding-$($op):12px;line-height:13px;font-size:13px'><span style='display:block;width:13px;height:13px;border-radius:7px;background:$($cols[$n]);font-size:1px'>&nbsp;</span></td><td style='font:500 13px/18px Vazirmatn,Segoe UI,Tahoma,sans-serif;padding-$($op):10px'>$(Enc $p.n)</td><td align='$op' style='font:700 13px/18px Vazirmatn,Segoe UI,Tahoma,sans-serif'><span dir='ltr'>$((100.0 * $p.v / [math]::Max(1, $alerts)).ToString('0.0', $inv))%</span></td></tr>"; $n++ }
if (-not $legend) { $legend = "<tr><td style='color:#6B7690'>$(L 'هشداری ثبت نشد' 'No alerts')</td></tr>" }
$hasDonut = Set-LBThemeDonut -Values ([double[]]@(if ($parts.Count) { $parts | ForEach-Object { $_.v } } else { 0 })) -Colors @($cols | Select-Object -First ([math]::Max(1, $parts.Count))) -Total $alerts
$donut = if ($hasDonut) { Get-LBThemeImg 'ch_donut' 150 150 } else { "<b style='font-size:34px'>$(Num $alerts)</b>" }
$dist = "<table role='presentation' width='100%' cellpadding='0' cellspacing='0' border='0' height='206'><tr><td align='center' width='160' style='padding-$($op):16px'>$donut<div style='font:700 13px/22px Vazirmatn,Segoe UI,Tahoma,sans-serif;color:#7A4A08'>$(L 'هشدارها' 'Alerts')</div></td><td><table role='presentation' width='100%' cellpadding='0' cellspacing='0' border='0'>$legend</table></td></tr></table>"

# trend: 24 equal slots over the period
$bins = New-Object 'double[]' 24; $slot = $Hours * 60.0 / 24
foreach ($f in $findings) { if ($f.Time -is [datetime]) { $b1 = [int][math]::Floor(($f.Time - $start).TotalMinutes / $slot); if ($b1 -ge 0 -and $b1 -lt 24) { $bins[$b1]++ } } }
$mx = ($bins | Measure-Object -Maximum).Maximum
$step = 1; foreach ($q in 1, 2, 5, 10, 20, 50, 100, 200, 500, 1000, 2000, 5000, 10000, 20000, 50000, 100000) { $step = $q; if ($q * 3 -ge $mx) { break } }
$tl = 0..4 | ForEach-Object { $start.AddHours($Hours * $_ / 4.0).ToString($(if ($Hours -le 24) { 'HH:mm' } else { 'MM-dd' }), $inv) }
$hasTrend = Set-LBThemeTrend -Values $bins -Max ($step * 3) -Peak $(if ($mx -gt 0) { [string][int]$mx } else { '' })
$ft = 'font:500 12px/16px Vazirmatn,Segoe UI,Tahoma,sans-serif;color:#14213D'
$trend = if ($hasTrend) {
    # the plot height (158 of 180) carries 3 steps; the labels are placed on the grid lines
    "<table role='presentation' dir='ltr' width='100%' cellpadding='0' cellspacing='0' border='0'><tr><td width='38' valign='top' align='right' style='padding-right:8px'><div style='height:14px;font-size:1px'>&nbsp;</div>" + (((3, 2, 1) | ForEach-Object { "<div style='height:52px;$ft'>$(Num ($step * $_))</div>" }) -join '') + "<div style='height:6px;$ft'>0</div></td><td valign='top'>$(Get-LBThemeImg 'ch_trend' 480 180 'width:100%;height:180px')</td></tr><tr><td></td><td><table role='presentation' width='100%' cellpadding='0' cellspacing='0' border='0' style='table-layout:fixed;margin-top:6px'><tr>" + ((0..4 | ForEach-Object { "<td width='$(if ($_ -in 0, 4) { '12.5' } else { '25' })%' align='$(if ($_ -eq 0) { 'left' } elseif ($_ -eq 4) { 'right' } else { 'center' })' style='$ft'>$($tl[$_])</td>" }) -join '') + "</tr></table></td></tr></table>"
} else { "<div style='padding:30px;color:#6B7690'>$(L 'نمودار ساخته نشد' 'Chart not available')</div>" }
$dotL = "<span style='display:inline-block;width:12px;height:12px;border-radius:6px;background:#1E73E8;font-size:1px;vertical-align:middle'>&nbsp;</span> <span style='color:#14213D'>$(L 'کل رویدادها' 'Total Events')</span>"
$g1 = if ($isEn) { 'padding-right:6px' } else { 'padding-left:6px' }; $g2 = if ($isEn) { 'padding-left:6px' } else { 'padding-right:6px' }
$body += "<table role='presentation' width='100%' cellpadding='0' cellspacing='0' border='0'><tr><td width='42%' valign='top' style='$g1'>$(New-LBThemeCard -En:$isEn -Icon 'chart' -Title (L 'توزیع رویدادها' 'Event Distribution') -Body $dist)</td><td width='58%' valign='top' style='$g2'>$(New-LBThemeCard -En:$isEn -Icon 'chart' -Title (L 'روند امنیتی' 'Security Trend') -Sub (L "($Hours ساعت اخیر)" "(Last $Hours Hours)") -Side $dotL -Body $trend)</td></tr></table>"
$body += New-LBThemeGap

# table by category
$side = ''
if ($cfg.Web -and $cfg.Web.Enabled -ne $false) { $port = if ($cfg.Web.Port) { [int]$cfg.Web.Port } else { 8686 }; $side = "<a href='http://$($env:COMPUTERNAME):$port/#/events' style='color:#1E73E8;text-decoration:none'>$(L 'مشاهده گزارش کامل' 'View full report') $(if ($isEn) { '&#8594;' } else { '&#8592;' })</a>" }
$body += New-LBThemeCard -En:$isEn -Icon 'list' -Title (L 'رویدادها به تفکیک دسته' 'Detailed Events by Category') -Side $side -Pad '12px 14px 12px' -Body (New-LBThemeTable -En:$isEn -Head @((L 'دسته' 'Category'), (L 'بحرانی' 'Critical'), (L 'هشدار' 'Warning'), (L 'کل' 'Total'), (L 'آخرین رویداد' 'Latest Event'), (L 'وضعیت' 'Status')) -Align @('', 'center', 'center', 'center', '', 'center') -Rows $catRows -Empty (L 'در این بازه موردی ثبت نشد' 'No findings in this period'))
$body += New-LBThemeGap

# insights + what to do first
$ins = @()
if ($c) { $cn = (@($catStats | Where-Object Crit -gt 0 | ForEach-Object { $_.Title }) | Select-Object -First 3) -join (L '، ' ', '); $ins += , @('warnb', (L "$(Num $c) مورد بحرانی ثبت شد ($cn)." "$(Num $c) critical incident(s) detected ($cn).")) } else { $ins += , @('tick', (L 'مورد بحرانی ثبت نشد.' 'No critical incidents.')) }
if ($top.Count) { $pc = [int][math]::Round(100.0 * $top[0].Alerts / [math]::Max(1, $alerts)); $ins += , @('tick', (L "بیشترین هشدارها مربوط به «$($top[0].Title)» است ($pc٪ از کل)." "$($top[0].Title) is the main source of alerts ($pc% of total).")) }
$bh = @($findings | Where-Object { $_.Machine -and $_.Severity -ne 'Info' } | Group-Object Machine | Sort-Object Count -Descending) | Select-Object -First 1
if ($bh) { $ins += , @('tick', (L "پرهشدارترین سیستم: $($bh.Name) با $(Num $bh.Count) هشدار." "Most alerts from one computer: $($bh.Name) ($(Num $bh.Count)).")) }
if ($null -ne $prot) { $ins += , @($(if ($prot -ge 90) { 'tick' } else { 'warnb' }), (L "$($prot.ToString($inv))٪ از سیستم‌ها در دسترس و زیر پایش هستند." "$($prot.ToString($inv))% of the computers are reachable and monitored.")) }
$insH = ($ins | ForEach-Object { "<tr><td valign='top' style='padding:7px 0;padding-$($op):12px'>$(Get-LBThemeImg $_[0])</td><td style='padding:7px 0;font:500 14px/22px Vazirmatn,Segoe UI,Tahoma,sans-serif'>$(Enc $_[1])</td></tr>" }) -join ''
$foc = @()
foreach ($s in @($catStats | Where-Object Crit -gt 0 | Sort-Object Crit -Descending)) { $foc += (L "بررسی مورد بحرانی: $($s.LastCrit)" "Investigate the critical item: $($s.LastCrit)") }
foreach ($s in @($top | Where-Object Warn -gt 0 | Sort-Object Warn -Descending)) { $foc += (L "بازبینی $(Num $s.Warn) هشدار «$($s.Title)»" "Review $(Num $s.Warn) warning(s): $($s.Title)") }
if (-not $foc.Count) { $foc = @((L 'اقدام فوری لازم نیست.' 'No action is needed.')) }
$fi = 0; $focH = (@($foc | Select-Object -First 3) | ForEach-Object { $fi++; "<tr><td valign='top' style='padding:8px 0;padding-$($op):16px'>$(Get-LBThemeImg "n$fi")</td><td style='padding:8px 0;font:500 14px/24px Vazirmatn,Segoe UI,Tahoma,sans-serif'>$(Enc $_)</td></tr>" }) -join ''
$body += "<table role='presentation' width='100%' cellpadding='0' cellspacing='0' border='0'><tr><td width='42%' valign='top' style='$g1'>$(New-LBThemeCard -En:$isEn -Icon 'bulb' -Title (L 'نکات کلیدی' 'Key Insights') -Body "<table role='presentation' height='176' cellpadding='0' cellspacing='0' border='0'>$insH</table>")</td><td width='58%' valign='top' style='$g2'>$(New-LBThemeCard -En:$isEn -Icon 'target' -Title (L 'اولویت‌های مدیریت' 'Management Focus') -Body "<table role='presentation' height='176' cellpadding='0' cellspacing='0' border='0'>$focH</table>")</td></tr></table>"

$sum = New-LBThemePage -En:$isEn -Title @((L 'گزارش روزانه ' 'Daily '), (L 'امنیت' 'Security Report')) -Subtitle (L 'دید لحظه‌ای تهدیدها. امنیت پیشگیرانه.' 'Real-time threat visibility. Proactive security.') -Meta $meta -Body $body
if ($mode -ne 'PerCategory') {
    $sumFile = Join-Path $cfg.Paths.Reports ("Summary_{0}.html" -f $stamp)
    ConvertTo-LBThemeFile -Html $sum -Root $root | Set-Content -Path $sumFile -Encoding UTF8
    if (-not $NoMail) {
        $att = @(@($sumFile) + $files | Select-Object -First 25)
        if (Send-LogBokMail -Subject ("{0} — {1}:{2} {3}:{4}" -f (L 'گزارش روزانه' 'Daily report'),(L 'بحرانی' 'critical'),$c,(L 'هشدار' 'warning'),$w) -Body $sum -Html -Attachments $att -Config $cfg) { $sentCount++ }
    }
}
try { $hist = @($hist) + [pscustomobject]@{ t=$runAt.ToString('o', $inv); hours=$Hours; crit=$c; warn=$w; total=$tot; prot=$prot }; [IO.File]::WriteAllText($histFile, (ConvertTo-Json -InputObject @($hist | Select-Object -Last 60) -Depth 3), (New-Object Text.UTF8Encoding($true))) } catch { }

# پاک‌سازی گزارش‌های قدیمی
$keep = if ($cfg.ReportRetentionDays) { [int]$cfg.ReportRetentionDays } else { 90 }
Get-ChildItem -Path $cfg.Paths.Reports -Filter '*.html' -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -ne 'dashboard.html' -and $_.LastWriteTime -lt (Get-Date).AddDays(-$keep) } |
    Remove-Item -Force -ErrorAction SilentlyContinue

Write-LogBokLog -Message "گزارش‌گیری تمام شد؛ $($files.Count) گزارش، $sentCount ایمیل | report finished; $($files.Count) report(s), $sentCount mail(s)" -Config $cfg
