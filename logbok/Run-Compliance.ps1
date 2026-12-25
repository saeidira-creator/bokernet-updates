# ==========================================================================
#  Run-Compliance.ps1 - گزارشِ انطباق (Compliance report)
#  یافته‌های بازهٔ موردنظر را به کنترل‌های یک چارچوب نگاشت می‌کند و یک گزارشِ
#  HTMLِ دوزبانه با وضعیتِ هر کنترل (یافته دارد؟ چند مورد؟) می‌سازد و ایمیل می‌کند.
#  مثال:  .\Run-Compliance.ps1 -Framework ISO27001 -Days 30
# ==========================================================================
param([ValidateSet('ISO27001','PCI-DSS','HIPAA','GDPR','SOX','Local')][string]$Framework='Local',[int]$Days=30,[switch]$NoMail,
      [switch]$Scheduled)   # -Scheduled: همهٔ چارچوب‌های Schedule.ComplianceFrameworks (توسط جابِ هفتگی)
$ErrorActionPreference='Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Import-Module (Join-Path $root 'LogBok.Core.psm1')      -Force
Import-Module (Join-Path $root 'LogBok.Detectors.psm1') -Force
Import-Module (Join-Path $root 'LogBok.License.psm1')   -Force
Add-Type -AssemblyName System.Web -ErrorAction SilentlyContinue
function Enc($s){ if($null -eq $s){return ''}; return [System.Net.WebUtility]::HtmlEncode([string]$s) }

$cfg = Get-LogBokConfig
$isEn = ([string]$cfg.Language -eq 'en')
function L($fa, $en) { if ($isEn) { $en } else { $fa } }
Import-Module (Join-Path $root 'LogBok.Lang.psm1') -Force -DisableNameChecking
function One($s) { ConvertTo-LBOneLang ([string]$s) $(if ($isEn) { 'en' } else { 'fa' }) }
$lic = Test-LogBokLicense -Config $cfg
if (-not $lic.Valid) { Write-Host "License invalid ($($lic.Reason)) — aborted." -ForegroundColor Red; return }

# اجرای زمان‌بندی‌شده: هر چارچوبِ config یک گزارش (فراخوانیِ بازگشتیِ همین اسکریپت)
if ($Scheduled) {
    $fws = @('Local'); $d = 7
    if ($cfg.Schedule) {
        if ($cfg.Schedule.ComplianceFrameworks) { $fws = @($cfg.Schedule.ComplianceFrameworks) }
        if ($cfg.Schedule.ComplianceDays) { $d = [int]$cfg.Schedule.ComplianceDays }
    }
    foreach ($fw in $fws) {
        try { & $MyInvocation.MyCommand.Path -Framework $fw -Days $d -NoMail:$NoMail }
        catch { Write-LogBokLog -Message "Compliance $fw : $($_.Exception.Message)" -Level ERROR -Config $cfg }
    }
    return
}

# نامِ دستهٔ یافته ← کلیدِ Enabled در config (برخی هم‌نام نیستند)
$catSwitch = @{ ActiveDirectory='ActiveDir'; Vulnerability='Scan'; FileSuspicion='FileScan'; ServiceHealth='Scan'
                Anomaly='Behavior'; Watchlist='Tracking'; AdminAction='Tracking'; AppChange='Tracking' }
function Test-CatActive($c){
    $k = if ($catSwitch.ContainsKey($c)) { $catSwitch[$c] } else { $c }
    if ($cfg.Enabled.ContainsKey($k)) { return ($cfg.Enabled[$k] -ne $false) }
    return $true
}

$tplFile = Join-Path $root 'compliance-templates.psd1'
if (-not (Test-Path $tplFile)) { throw "Compliance template not found: compliance-templates.psd1" }
$tpls = Import-PowerShellDataFile -Path $tplFile
if (-not $tpls.ContainsKey($Framework)) { throw "Unknown framework: $Framework" }
$tpl = $tpls[$Framework]

$start = (Get-Date).AddDays(-$Days)
$findings = @()
# the same period is checked once for all frameworks, within a 30-minute budget (Windows stops the job after one hour)
if (-not $global:LBDeadline) { $global:LBDeadline = (Get-Date).AddMinutes(30); $global:LBDeadlineHit = $false }
if ($global:LBCompCache -and $global:LBCompCache.Days -eq $Days) { $findings = @($global:LBCompCache.Items) }
else {
try { $findings = @(Invoke-LogBokDetectors -Config $cfg -Start $start) } catch { Write-LogBokLog -Message "خطا در آشکارسازها | detectors failed: $($_.Exception.Message)" -Level WARN -Config $cfg }
if ($cfg.Enabled.Behavior -ne $false -and (Get-Date) -lt $global:LBDeadline) { try { Import-Module (Join-Path $root 'LogBok.Behavior.psm1') -Force; $findings += Get-LogBokAnomalies -Config $cfg -Start $start } catch {} }
$global:LBCompCache = @{ Days = $Days; Items = @($findings) }
}

$brand = if ($cfg.Brand) { $cfg.Brand } else { @{ NameEn='LogBok'; Brass='#C9A24B'; Mint='#4FD1B5'; InkTeal='#0E2529' } }
$ink = if ($brand.InkTeal) { $brand.InkTeal } else { '#0E2529' }
$rows=''; $covered=0
foreach ($ctl in $tpl.Controls) {
    $items = @($findings | Where-Object { $_.Category -in $ctl.cats })
    $crit  = @($items | Where-Object Severity -eq 'Critical').Count
    $n = $items.Count
    # «پوشش»: کنترلی که سازوکارِ پایشش فعال است «تحت‌پوشش» است؛ یافته‌ها شواهدِ آن.
    $active = $true
    foreach($c in $ctl.cats){ if(-not (Test-CatActive $c)){ $active=$false } }
    if ($active) { $covered++ }
    $state = if (-not $active) { @{t=(L 'پایش غیرفعال' 'Monitoring off');c='#D64550'} }
             elseif ($crit -gt 0) { @{t=(L "$crit یافته بحرانی" "$crit critical finding(s)");c='#B7791F'} }
             elseif ($n -gt 0) { @{t=(L "$n یافته" "$n finding(s)");c='#B7791F'} }
             else { @{t=(L 'بدون یافته (پایش فعال)' 'No findings (monitoring on)');c='#0E8F79'} }
    $rows += "<tr><td class='id'>$(Enc $ctl.id)</td><td>$(Enc (One $ctl.name))</td><td class='mut'>$(Enc ((@($ctl.cats) | ForEach-Object { Get-LBCategoryTitle -Category $_ -Config $cfg }) -join (L '، ' ', ')))</td><td style='color:$($state.c);white-space:nowrap'>$($state.t)</td></tr>"
}
$pct = [int]($covered*100/[Math]::Max(1,$tpl.Controls.Count))

Import-Module (Join-Path $root 'LogBok.ReportTheme.psm1') -Force -DisableNameChecking
$nowT = (Get-Date).ToString('yyyy-MM-dd HH:mm',[Globalization.CultureInfo]::InvariantCulture)
$rowsT = $rows -replace "<td class='id'>","<td style='font-weight:700;white-space:nowrap'>" -replace "<td class='mut'>","<td style='color:#6B7690'>" -replace '<td>',"<td style=''>" -replace "<td style='","<td style='padding:7px 10px;text-align:$(if ($isEn) { 'left' } else { 'right' });border-bottom:1px solid #E3E9F2;font-size:13px;line-height:20px;"
$tb = "<table width='100%' cellpadding='0' cellspacing='0' border='0' style='margin-top:8px;font-family:Vazirmatn,Segoe UI,Tahoma,sans-serif;color:#1F2B46'><tr>" + (((L 'کنترل' 'Control'),(L 'شرح' 'Description'),(L 'دسته‌های پایش' 'Monitored categories'),(L 'وضعیت' 'Status') | ForEach-Object { "<th style='background:#EDF2FA;padding:8px 10px;text-align:$(if ($isEn) { 'left' } else { 'right' });font-size:13px;color:#14213D'>$_</th>" }) -join '') + "</tr>$rowsT</table><p style='color:#6B7690;font-size:12px'>$(L 'این گزارش شواهد پایش خودکار است و جایگزین ممیزی رسمی نیست.' 'This report is evidence from automatic monitoring; it does not replace a formal audit.')$(if ($global:LBDeadlineHit) { ' ' + (L 'این گزارش کامل نیست: بخشی از رویدادها در زمان مجاز بررسی نشد.' 'This report is incomplete: some events were not checked in the time allowed.') })</p>"
$body = (New-LBThemeKpis -En:$isEn -Items @(@{kind='ok';v="$pct%";l=(L 'پوشش کنترل‌ها' 'Control coverage');d='&nbsp;'},@{kind='info';v=$tpl.Controls.Count;l=(L 'کل کنترل‌ها' 'Controls');d='&nbsp;'},@{kind='warn';v=$covered;l=(L 'تحت پوشش' 'Covered');d='&nbsp;'})) + (New-LBThemeGap) + (New-LBThemeCard -En:$isEn -Icon 'c_doc' -Title (L 'کنترل‌ها' 'Controls') -Body $tb)
$html = New-LBThemePage -En:$isEn -Title @((L 'گزارش ' 'Compliance '),(L 'انطباق' 'Report')) -Subtitle (One $tpl.Title) -Meta @(@{icon='cal';v=$nowT;l=(L "بازه $Days روز اخیر" "Last $Days days")},@{icon='srv';v=[string]$env:COMPUTERNAME;l=(L 'سرور گزارش' 'Report server')}) -Body $body
if (-not (Test-Path $cfg.Paths.Reports)) { New-Item -ItemType Directory -Path $cfg.Paths.Reports -Force | Out-Null }
$out = Join-Path $cfg.Paths.Reports ("Compliance_{0}_{1}.html" -f $Framework,(Get-Date).ToString('yyyy-MM-dd_HH-mm',[Globalization.CultureInfo]::InvariantCulture))
ConvertTo-LBThemeFile -Html $html -Root $root | Set-Content -Path $out -Encoding UTF8
Write-Host "$(L 'گزارش انطباق ساخته شد' 'Compliance report'): $out" -ForegroundColor Green
if (-not $NoMail) { try { Send-LogBokMail -Subject (L "گزارش انطباق ${Framework}: پوشش $pct%" "$Framework compliance report: $pct% covered") -Body $html -Html -Attachments @($out) -Config $cfg | Out-Null } catch {} }
