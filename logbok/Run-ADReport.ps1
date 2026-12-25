# ==========================================================================
#  Run-ADReport.ps1 - ساخت گزارشِ وضعیتِ اکتیودایرکتوری (HTML) و ایمیل
#  روی سرور/DC با RSAT اجرا شود. مثال:  .\Run-ADReport.ps1 -StaleDays 90
# ==========================================================================
param([int]$StaleDays=90,[switch]$NoMail)
$ErrorActionPreference='Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Import-Module (Join-Path $root 'LogBok.Core.psm1')      -Force
Import-Module (Join-Path $root 'LogBok.ADReports.psm1') -Force
Add-Type -AssemblyName System.Web -ErrorAction SilentlyContinue
function Enc($s){ if($null -eq $s){return ''}; return [System.Net.WebUtility]::HtmlEncode([string]$s) }

$cfg = Get-LogBokConfig
$isEn = ([string]$cfg.Language -eq 'en')
function L($fa, $en) { if ($isEn) { $en } else { $fa } }
$brand = if ($cfg.Brand) { $cfg.Brand } else { @{ NameEn='LogBok'; Brass='#C9A24B'; Mint='#4FD1B5'; InkTeal='#0E2529' } }
$ink = if ($brand.InkTeal) { $brand.InkTeal } else { '#0E2529' }

if (-not (Test-LBADModule)) {
    Write-Host (L "ماژول ActiveDirectory در دسترس نیست. این گزارش باید روی DC یا سیستمی با RSAT اجرا شود." "The ActiveDirectory module is not available. Run this report on a DC or a computer with RSAT.") -ForegroundColor Yellow
    return
}

$stale = @(Get-LBStaleAccounts -Days $StaleDays)
$dislk = @(Get-LBDisabledLocked)
if (-not $isEn) { foreach ($x in $dislk) { if ($x) { $x.State = $(switch ([string]$x.State) { 'Disabled' { 'غیرفعال' } 'LockedOut' { 'قفل‌شده' } default { [string]$x.State } }) } } }
$pwRep = @(Get-LBPasswordReport)
$priv  = @(Get-LBPrivilegedMembers)
$neverExp = @($pwRep | Where-Object { $_.PasswordNeverExpires })

function Tbl($rows,$cols){ $h='<tr>'; foreach($c in $cols){$h+="<th>$($c.h)</th>"}; $h+='</tr>'; foreach($r in $rows){ $h+='<tr>'; foreach($c in $cols){ $h+="<td>$(Enc ($r.($c.p)))</td>" }; $h+='</tr>' }; if(-not $rows){ $h+="<tr><td colspan='$($cols.Count)' style='text-align:center;color:#889'>—</td></tr>" }; return $h }

$sStale = Tbl ($stale|Select-Object -First 200) @(@{h=(L 'کاربر' 'User');p='SamAccountName'},@{h=(L 'نام' 'Name');p='Name'},@{h=(L 'آخرین ورود' 'Last logon');p='LastLogonDate'})
$sDis   = Tbl ($dislk|Select-Object -First 200) @(@{h=(L 'کاربر' 'User');p='SamAccountName'},@{h=(L 'نام' 'Name');p='Name'},@{h=(L 'وضعیت' 'State');p='State'})
$sNever = Tbl ($neverExp|Select-Object -First 200) @(@{h=(L 'کاربر' 'User');p='SamAccountName'},@{h=(L 'نام' 'Name');p='Name'},@{h=(L 'آخرین تغییر رمز' 'Password last set');p='PasswordLastSet'})
$sPriv  = Tbl ($priv) @(@{h=(L 'گروه' 'Group');p='Group'},@{h=(L 'عضو' 'Member');p='Member'},@{h=(L 'نام' 'Name');p='Name'},@{h=(L 'نوع' 'Type');p='Class'})

Import-Module (Join-Path $root 'LogBok.ReportTheme.psm1') -Force -DisableNameChecking
$nowT = (Get-Date).ToString('yyyy-MM-dd HH:mm',[Globalization.CultureInfo]::InvariantCulture)
# rows of Tbl() are plain <tr>; give them the theme's cell style
function Themed($h) { "<table width='100%' cellpadding='0' cellspacing='0' border='0' style='margin-top:8px'>" + ($h -replace '<th>', "<th style='background:#EDF2FA;padding:8px 10px;text-align:$(if ($isEn) { 'left' } else { 'right' });font:700 13px/20px Vazirmatn,Segoe UI,Tahoma,sans-serif;color:#14213D'>" -replace '<td>', "<td style='padding:6px 10px;text-align:$(if ($isEn) { 'left' } else { 'right' });border-bottom:1px solid #E3E9F2;font:500 12px/18px Vazirmatn,Segoe UI,Tahoma,sans-serif;color:#1F2B46'>") + '</table>' }
$body = (New-LBThemeKpis -En:$isEn -Items @(@{kind='warn';v=$stale.Count;l=(L 'حساب راکد' 'Stale accounts');d='&nbsp;'},@{kind='info';v=$dislk.Count;l=(L 'غیرفعال یا قفل' 'Disabled or locked');d='&nbsp;'},@{kind='crit';v=$neverExp.Count;l=(L 'رمز بی‌انقضا' 'Password never expires');d='&nbsp;'},@{kind='ok';v=$priv.Count;l=(L 'عضو گروه ممتاز' 'Privileged members');d='&nbsp;'}))
foreach ($p in @(@((L "حساب‌های راکد (بیش از $StaleDays روز بدون ورود)" "Stale accounts (no logon for more than $StaleDays days)"),$sStale),@((L 'حساب‌های غیرفعال و قفل‌شده' 'Disabled and locked accounts'),$sDis),@((L 'رمزهای بی‌انقضا (ریسک امنیتی)' 'Passwords that never expire (security risk)'),$sNever),@((L 'اعضای گروه‌های ممتاز' 'Members of privileged groups'),$sPriv))) { $body += (New-LBThemeGap) + (New-LBThemeCard -En:$isEn -Icon 'c_user' -Title $p[0] -Body (Themed $p[1])) }
$html = New-LBThemePage -En:$isEn -Title @((L 'گزارش وضعیت ' 'Active Directory '),(L 'اکتیودایرکتوری' 'State Report')) -Subtitle (L "آستانه راکد: $StaleDays روز" "Stale after $StaleDays days") -Meta @(@{icon='cal';v=$nowT;l=(L 'تاریخ' 'Date')},@{icon='srv';v=[string]$env:COMPUTERNAME;l=(L 'سرور گزارش' 'Report server')}) -Body $body
if (-not (Test-Path $cfg.Paths.Reports)) { New-Item -ItemType Directory -Path $cfg.Paths.Reports -Force | Out-Null }
$out = Join-Path $cfg.Paths.Reports ("AD-State_{0}.html" -f (Get-Date).ToString('yyyy-MM-dd_HH-mm',[Globalization.CultureInfo]::InvariantCulture))
ConvertTo-LBThemeFile -Html $html -Root $root | Set-Content -Path $out -Encoding UTF8
Write-Host "$(L 'گزارش وضعیت اکتیودایرکتوری ساخته شد' 'AD state report'): $out" -ForegroundColor Green
if (-not $NoMail) { try { Send-LogBokMail -Subject (L "گزارش وضعیت اکتیودایرکتوری: راکد $($stale.Count)، رمز بی‌انقضا $($neverExp.Count)" "Active Directory state report: stale $($stale.Count), password never expires $($neverExp.Count)") -Body $html -Html -Attachments @($out) -Config $cfg | Out-Null } catch {} }
