# ==========================================================================
#  Search-Logs.ps1 - جست‌وجو در انبارِ لاگ و خروجیِ HTML
#  نتیجهٔ جست‌وجو را هم در کنسول نشان می‌دهد و هم یک صفحهٔ HTML می‌سازد و باز می‌کند.
#  مثال:
#   .\Search-Logs.ps1 -Text "administrator" -Days 7
#   .\Search-Logs.ps1 -EventId 4625 -Computer DC01 -Days 3 -Max 1000
# ==========================================================================
param(
    [int]$Days=1,[datetime]$From,[datetime]$To,
    [string]$Computer,[string]$User,[string]$EventId,[string]$Text,
    [string]$Query,   # جست‌وجوی پیشرفته: 'admin AND (fail* OR denied) NOT 10.0.0.5'
    [int]$Max=500,[switch]$NoOpen
)
$ErrorActionPreference='Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Import-Module (Join-Path $root 'LogBok.Core.psm1')    -Force
Import-Module (Join-Path $root 'LogBok.Archive.psm1') -Force
Add-Type -AssemblyName System.Web -ErrorAction SilentlyContinue
function Enc($s){ if($null -eq $s){return ''}; return [System.Net.WebUtility]::HtmlEncode([string]$s) }

$cfg = Get-LogBokConfig
$isEn = ([string]$cfg.Language -eq 'en')
function L($fa, $en) { if ($isEn) { $en } else { $fa } }
if (-not $From) { $From = (Get-Date).AddDays(-$Days) }
if (-not $To)   { $To   = (Get-Date) }

if ($Query) {
    $res = @(Search-LBArchiveQuery -Config $cfg -From $From -To $To -Query $Query -Max $Max)
} else {
    $p = @{ Config=$cfg; From=$From; To=$To; Max=$Max }
    if ($Computer){$p.Computer=$Computer}; if($User){$p.User=$User}; if($EventId){$p.EventId=$EventId}; if($Text){$p.Text=$Text}
    $res = @(Search-LBArchive @p)
}

Write-Host ((L "{0} رکورد پیدا شد" "{0} record(s) found") -f $res.Count) -ForegroundColor Green
$res | Select-Object -First 25 t,host,id,user,ip,msg | Format-Table -Auto | Out-Host

$rows=''
foreach($r in $res){ $rows += "<tr><td class='mut' style='white-space:nowrap'>$(Enc $r.t)</td><td>$(Enc $r.host)</td><td class='mut'>$(Enc $r.log)</td><td>$($r.id)</td><td>$(Enc $r.user)</td><td>$(Enc $r.ip)</td><td>$(Enc $r.msg)</td></tr>" }
$brass='#C9A24B'
$html=@"
<!DOCTYPE html><html dir="$(L 'rtl' 'ltr')" lang="$(L 'fa' 'en')"><head><meta charset="utf-8"><title>$(L 'لاگ‌بوک: جست‌وجوی لاگ' 'LogBok log search')</title>
<style>
 body{font-family:Vazirmatn,'Segoe UI',Tahoma,sans-serif;direction:$(L 'rtl' 'ltr');background:#0E2529;color:#EAF0EE;margin:0;padding:20px}
 h1{font-size:17px;font-weight:600;border-bottom:1px solid #27484E;padding-bottom:10px}
 .q{color:#9FB3B0;font-size:12px;margin-bottom:12px}
 table{width:100%;border-collapse:collapse;font-size:12px}
 th,td{text-align:$(L 'right' 'left');padding:6px 8px;border-bottom:1px solid #1E3A3F;vertical-align:top}
 th{color:#9FB3B0;font-weight:500} td:last-child{max-width:460px;white-space:pre-wrap;word-break:break-word}
 .mut{color:#9FB3B0}
</style></head><body>
<h1>$(L "نتیجه جست‌وجوی لاگ ($($res.Count) رکورد)" "Log search result ($($res.Count) records)")</h1>
<div class="q">$(L 'بازه' 'Range'): $($From.ToString('yyyy-MM-dd HH:mm')) $(L 'تا' 'to') $($To.ToString('yyyy-MM-dd HH:mm')) · $(L 'فیلترها: سیستم' 'Filters: computer')=$(Enc $Computer) $(L 'کاربر' 'user')=$(Enc $User) $(L 'شناسه رویداد' 'EventID')=$EventId $(L 'متن' 'text')=$(Enc $Text)</div>
<table><thead><tr><th>$(L 'زمان' 'Time')</th><th>$(L 'سیستم' 'Computer')</th><th>$(L 'لاگ' 'Log')</th><th>$(L 'شناسه' 'ID')</th><th>$(L 'کاربر' 'User')</th><th>IP</th><th>$(L 'پیام' 'Message')</th></tr></thead><tbody>$rows</tbody></table>
</body></html>
"@
if (-not (Test-Path $cfg.Paths.Reports)) { New-Item -ItemType Directory -Path $cfg.Paths.Reports -Force | Out-Null }
$out = Join-Path $cfg.Paths.Reports ("Search_{0}.html" -f (Get-Date).ToString('yyyy-MM-dd_HH-mm-ss',[Globalization.CultureInfo]::InvariantCulture))
$html | Set-Content -Path $out -Encoding UTF8
Write-Host "$(L 'خروجی' 'HTML output'): $out" -ForegroundColor Cyan
if (-not $NoOpen) { try { Start-Process $out } catch {} }
