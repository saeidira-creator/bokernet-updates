# ==========================================================================
#  LogBok.Approval.psm1 - action log that shows tampering + two-person approval (v2.1.31)
#  Action log : state\audit\yyyy-MM.ndjson. Every line carries the hash of the line before it, so a line that is
#               changed or removed later is visible. (An administrator of this server could still delete the whole file.)
#  Approval   : when it is on, a sensitive action is not carried out but kept as a request in state\approvals.json.
#               ANOTHER console administrator approves it; only then does it run. Emergency actions (block an address,
#               isolate a computer, disable an account, close a session) are never held back.
# ==========================================================================
$script:Inv = [Globalization.CultureInfo]::InvariantCulture
$script:U8 = New-Object Text.UTF8Encoding($false)

function Invoke-LBLocked {
    param([string]$Name, [scriptblock]$Body)
    $m = $null; $got = $false
    try { $m = New-Object Threading.Mutex($false, "Global\LogBok-$Name"); try { $got = $m.WaitOne(10000) } catch [Threading.AbandonedMutexException] { $got = $true } } catch { }
    try { return (& $Body) } finally { if ($got) { try { $m.ReleaseMutex() } catch { } }; if ($m) { $m.Dispose() } }
}
function Get-LBTextHash { param([string]$Text) $h = [Security.Cryptography.SHA256]::Create(); try { return (-join ($h.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text)) | ForEach-Object { $_.ToString('x2') })) } finally { $h.Dispose() } }

# ---------------- action log
function Get-LBAuditDir { param([string]$StateDir) $d = Join-Path $StateDir 'audit'; if (-not (Test-Path -LiteralPath $d)) { [void](New-Item -ItemType Directory -Path $d -Force) }; return $d }
function Add-LBAudit {
    param([string]$StateDir, [string]$User, [string]$Message)
    if (-not $StateDir) { return }
    Invoke-LBLocked 'audit' {
        $dir = Get-LBAuditDir $StateDir; $f = Join-Path $dir ((Get-Date).ToString('yyyy-MM', $script:Inv) + '.ndjson'); $prev = ''
        $last = Join-Path $dir 'last.txt'; if (Test-Path -LiteralPath $last) { $prev = ([IO.File]::ReadAllText($last)).Trim() }
        $t = (Get-Date).ToString('yyyy-MM-ddTHH:mm:ss', $script:Inv); $msg = ($Message -replace '[\r\n]+', ' ')
        $h = Get-LBTextHash "$prev|$t|$User|$msg"
        [IO.File]::AppendAllText($f, ((ConvertTo-Json -Compress -InputObject ([ordered]@{ t = "at $t"; u = $User; m = $msg; p = $prev; h = $h })) + "`n"), $script:U8)
        [IO.File]::WriteAllText($last, $h, $script:U8)
    } | Out-Null
}
function Get-LBAudit {
    param([string]$StateDir, [int]$Max = 300, [string]$Text)
    $out = New-Object System.Collections.Generic.List[object]; $dir = Get-LBAuditDir $StateDir; $tx = $Text.ToLowerInvariant()
    foreach ($f in @(Get-ChildItem -LiteralPath $dir -Filter '*.ndjson' | Sort-Object Name -Descending)) {
        $ln = [IO.File]::ReadAllLines($f.FullName, [Text.Encoding]::UTF8)
        for ($i = $ln.Count - 1; $i -ge 0 -and $out.Count -lt $Max; $i--) {
            if (-not $ln[$i] -or ($tx -and $ln[$i].ToLowerInvariant().IndexOf($tx) -lt 0)) { continue }
            $o = $null; try { $o = $ln[$i] | ConvertFrom-Json } catch { continue }
            $out.Add([ordered]@{ t = (([string]$o.t) -replace '^at ', ''); user = [string]$o.u; text = [string]$o.m })
        }
        if ($out.Count -ge $Max) { break }
    }
    return , $out.ToArray()
}
# returns '' when the chain is whole, otherwise the place of the first break
function Test-LBAuditChain {
    param([string]$StateDir)
    $dir = Get-LBAuditDir $StateDir; $prev = $null
    foreach ($f in @(Get-ChildItem -LiteralPath $dir -Filter '*.ndjson' | Sort-Object Name)) {
        $n = 0
        foreach ($l in [IO.File]::ReadAllLines($f.FullName, [Text.Encoding]::UTF8)) {
            $n++; if (-not $l) { continue }
            $o = $null; try { $o = $l | ConvertFrom-Json } catch { return "$($f.Name):$n" }
            $t = ([string]$o.t) -replace '^at ', ''
            if ($null -ne $prev -and [string]$o.p -ne $prev) { return "$($f.Name):$n" }
            if ((Get-LBTextHash "$($o.p)|$t|$($o.u)|$($o.m)") -ne [string]$o.h) { return "$($f.Name):$n" }
            $prev = [string]$o.h
        }
    }
    $last = Join-Path $dir 'last.txt'
    if ($null -ne $prev -and (Test-Path -LiteralPath $last) -and ([IO.File]::ReadAllText($last)).Trim() -ne $prev) { return 'last line' }
    return ''
}

# ---------------- the log is written in English; this shows it in Persian in the Persian console
$script:AuditFa = @(
    , @('^AD domain connected/saved: (\S*) via (.*)$', 'دامنه $1 از طریق $2 وصل و ذخیره شد')
    , @('^AD domain removed: (.*)$', 'دامنه $1 حذف شد')
    , @('^admin note saved \(event\)$', 'یادداشت برای یک رویداد ذخیره شد')
    , @('^admin note saved \(type\)$', 'یادداشت برای یک نوع رویداد ذخیره شد')
    , @('^admin note saved.*$', 'یادداشت ذخیره شد')
    , @('^agent GPO removed for policy (.*)$', 'سیاست نصب $1 از دامنه حذف شد')
    , @('^agent backup settings saved.*$', 'تنظیمات پشتیبان ایجنت‌ها ذخیره شد')
    , @('^agent backup exported \((\d+) agents, (\d+) credentials\)$', 'پشتیبان $1 ایجنت و $2 اعتبارنامه گرفته شد')
    , @('^agent backup restored from (.*?): (\d+) agents.*$', 'اطلاعات $2 ایجنت از پشتیبان $1 بازگردانده شد')
    , @('^agent batch install started for (\d+) computers$', 'نصب گروهی ایجنت روی $1 سیستم شروع شد')
    , @('^agent collector set to ''(.*?)''.*$', 'نشانی سرور ایجنت‌ها تنظیم شد: $1')
    , @('^agent deployment policy deleted: (.*)$', 'سیاست نصب $1 حذف شد')
    , @('^agent deployment policy run: (.*)$', 'سیاست نصب $1 اجرا شد')
    , @('^agent deployment policy saved: (.*?) \(.*$', 'سیاست نصب $1 ذخیره شد')
    , @('^agent forgotten: (\S+).*$', 'سیستم $1 از فهرست پاک شد')
    , @('^agent package \((.*?)\) prepared for (.*)$', 'بسته ایجنت برای $2 ساخته شد')
    , @('^agent package downloaded.*$', 'بسته ایجنت دانلود شد')
    , @('^agent push started for (.*)$', 'نصب ایجنت روی $1 شروع شد')
    , @('^agent action ''(.*?)'' queued for (.*)$', 'دستور {act:$1} برای $2 ثبت شد')
    , @('^agent enrollment updated.*$', 'تنظیمات ثبت‌نام ایجنت تغییر کرد')
    , @('^agents told to move to server (.*?) \((\d+) hosts\)$', '$2 ایجنت به سرور $1 هدایت شد')
    , @('^agent (\S+): approve\w*$', 'ایجنت $1 تایید شد')
    , @('^agent (\S+): (?:reject|revoke)\w*$', 'دسترسی ایجنت $1 گرفته شد')
    , @('^agent (\S+): (\S+)$', 'وضعیت ایجنت $1 تغییر کرد ($2)')
    , @('^alert options updated$', 'گزینه‌های هشدار تغییر کرد')
    , @('^alert profile deleted.*$', 'پروفایل هشدار حذف شد')
    , @('^alert profile saved: (.*?) → (.*)$', 'پروفایل هشدار $1 برای $2 ذخیره شد')
    , @('^alert unmuted: (.*)$', 'هشدار دوباره روشن شد: $1')
    , @('^alert muted (\d+) days: (.*)$', 'هشدار تا $1 روز بی‌صدا شد: $2')
    , @('^default alert profiles restored: (\d+) added$', 'پروفایل‌های پیش‌فرض هشدار برگشت ($1 مورد)')
    , @('^blocked IP (\S+) \(0 min\)$', 'نشانی $1 برای همیشه بسته شد')
    , @('^blocked IP (\S+) \((\d+) min\)$', 'نشانی $1 برای $2 دقیقه بسته شد')
    , @('^unblocked IP (.*)$', 'نشانی $1 باز شد')
    , @('^whitelisted (.*)$', 'نشانی $1 به فهرست مجاز رفت')
    , @('^guard (\S+) (.*)$', 'تنظیم سپر ورود: $1 $2')
    , @('^guard (\S+)\s*$', 'تنظیم سپر ورود: $1')
    , @('^credential cleared for (.*)$', 'اعتبارنامه $1 پاک شد')
    , @('^credential set for (.*?) \(user (.*)\)$', 'اعتبارنامه $1 با کاربر $2 ثبت شد')
    , @('^custom log added on (.*?): (.*)$', 'لاگ سفارشی برای $1 اضافه شد: $2')
    , @('^custom log removed on (.*?): (.*)$', 'لاگ سفارشی $1 حذف شد')
    , @('^imported (\d+) computers from Active Directory$', '$1 سیستم از اکتیو دایرکتوری اضافه شد')
    , @('^incident (\S+) updated \(status=(.*?) owner=(.*)\)$', 'رخداد $1 تغییر کرد (وضعیت: {st:$2}، مسئول: $3)')
    , @('^opened incident for (.*)$', 'رخداد ثبت شد: $1')
    , @('^isolation of (\S+) ordered.*$', 'دستور جدا کردن سیستم $1 از شبکه به ایجنت داده شد')
    , @('^end of isolation of (\S+) ordered.*$', 'دستور برگشت سیستم $1 به شبکه به ایجنت داده شد')
    , @('^isolated host (\S+).*$', 'سیستم $1 از شبکه جدا شد')
    , @('^restored host (\S+).*$', 'سیستم $1 به شبکه برگشت')
    , @('^job (.*) started$', 'کار زمان‌بندی‌شده $1 اجرا شد')
    , @('^mail settings updated.*$', 'تنظیمات ایمیل تغییر کرد')
    , @('^remote uninstall queued for agent (.*)$', 'دستور حذف ایجنت $1 ثبت شد')
    , @('^report exported: (.*)$', 'گزارش $1 خروجی گرفته شد')
    , @('^report schedule deleted.*$', 'زمان‌بندی گزارش حذف شد')
    , @('^report schedule sent now.*$', 'گزارش زمان‌بندی‌شده همین حالا فرستاده شد')
    , @('^report schedule saved: (.*?) \(.*$', 'زمان‌بندی گزارش $1 ذخیره شد')
    , @('^secure domain rollout \(GPO\) for (\S+): (.*)$', 'نصب امن سراسری در دامنه $1 شروع شد')
    , @('^secure install \(GPO\) for (\d+) computer\(s\) in (\S+): (.*)$', 'نصب امن روی $1 سیستم دامنه $2: $3')
    , @('^source (.*?) enabled=True$', 'منبع لاگ $1 روشن شد')
    , @('^source (.*?) enabled=.*$', 'منبع لاگ $1 خاموش شد')
    , @('^uninstall code viewed for agent (.*)$', 'کد حذف ایجنت $1 دیده شد')
    , @('^workgroup agent install started: (.*?) \((\d+) computers\)$', 'نصب ایجنت در ورک‌گروه $1 روی $2 سیستم شروع شد')
    , @('^workgroup removed: (.*)$', 'ورک‌گروه $1 حذف شد')
    , @('^workgroup scanned/saved: (.*?) \((\d+) alive\)$', 'ورک‌گروه $1 بررسی شد ($2 سیستم روشن)')
    , @('^LogBokAgent\.config.*$', 'فایل تنظیم ایجنت دانلود شد')
    , @('^Mail Security settings changed$', 'تنظیمات امنیت ایمیل تغییر کرد')
    , @('^UBA analytics settings changed$', 'تنظیمات تحلیل رفتار تغییر کرد')
    , @('^console admin account created.*$', 'اولین حساب مدیر کنسول ساخته شد')
    , @('^disabled 2FA$', 'ورود دومرحله‌ای خود را خاموش کرد')
    , @('^enabled TOTP 2FA$', 'ورود دومرحله‌ای خود را روشن کرد')
    , @('^email 2FA enabled$', 'کد ایمیلی ورود را روشن کرد')
    , @('^email 2FA disabled$', 'کد ایمیلی ورود را خاموش کرد')
    , @('^2FA reset for: (.*)$', 'ورود دومرحله‌ای $1 خاموش شد')
    , @('^manual server update pull$', 'بررسی دستی به‌روزرسانی سرور')
    , @('^update feed settings changed$', 'تنظیمات به‌روزرسانی تغییر کرد')
    , @('^update published (.*)$', 'نسخه $1 منتشر شد')
    , @('^IOC hash list saved \((\d+) lines\)$', 'فهرست نشانه‌های آلودگی ذخیره شد ($1 خط)')
    , @('^administrator watch settings: enabled=(\w+), learning days=(\d*)$', 'تنظیمات رفتار ورود مدیران تغییر کرد ({on:$1}، $2 روز یادگیری)')
    , @('^approval requested \((\S+)\): (.*)$', 'درخواست تایید ثبت شد ($1)')
    , @('^approval (\S+): approved \(requested by (.*)\)$', 'درخواست $1 از $2 تایید شد')
    , @('^approval (\S+): rejected \(requested by (.*)\)$', 'درخواست $1 از $2 رد شد')
    , @('^approval (\S+): cancelled.*$', 'درخواست $1 لغو شد')
    , @('^approved action (\S+) FAILED.*$', 'کار تاییدشده $1 انجام نشد')
    , @('^compiled program turned ON$', 'برنامه کامپایل‌شده روشن شد')
    , @('^compiled program turned OFF$', 'برنامه کامپایل‌شده خاموش شد')
    , @('^two-person approval turned ON$', 'تایید دونفره روشن شد')
    , @('^two-person approval turned OFF$', 'تایید دونفره خاموش شد')
    , @('^cleared (\d+) queued command\(s\) for agent (.*)$', '$1 دستور در صف ایجنت $2 پاک شد')
    , @('^console user added: (.*)$', 'کاربر کنسول $1 ساخته شد')
    , @('^console user password reset: (.*)$', 'رمز کاربر کنسول $1 عوض شد')
    , @('^console user removed: (.*)$', 'کاربر کنسول $1 حذف شد')
    , @('^console user updated: (.*)$', 'کاربر کنسول $1 تغییر کرد')
    , @('^endpoint policy deleted: (.*)$', 'سیاست امنیتی $1 حذف شد')
    , @('^endpoint policy saved: (.*?) \(.*$', 'سیاست امنیتی $1 ذخیره شد')
    , @('^license issued: (.*?) / device.*$', 'لایسنس $1 صادر شد')
    , @('^mail purge requested.*mailbox=(\S*).*$', 'درخواست حذف ایمیل از صندوق $1')
    , @('^mail quarantine (\S+): (.*)$', 'قرنطینه ایمیل: $1 $2')
    , @('^remote access set to (\S+).*$', 'دسترسی راه دور کنسول تغییر کرد ($1)')
    , @('^remote push .* ENABLED$', 'نصب از راه دور روشن شد')
    , @('^remote push .* disabled$', 'نصب از راه دور خاموش شد')
    , @('^response (\w+)\|(.*?) for finding (\S+): done - sent to the agent.*$', 'پاسخ به یافته: دستور {rs:$1} $2 به ایجنت داده شد')
    , @('^response (\w+)\|(.*?) for finding (\S+): done.*$', 'پاسخ به یافته: {rs:$1} $2 انجام شد')
    , @('^response (\w+)\|(.*?) for finding (\S+): FAILED.*$', 'پاسخ به یافته: {rs:$1} $2 انجام نشد')
    , @('^session (\d+) on (\S+): (\w+).*$', 'نشست $1 روی $2: {ses:$3}')
    , @('^settings changed: (.*)$', 'تنظیمات تغییر کرد: $1')
    , @('^disable-user (.*?): sent to the agent of (.*)$', 'دستور غیرفعال کردن حساب $1 به ایجنت $2 داده شد')
    , @('^enable-user (.*?): sent to the agent of (.*)$', 'دستور فعال کردن حساب $1 به ایجنت $2 داده شد')
    , @('^unlock-user (.*?): sent to the agent of (.*)$', 'دستور باز کردن قفل حساب $1 به ایجنت $2 داده شد')
    , @('^disable-user (.*?): .*$', 'حساب $1 غیرفعال شد')
    , @('^enable-user (.*?): .*$', 'حساب $1 فعال شد')
    , @('^unlock-user (.*?): .*$', 'حساب $1 از قفل خارج شد')
    , @('^console login \((.*?)\) from (.*)$', 'ورود به کنسول از $2')
    , @('^failed console login from (.*)$', 'ورود ناموفق به کنسول از $1')
)
$script:AuditWord = @{
    act = @{ 'uninstall' = 'حذف ایجنت'; 'isolate' = 'جدا کردن از شبکه'; 'unisolate' = 'برگشت به شبکه'; 'reboot' = 'راه‌اندازی دوباره'; 'inventory' = 'گرفتن مشخصات'; 'sync-policy' = 'همگام‌سازی سیاست'; 'defender-scan' = 'اسکن ضدویروس'; 'defender-update' = 'به‌روزرسانی ضدویروس'; 'block-ip' = 'بستن نشانی'; 'unblock-ip' = 'باز کردن نشانی'; 'update-agent' = 'به‌روزرسانی ایجنت'; 'collect-processes' = 'گرفتن فهرست برنامه‌ها'; 'kill-pid' = 'بستن برنامه'; 'kill-process' = 'بستن برنامه'; 'quarantine-file' = 'قرنطینه فایل'; 'restore-file' = 'برگرداندن فایل'; 'scan-file' = 'اسکن فایل'; 'posture-scan' = 'بررسی تنظیمات امن'; 'fix-posture' = 'اصلاح تنظیمات امن'; 'patch-scan' = 'بررسی به‌روزرسانی'; 'install-updates' = 'نصب به‌روزرسانی'; 'set-server' = 'تغییر سرور'; 'disable-user' = 'غیرفعال کردن حساب'; 'enable-user' = 'فعال کردن حساب'; 'unlock-user' = 'باز کردن قفل حساب' }
    st = @{ 'Open' = 'باز'; 'Investigating' = 'در حال بررسی'; 'Closed' = 'بسته' }
    on = @{ 'True' = 'روشن'; 'False' = 'خاموش' }
    rs = @{ 'block' = 'بستن نشانی'; 'sessions' = 'بستن نشست‌های'; 'disable' = 'غیرفعال کردن حساب'; 'isolate' = 'جدا کردن سیستم'; 'scan' = 'اسکن سیستم'; 'incident' = 'ثبت رخداد' }
    ses = @{ 'logoff' = 'بسته شد'; 'disconnect' = 'قطع شد'; 'message' = 'پیام فرستاده شد' }
}
function ConvertTo-LBAuditText {
    param([string]$Text, [string]$Lang)
    if ($Lang -eq 'en') { return $(if (Get-Command ConvertTo-LBOneLang -ErrorAction SilentlyContinue) { [string](ConvertTo-LBOneLang $Text 'en') } else { $Text }) }
    foreach ($r in $script:AuditFa) {
        $m = [regex]::Match($Text, $r[0]); if (-not $m.Success) { continue }
        # the values are data and stay as they are
        $s = [regex]::Replace($r[1], '\{(\w+):\$(\d)\}', { param($x) $v = $m.Groups[[int]$x.Groups[2].Value].Value; $t = $script:AuditWord[$x.Groups[1].Value]; if ($t -and $t.ContainsKey($v)) { $t[$v] } else { $v } })
        $s = [regex]::Replace($s, '\$(\d)', { param($x) $m.Groups[[int]$x.Groups[1].Value].Value })
        return $(if (Get-Command ConvertTo-LBOneLang -ErrorAction SilentlyContinue) { [string](ConvertTo-LBOneLang $s 'fa') } else { $s })
    }
    return $Text
}
# ---------------- which action needs a second person
function Get-LBApprovalSettings { param($Config) $o = @{ Enabled = $false; Hours = 24 }; try { if ($Config.Approval.Enabled -eq $true) { $o.Enabled = $true } } catch { }; try { if ([int]$Config.Approval.Hours -ge 1) { $o.Hours = [math]::Min(168, [int]$Config.Approval.Hours) } } catch { }; return $o }
function Get-LBSensitiveAction {
    param([string]$Path, $Body, [string]$User)
    $h = @(@($Body.hosts) + @($Body.names) | Where-Object { $_ }); $nm = [string]$Body.name; $n = $h.Count
    $who = if ($n) { ($h | Select-Object -First 5) -join ', ' } else { $nm }; if ($n -gt 5) { $who += " +$($n - 5)" }
    switch ($Path) {
        '/api/agent/action' {
            switch ([string]$Body.type) {
                'uninstall' { return "حذف ایجنت از ($who) | remove the agent from ($who)" }
                'set-server' { return "تغییر سرور ایجنت‌ها ($who) | change the server of agents ($who)" }
                'reboot' { if ($n -ge 3) { return "راه‌اندازی دوباره $n سیستم ($who) | restart $n computers ($who)" } }
                'install-updates' { if ($n -ge 3) { return "نصب به‌روزرسانی روی $n سیستم ($who) | install updates on $n computers ($who)" } }
            }
            return ''
        }
        '/api/agent/remove' { return "حذف سیستم ($who) | remove computer ($who)" }
        '/api/agent/forget' { return "پاک‌کردن سیستم از فهرست ($who) | delete computer from the list ($who)" }
        '/api/sources/remove' { return "حذف منبع لاگ ($who) | remove log source ($who)" }
        '/api/agent/batch' { return "نصب گروهی ایجنت ($who) | mass agent installation ($who)" }
        '/api/wg/install' { return "نصب گروهی در ورک‌گروه ($who) | mass installation in a workgroup ($who)" }
        '/api/ad/secure-rollout' { return 'نصب سراسری با اکتیو دایرکتوری | domain-wide installation' }
        '/api/agent/policy/run' { return 'اجرای سیاست نصب گروهی | run a mass installation policy' }
        '/api/agent/policy/gpo-remove' { return 'حذف سیاست نصب از دامنه | remove the installation policy from the domain' }
        '/api/agent/move-server' { return 'انتقال ایجنت‌ها به سرور دیگر | move the agents to another server' }
        '/api/agent/restore' { return 'بازگرداندن اطلاعات ایجنت‌ها از پشتیبان | restore agent data from a backup' }
        '/api/mail/purge' { return 'حذف ایمیل از صندوق کاربران | delete mail from user mailboxes' }
        '/api/endpoint/policy/delete' { return 'حذف سیاست امنیتی | delete a security policy' }
        '/api/remote/apply' { return 'تغییر دسترسی راه دور کنسول | change remote access to the console' }
        '/api/users/add' { return "ساخت کاربر کنسول ($nm) | add console user ($nm)" }
        '/api/users/remove' { return "حذف کاربر کنسول ($nm) | remove console user ($nm)" }
        '/api/users/state' { return "تغییر وضعیت کاربر کنسول ($nm) | change console user ($nm)" }
        '/api/users/password' { if ($nm -and $nm -eq $User) { return '' }; return "تغییر رمز کاربر کنسول ($nm) | reset the password of console user ($nm)" }
        '/api/users/2fa/disable' { return "خاموش کردن ورود دومرحله‌ای ($nm) | turn off two-step sign-in of ($nm)" }
        '/api/approvals/settings' { return 'تغییر تنظیمات تایید دونفره | change the two-person approval settings' }
    }
    return ''
}

# ---------------- requests
function Get-LBApprovalFile { param([string]$StateDir) return (Join-Path $StateDir 'approvals.json') }
function Read-LBApprovals {
    param([string]$StateDir)
    $f = Get-LBApprovalFile $StateDir; if (-not (Test-Path -LiteralPath $f)) { return @() }
    $o = [IO.File]::ReadAllText($f) | ConvertFrom-Json      # an unreadable file stops here: nothing runs by accident
    $r = @(); foreach ($x in @($o | ForEach-Object { $_ } | Where-Object { $_ -and $_.id })) { $h = @{}; foreach ($p in $x.PSObject.Properties) { $h[$p.Name] = [string]$p.Value }; $r += $h }
    return $r
}
function Save-LBApprovals {
    param([string]$StateDir, $Items)
    $f = Get-LBApprovalFile $StateDir; $tmp = "$f.$PID.tmp"
    [IO.File]::WriteAllText($tmp, (ConvertTo-Json -InputObject @($Items | Select-Object -Last 300) -Depth 4), $script:U8); Move-Item -LiteralPath $tmp -Destination $f -Force
}
function Get-LBShortUser { param([string]$u) return ((($u -split '\\')[-1]) -split '@')[0].ToLowerInvariant() }
function Get-LBStampNow { param([double]$AddHours = 0) return 'at ' + (Get-Date).AddHours($AddHours).ToString('yyyy-MM-dd HH:mm:ss', $script:Inv) }
# the body can hold a password (mass installation): it is stored encrypted for this server only
function New-LBApprovalRequest {
    param([string]$StateDir, [string]$Path, $Body, [string]$User, [string]$Text, [int]$Hours = 24)
    $id = 'q' + [guid]::NewGuid().ToString('N').Substring(0, 12)
    $r = @{ id = $id; path = $Path; body = (Protect-LBMachine (ConvertTo-Json -InputObject $Body -Depth 12 -Compress)); by = $User; at = (Get-LBStampNow); until = (Get-LBStampNow $Hours); text = $Text; status = 'pending'; decidedBy = ''; decidedAt = ''; result = ''; mailed = '' }
    Invoke-LBLocked 'approval' { Save-LBApprovals $StateDir (@(Read-LBApprovals $StateDir) + $r) } | Out-Null
    return $r
}
function Get-LBApprovals {
    param([string]$StateDir, [string]$User)
    $now = Get-LBStampNow
    return @(Read-LBApprovals $StateDir | Sort-Object { $_.at } -Descending | ForEach-Object {
        $s = $_.status; if ($s -eq 'pending' -and $_.until -lt $now) { $s = 'expired' }
        [ordered]@{ id = $_.id; text = $_.text; by = $_.by; at = ($_.at -replace '^at ', ''); until = ($_.until -replace '^at ', ''); status = $s; decidedBy = $_.decidedBy; decidedAt = ($_.decidedAt -replace '^at ', ''); result = $_.result; mine = ((Get-LBShortUser $_.by) -eq (Get-LBShortUser $User)) } })
}
# takes the request out of the queue (once only) and returns it with its body, or throws
function Resolve-LBApproval {
    param([string]$StateDir, [string]$Id, [string]$User, [ValidateSet('approve', 'reject', 'cancel')][string]$Decision)
    return (Invoke-LBLocked 'approval' {
        $all = @(Read-LBApprovals $StateDir); $r = $all | Where-Object { $_.id -eq $Id } | Select-Object -First 1
        if (-not $r) { throw 'درخواست پیدا نشد | request not found' }
        if ($r.status -ne 'pending') { throw 'این درخواست قبلا بررسی شده است | this request was already decided' }
        if ($r.until -lt (Get-LBStampNow)) { throw 'مهلت این درخواست تمام شده است | this request has expired' }
        $same = (Get-LBShortUser $r.by) -eq (Get-LBShortUser $User)
        if ($Decision -eq 'approve' -and $same) { throw 'درخواست خودتان را نمی‌توانید تایید کنید؛ مدیر دیگری باید تایید کند | you cannot approve your own request; another administrator must do it' }
        if ($Decision -eq 'cancel' -and -not $same) { throw 'فقط درخواست‌کننده می‌تواند لغو کند | only the requester can cancel' }
        $r.status = @{ approve = 'approved'; reject = 'rejected'; cancel = 'cancelled' }[$Decision]; $r.decidedBy = $User; $r.decidedAt = (Get-LBStampNow)
        $b = $r.body; $r.body = ''      # a decided request keeps no copy of its content
        Save-LBApprovals $StateDir $all
        $c = $r.Clone(); $c.body = $null; if ($Decision -eq 'approve') { $c.body = (Unprotect-LBMachine $b) | ConvertFrom-Json }
        return $c
    })
}
function Set-LBApprovalResult { param([string]$StateDir, [string]$Id, [string]$Result) Invoke-LBLocked 'approval' { $all = @(Read-LBApprovals $StateDir); foreach ($r in $all) { if ($r.id -eq $Id) { $r.result = $Result } }; Save-LBApprovals $StateDir $all } | Out-Null }
# mail about waiting requests, sent by the 2-minute run (once per request)
function Send-LBApprovalMails {
    param([string]$StateDir, $Config)
    if (-not (Test-Path -LiteralPath (Get-LBApprovalFile $StateDir))) { return 0 }
    $now = Get-LBStampNow; $w = @(Read-LBApprovals $StateDir | Where-Object { $_.status -eq 'pending' -and -not $_.mailed -and $_.until -ge $now }); if (-not $w.Count) { return 0 }
    $en = ([string]$Config.Language -eq 'en'); $l = @(foreach ($r in $w) { $p = $r.text -split ' \| ', 2; '- ' + $(if ($en) { "$($p[-1])  (requested by $($r.by))" } else { "$($p[0])  (درخواست از $($r.by))" }) })
    $b = $(if ($en) { "These actions wait for a second administrator. Open the LogBok console, Approvals page:" } else { "این کارها منتظر تایید مدیر دوم هستند. کنسول لاگ‌بوک، صفحه تاییدها را باز کنید:" }) + "`r`n`r`n" + ($l -join "`r`n")
    if (-not (Send-LogBokMail -Subject 'کار حساس منتظر تایید است | A sensitive action waits for approval' -Body $b -Config $Config)) { return 0 }
    $ids = @($w | ForEach-Object { $_.id })
    Invoke-LBLocked 'approval' { $all = @(Read-LBApprovals $StateDir); foreach ($r in $all) { if ($ids -contains $r.id) { $r.mailed = '1' } }; Save-LBApprovals $StateDir $all } | Out-Null
    return $w.Count
}
Export-ModuleMember -Function Add-LBAudit, Get-LBAudit, ConvertTo-LBAuditText, Test-LBAuditChain, Get-LBApprovalSettings, Get-LBSensitiveAction, New-LBApprovalRequest, Get-LBApprovals, Resolve-LBApproval, Set-LBApprovalResult, Send-LBApprovalMails, Get-LBShortUser
