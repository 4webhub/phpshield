<?php
/** AUTO-CONFIG START loads automatically**/

/** AUTO-CONFIG END **/

// phpshield.php (Light version with attack detection & IP auto-ban after 3 hits)

if (!defined('PHP_FIREWALL_ACTIVATION')) define('PHP_FIREWALL_ACTIVATION', true);
if (!defined('PHP_FIREWALL_BASEPATH')) define('PHP_FIREWALL_BASEPATH', __DIR__);
if (!defined('PHP_FIREWALL_LOGFILE')) define('PHP_FIREWALL_LOGFILE', PHP_FIREWALL_BASEPATH . '/logs.txt');
if (!defined('PHP_FIREWALL_BLACKLIST')) define('PHP_FIREWALL_BLACKLIST', PHP_FIREWALL_BASEPATH . '/blacklist.json');
if (!defined('PHP_FIREWALL_SETTINGS')) define('PHP_FIREWALL_SETTINGS', PHP_FIREWALL_BASEPATH . '/firewall_settings.json');
if (!defined('PHP_FIREWALL_FAILED_LOGINS')) define('PHP_FIREWALL_FAILED_LOGINS', PHP_FIREWALL_BASEPATH . '/failed_logins.json');
if (!defined('PHP_FIREWALL_ATTACK_HITS')) define('PHP_FIREWALL_ATTACK_HITS', PHP_FIREWALL_BASEPATH . '/attack_hits.json');
if (!defined('PHP_FIREWALL_CLEANUP')) define('PHP_FIREWALL_CLEANUP', PHP_FIREWALL_BASEPATH . '/.firewall_cleanup_ts');

// Set to true ONLY when testing auto-ban from 127.0.0.1 / ::1; keep false in production
if (!defined('PHP_FIREWALL_TEST_ALLOW_PROTECTED_BAN')) define('PHP_FIREWALL_TEST_ALLOW_PROTECTED_BAN', false);

// Real IP ban after 3 suspicious attack hits within 15 minutes
if (!defined('PHP_FIREWALL_ATTACK_MAX_HITS')) define('PHP_FIREWALL_ATTACK_MAX_HITS', 3);
if (!defined('PHP_FIREWALL_ATTACK_WINDOW')) define('PHP_FIREWALL_ATTACK_WINDOW', 15 * 60);
if (!defined('PHP_FIREWALL_ATTACK_BAN_ON_MAX')) define('PHP_FIREWALL_ATTACK_BAN_ON_MAX', true);

// Brute force defaults
if (!defined('PHP_FIREWALL_BRUTE_MAX_ATTEMPTS')) define('PHP_FIREWALL_BRUTE_MAX_ATTEMPTS', 5);
if (!defined('PHP_FIREWALL_BRUTE_WINDOW')) define('PHP_FIREWALL_BRUTE_WINDOW', 10 * 60);
if (!defined('PHP_FIREWALL_BRUTE_BAN_ON_MAX')) define('PHP_FIREWALL_BRUTE_BAN_ON_MAX', true);
if (!defined('PHP_FIREWALL_BRUTE_AUTO_RESET')) define('PHP_FIREWALL_BRUTE_AUTO_RESET', true);

// Ban escalation policy
if (!defined('PHP_FIREWALL_BAN_FIRST')) define('PHP_FIREWALL_BAN_FIRST', 3 * 24 * 3600);
if (!defined('PHP_FIREWALL_BAN_SECOND_WINDOW')) define('PHP_FIREWALL_BAN_SECOND_WINDOW', 30 * 24 * 3600);
if (!defined('PHP_FIREWALL_BAN_MAX')) define('PHP_FIREWALL_BAN_MAX', 180 * 24 * 3600);

$phpfw_request_uri = $_SERVER['REQUEST_URI'] ?? '/';
if (!defined('PHP_FIREWALL_REQUEST_URI')) define('PHP_FIREWALL_REQUEST_URI', strip_tags($phpfw_request_uri));

function _phpfw_read_json_file(string $path): array {
    if (!file_exists($path)) return [];
    $content = @file_get_contents($path);
    if ($content === false || trim($content) === '') return [];
    $data = @json_decode($content, true);
    return is_array($data) ? $data : [];
}

function _phpfw_write_json_file(string $path, array $data): bool {
    $dir = dirname($path);
    if (!is_dir($dir) && !@mkdir($dir, 0775, true)) {
        return false;
    }
    $tmp = $path . '.tmp.' . getmypid();
    $encoded = json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
    if ($encoded === false) return false;
    if (@file_put_contents($tmp, $encoded, LOCK_EX) === false) return false;
    return @rename($tmp, $path);
}

function _phpfw_valid_ip(string $ip): bool {
    return filter_var($ip, FILTER_VALIDATE_IP) !== false;
}

function _phpfw_get_active_config(): array {
    global $firewall_config;
    $base = is_array($firewall_config) ? $firewall_config : [];
    $fileCfg = _phpfw_read_json_file(PHP_FIREWALL_SETTINGS);
    return array_merge($base, $fileCfg);
}

function _phpfw_ip_in_cidr(string $ip, string $cidr): bool {
    $cidr = trim($cidr);
    if ($cidr === '') return false;
    if (strpos($cidr, '/') === false) {
        return strcasecmp($ip, $cidr) === 0;
    }
    [$subnet, $mask] = explode('/', $cidr, 2);
    if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) || !filter_var($subnet, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
        return false;
    }
    $maskLen = (int)$mask;
    if ($maskLen < 0 || $maskLen > 32) return false;
    $ipLong  = ip2long($ip);
    $subLong = ip2long($subnet);
    $netMask = $maskLen === 0 ? 0 : (-1 << (32 - $maskLen));
    return ($ipLong & $netMask) === ($subLong & $netMask);
}

function _phpfw_is_protected_ip(string $ip, array $cfg): bool {
    if ($ip === '' || !_phpfw_valid_ip($ip)) return true;
    // Temporary test override: remove or comment out after testing
    if (in_array($ip, ['127.0.0.1', '::1'], true)) return false;
    $raw = (string)($cfg['protection_ip'] ?? '');
    if ($raw === '') return false;
    foreach (explode(',', $raw) as $item) {
        if (_phpfw_ip_in_cidr($ip, $item)) {
            return true;
        }
    }
    return false;
}

if (!function_exists('PHP_FIREWALL_LOGS')) {
    function PHP_FIREWALL_LOGS(string $msg): void {
        $ts = (new DateTime('now', new DateTimeZone('Europe/Lisbon')))->format('Y-m-d H:i:s');
        $ip = $_SERVER['REMOTE_ADDR'] ?? 'unknown';
        $ua = $_SERVER['HTTP_USER_AGENT'] ?? '';
        $line = "[$ts] $msg | URI=" . PHP_FIREWALL_REQUEST_URI . " | IP=$ip | UA=" . $ua . PHP_EOL;
        @file_put_contents(PHP_FIREWALL_LOGFILE, $line, FILE_APPEND | LOCK_EX);
    }
}

if (!function_exists('PHP_FIREWALL_BANNED_HTML')) {
    function PHP_FIREWALL_BANNED_HTML(string $ip): void {
        http_response_code(403);
        header('Content-Type: text/html; charset=utf-8');
        header('X-Content-Type-Options: nosniff');
        header('X-Frame-Options: DENY');
        header('Referrer-Policy: no-referrer');

        $ipEsc = htmlspecialchars($ip, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
        echo '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">';
        echo '<title>IP Blacklisted</title>';
        echo '<style>
            body{margin:0;height:100vh;display:flex;align-items:center;justify-content:center;background:#0f172a;font-family:Arial,Helvetica,sans-serif;color:#e2e8f0}
            .card{background:#1e293b;padding:30px 40px;border-radius:12px;box-shadow:0 8px 25px rgba(0,0,0,0.5);text-align:center;max-width:640px}
            h1{color:#f87171;margin-bottom:10px}
            p{color:#94a3b8;margin:6px 0}
        </style></head><body>';
        echo '<div class="card">';
        echo '<h1>Access Denied</h1>';
        echo '<p>Your IP has been blacklisted by our firewall.</p>';
        echo '<p>IP: <strong>' . $ipEsc . '</strong></p>';
        echo '</div></body></html>';
        exit;
    }
}

if (!function_exists('PHP_FIREWALL_BLOCK_HTML')) {
    function PHP_FIREWALL_BLOCK_HTML(string $title, string $message, string $redirect = 'https://www.google.com/search?q=nowhere', int $countdown = 15): void {
        http_response_code(403);
        header('Content-Type: text/html; charset=utf-8');
        header('X-Content-Type-Options: nosniff');
        header('X-Frame-Options: DENY');
        header('Referrer-Policy: no-referrer');

        $ip = htmlspecialchars($_SERVER['REMOTE_ADDR'] ?? 'unknown', ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
        $redirectEsc = htmlspecialchars($redirect, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
        $countdown = (int)$countdown;
        echo '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">';
        echo '<title>' . htmlspecialchars($title, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') . '</title>';
        echo '<style>
            body{margin:0;height:100vh;display:flex;align-items:center;justify-content:center;background:#0f172a;font-family:Arial,Helvetica,sans-serif;color:#e2e8f0}
            .card{background:#1e293b;padding:30px 40px;border-radius:12px;box-shadow:0 8px 25px rgba(0,0,0,0.5);text-align:center;max-width:720px}
            h1{color:#f87171;margin-bottom:10px}
            p{color:#94a3b8;margin:6px 0}
            #countdown{font-size:28px;margin:12px 0;font-weight:700;color:#38bdf8}
            a{display:inline-block;margin-top:12px;padding:10px 16px;border-radius:8px;background:#f43f5e;color:white;text-decoration:none}
            a:hover{background:#be123c}
            .small{color:#94a3b8;font-size:0.9rem;margin-top:6px}
        </style></head><body>';
        echo '<div class="card">';
        echo '<h1>' . htmlspecialchars($title, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') . '</h1>';
        echo '<p>' . htmlspecialchars($message, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') . '</p>';
        echo '<p class="small">IP: <strong>' . $ip . '</strong></p>';
        echo '<div id="countdown">' . $countdown . '</div>';
        echo '<p>You will be redirected shortly.</p>';
        echo '<a href="' . $redirectEsc . '" target="_blank">Go now</a>';
        echo '</div>';
        echo '<script>let t=' . $countdown . ';const el=document.getElementById("countdown"); const timer=setInterval(()=>{t--; if(el) el.textContent=t; if(t<=0){clearInterval(timer);window.location.href=' . json_encode($redirect) . '}},1000);</script>';
        echo '</body></html>';
        exit;
    }
}

function _phpfw_daily_cleanup(): void {
    $stampFile = PHP_FIREWALL_CLEANUP;
    $today = (new DateTime('now', new DateTimeZone('Europe/Lisbon')))->format('Y-m-d');
    try {
        $last = @file_exists($stampFile) ? @trim(@file_get_contents($stampFile)) : '';
        if ($last === $today) return;

        $blacklistPath = PHP_FIREWALL_BLACKLIST;
        $blacklist = _phpfw_read_json_file($blacklistPath);
        $modified = false;
        $now = time();
        if (is_array($blacklist)) {
            $normalized = [];
            foreach ($blacklist as $k => $v) {
                if (is_int($k) && _phpfw_valid_ip((string)$v)) {
                    $normalized[(string)$v] = ['ban_until' => 0];
                    $modified = true;
                } elseif (is_string($k) && _phpfw_valid_ip($k)) {
                    if (is_array($v) && isset($v['ban_until'])) {
                        $normalized[$k] = $v;
                    } elseif (is_numeric($v)) {
                        $normalized[$k] = ['ban_until' => (int)$v];
                    } else {
                        $normalized[$k] = ['ban_until' => 0];
                    }
                }
            }
            foreach ($normalized as $ip => $entry) {
                $ban_until = (int)($entry['ban_until'] ?? 0);
                if ($ban_until > 0 && $ban_until <= $now) {
                    unset($normalized[$ip]);
                    $modified = true;
                    PHP_FIREWALL_LOGS("CLEANUP - removed expired ban for $ip");
                }
            }
            if ($modified) {
                _phpfw_write_json_file($blacklistPath, $normalized);
            }
        }

        $failedPath = PHP_FIREWALL_FAILED_LOGINS;
        $failed = _phpfw_read_json_file($failedPath);
        $removed = false;
        foreach ($failed as $ip => $info) {
            $lastTime = (int)($info['last_time'] ?? 0);
            if ($lastTime > 0 && (time() - $lastTime) > (3 * 24 * 3600)) {
                unset($failed[$ip]);
                $removed = true;
            }
        }
        if ($removed) _phpfw_write_json_file($failedPath, $failed);

        @file_put_contents($stampFile, $today, LOCK_EX);
    } catch (Throwable $e) {
        PHP_FIREWALL_LOGS("CLEANUP ERROR - " . $e->getMessage());
    }
}

@_phpfw_daily_cleanup();

$GLOBALS['activeCfg'] = _phpfw_get_active_config();
$activeCfg = $GLOBALS['activeCfg'];
$remoteIp = trim((string)($_SERVER['REMOTE_ADDR'] ?? ''));

// Load & normalize blacklist
$phpfw_blacklist_raw = _phpfw_read_json_file(PHP_FIREWALL_BLACKLIST);
$phpfw_blacklist = [];
if (is_array($phpfw_blacklist_raw)) {
    foreach ($phpfw_blacklist_raw as $k => $v) {
        if (is_int($k) && _phpfw_valid_ip((string)$v)) {
            $phpfw_blacklist[(string)$v] = ['ban_until' => 0];
        } elseif (is_string($k) && _phpfw_valid_ip($k)) {
            if (is_array($v)) {
                $phpfw_blacklist[$k] = $v;
            } elseif (is_numeric($v)) {
                $phpfw_blacklist[$k] = ['ban_until' => (int)$v];
            } else {
                $phpfw_blacklist[$k] = ['ban_until' => 0];
            }
        }
    }
}

$now = time();
$bl_changed = false;
foreach ($phpfw_blacklist as $ip => $entry) {
    $ban_until = (int)($entry['ban_until'] ?? 0);
    if ($ban_until > 0 && $ban_until <= $now) {
        unset($phpfw_blacklist[$ip]);
        $bl_changed = true;
        PHP_FIREWALL_LOGS("AUTO-UNBAN - expired ban removed for $ip");
    }
}
if ($bl_changed) {
    _phpfw_write_json_file(PHP_FIREWALL_BLACKLIST, $phpfw_blacklist);
}

// Block blacklisted IPs with static 403 page (no redirect loop)
if (_phpfw_valid_ip($remoteIp) && !_phpfw_is_protected_ip($remoteIp, $activeCfg) && isset($phpfw_blacklist[$remoteIp])) {
    PHP_FIREWALL_LOGS("BLOCKED (blacklist) - blocked IP $remoteIp");
    PHP_FIREWALL_BANNED_HTML($remoteIp);
}

// Escalated ban helper (used by brute-force AND attack hits)
if (!function_exists('PHP_FIREWALL_BAN_IP_WITH_REASON')) {
    function PHP_FIREWALL_BAN_IP_WITH_REASON(string $ip, string $reason = 'attack'): bool {
        if (!_phpfw_valid_ip($ip)) return false;
        $cfg = (isset($GLOBALS['activeCfg']) && is_array($GLOBALS['activeCfg']))
            ? $GLOBALS['activeCfg']
            : _phpfw_get_active_config();
        if (_phpfw_is_protected_ip($ip, $cfg)) return false;

        $failedPath = PHP_FIREWALL_FAILED_LOGINS;
        $failed = _phpfw_read_json_file($failedPath);
        $entry = isset($failed[$ip]) && is_array($failed[$ip])
            ? $failed[$ip]
            : ['count' => 0, 'first_time' => 0, 'last_time' => 0, 'bans' => []];
        $now = time();

        $prior_bans = is_array($entry['bans'] ?? []) ? count($entry['bans']) : 0;
        if ($prior_bans === 0) {
            $duration = PHP_FIREWALL_BAN_FIRST;
        } else {
            $last_ban = $entry['bans'][$prior_bans - 1] ?? 0;
            if (($now - $last_ban) <= PHP_FIREWALL_BAN_SECOND_WINDOW) {
                $duration = 30 * 24 * 3600;
            } else {
                $duration = min(
                    PHP_FIREWALL_BAN_MAX,
                    max(PHP_FIREWALL_BAN_FIRST, (int)($entry['last_ban_duration'] ?? PHP_FIREWALL_BAN_FIRST) * 2)
                );
            }
        }

        $blacklistPath = PHP_FIREWALL_BLACKLIST;
        $black = _phpfw_read_json_file($blacklistPath);
        if (!is_array($black)) $black = [];

        $ban_until = $now + $duration;
        $black[$ip] = [
            'ip' => $ip,
            'ban_until' => $ban_until,
            'reason' => $reason,
            'meta' => ['auto' => true, 'reason' => $reason, 'created' => $now, 'duration' => $duration],
        ];

        if (!_phpfw_write_json_file($blacklistPath, $black)) return false;

        $failed[$ip]['bans'] = $failed[$ip]['bans'] ?? [];
        $failed[$ip]['bans'][] = $ban_until;
        $failed[$ip]['last_ban_duration'] = $duration;
        _phpfw_write_json_file($failedPath, $failed);

        PHP_FIREWALL_LOGS("AUTO-BAN ($reason) - IP $ip added to blacklist until " . date('c', $ban_until));
        return true;
    }
}

if (!function_exists('PHP_FIREWALL_BRUTE_RECORD_FAIL')) {
    function PHP_FIREWALL_BRUTE_RECORD_FAIL(string $ip): array {
        $path = PHP_FIREWALL_FAILED_LOGINS;
        $data = _phpfw_read_json_file($path);
        $now = time();
        if (!isset($data[$ip]) || !is_array($data[$ip])) {
            $data[$ip] = ['count' => 0, 'first_time' => $now, 'last_time' => $now, 'bans' => []];
        }
        if (($now - ($data[$ip]['first_time'] ?? $now)) > PHP_FIREWALL_BRUTE_WINDOW) {
            $data[$ip]['count'] = 0;
            $data[$ip]['first_time'] = $now;
        }
        $data[$ip]['count'] = ($data[$ip]['count'] ?? 0) + 1;
        $data[$ip]['last_time'] = $now;
        _phpfw_write_json_file($path, $data);
        return $data[$ip];
    }
}

if (!function_exists('PHP_FIREWALL_BRUTE_GET')) {
    function PHP_FIREWALL_BRUTE_GET(string $ip): array {
        $data = _phpfw_read_json_file(PHP_FIREWALL_FAILED_LOGINS);
        return isset($data[$ip]) && is_array($data[$ip]) ? $data[$ip] : ['count'=>0,'first_time'=>0,'last_time'=>0,'bans'=>[]];
    }
}

if (!function_exists('PHP_FIREWALL_RESET_BRUTE')) {
    function PHP_FIREWALL_RESET_BRUTE(string $ip): bool {
        $path = PHP_FIREWALL_FAILED_LOGINS;
        $data = _phpfw_read_json_file($path);
        if (isset($data[$ip])) {
            unset($data[$ip]);
            return _phpfw_write_json_file($path, $data);
        }
        return true;
    }
}

if (!function_exists('PHP_FIREWALL_BRUTE_BAN')) {
    function PHP_FIREWALL_BRUTE_BAN(string $ip): bool {
        return PHP_FIREWALL_BAN_IP_WITH_REASON($ip, 'bruteforce');
    }
}

// Brute-force check on login POSTs
function _phpfw_is_login_attempt(): bool {
    if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') return false;
    $uri = strtolower($_SERVER['REQUEST_URI'] ?? '');
    if (strpos($uri, 'login') !== false || strpos($uri, 'signin') !== false) return true;
    $postKeys = array_map('strtolower', array_keys($_POST));
    return in_array('password', $postKeys, true) || in_array('pass', $postKeys, true);
}

if (PHP_FIREWALL_BRUTE_AUTO_RESET && !empty($_SESSION['admin_logged']) && _phpfw_valid_ip($remoteIp)) {
    @PHP_FIREWALL_RESET_BRUTE($remoteIp);
}

if (_phpfw_is_login_attempt() && _phpfw_valid_ip($remoteIp) && !_phpfw_is_protected_ip($remoteIp, $activeCfg)) {
    $entry = PHP_FIREWALL_BRUTE_GET($remoteIp);
    $now = time();
    $count = (int)($entry['count'] ?? 0);
    $first = (int)($entry['first_time'] ?? 0);

    if ($first > 0 && ($now - $first) > PHP_FIREWALL_BRUTE_WINDOW) {
        PHP_FIREWALL_RESET_BRUTE($remoteIp);
        $count = 0;
    }

    if ($count >= PHP_FIREWALL_BRUTE_MAX_ATTEMPTS) {
        if (PHP_FIREWALL_BRUTE_BAN_ON_MAX) {
            PHP_FIREWALL_BRUTE_BAN($remoteIp);
        }
        PHP_FIREWALL_BANNED_HTML($remoteIp);
    }

    $newEntry = PHP_FIREWALL_BRUTE_RECORD_FAIL($remoteIp);
    if ((int)$newEntry['count'] >= PHP_FIREWALL_BRUTE_MAX_ATTEMPTS) {
        if (PHP_FIREWALL_BRUTE_BAN_ON_MAX) {
            PHP_FIREWALL_BRUTE_BAN($remoteIp);
        }
        PHP_FIREWALL_BANNED_HTML($remoteIp);
    }
}

// Attack pattern scanner (XSS, SQLi, traversal, wrappers) + auto-ban after 3 hits
$phpfw_suspect_patterns = [
    '<script', 'javascript:', 'onerror=', 'onload=', 'document.cookie',
    'document.write', 'innerhtml', 'eval(', '<iframe', '<svg',
    'union select', 'select ', 'drop table', 'information_schema', "' or '1'='1", '1=1--', 'sleep(', 'benchmark(',
    '../', '..\\', '..%2f', '/etc/passwd', 'php://filter', 'phar://', 'base64_decode(',
];

$scanSources = [
    $_SERVER['REQUEST_URI'] ?? '',
    $_SERVER['QUERY_STRING'] ?? '',
    $_SERVER['HTTP_REFERER'] ?? '',
    $_SERVER['HTTP_USER_AGENT'] ?? '',
];
foreach ($_GET as $v)  $scanSources[] = is_array($v) ? json_encode($v) : (string)$v;
foreach ($_POST as $v) $scanSources[] = is_array($v) ? json_encode($v) : (string)$v;
$fullScanText = strtolower(implode(' ', $scanSources));

foreach ($phpfw_suspect_patterns as $pat) {
    if (strpos($fullScanText, $pat) !== false) {
        PHP_FIREWALL_LOGS("ALERT - attack pattern matched: " . $pat);

        $enabled = !empty($activeCfg['firewall_enabled']) || (($activeCfg['firewall_status'] ?? '') === 'enabled');
        $block_unusual = isset($activeCfg['block_unusual_requests']) ? !empty($activeCfg['block_unusual_requests']) : true;

        if ($enabled && $block_unusual) {
            if (PHP_FIREWALL_ATTACK_BAN_ON_MAX && _phpfw_valid_ip($remoteIp) && !_phpfw_is_protected_ip($remoteIp, $activeCfg)) {
                $hitsData = _phpfw_read_json_file(PHP_FIREWALL_ATTACK_HITS);
                $now = time();
                $h = $hitsData[$remoteIp] ?? ['count' => 0, 'first_time' => $now];
                if (($now - (int)($h['first_time'] ?? $now)) > PHP_FIREWALL_ATTACK_WINDOW) {
                    $h = ['count' => 0, 'first_time' => $now];
                }
                $h['count'] = (int)($h['count'] ?? 0) + 1;
                $h['last_time'] = $now;
                $hitsData[$remoteIp] = $h;
                _phpfw_write_json_file(PHP_FIREWALL_ATTACK_HITS, $hitsData);

                if ((int)$h['count'] >= PHP_FIREWALL_ATTACK_MAX_HITS) {
                    unset($hitsData[$remoteIp]);
                    _phpfw_write_json_file(PHP_FIREWALL_ATTACK_HITS, $hitsData);
                    PHP_FIREWALL_BAN_IP_WITH_REASON($remoteIp, 'attack_pattern');
                }
            }
            PHP_FIREWALL_BLOCK_HTML('Request Blocked by Firewall', 'A suspicious attack pattern was detected in your request.');
        } else {
            PHP_FIREWALL_LOGS("INFO - firewall disabled or unusual request blocking off; matched $pat");
            break;
        }
    }
}

// -----------------------------
// End of phpshield initialization
// -----------------------------
// Exposed helpers for app developers:
// - PHP_FIREWALL_RESET_BRUTE($ip)          -> remove failed attempts counter for $ip
// - PHP_FIREWALL_BRUTE_GET($ip)            -> get details array for $ip
// - PHP_FIREWALL_BRUTE_RECORD_FAIL($ip)    -> record a failed attempt (internal use)
// - PHP_FIREWALL_BRUTE_BAN($ip)            -> add $ip to blacklist (with escalation)
// - PHP_FIREWALL_LOGS($msg)                -> append log line to logs.txt
// -----------------------------
