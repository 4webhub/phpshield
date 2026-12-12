<?php
/**
 * 0. FIREWALL & SECURITY
 */
require_once __DIR__ . '/phpshield/phpshield.php';
/**
 * 1. FIREWALL & SECURITY
 */
function logVisitorIP(): void {
    $logFile = __DIR__ . '/clientsIPs.log';
    $ip = trim((string)($_SERVER['REMOTE_ADDR'] ?? 'unknown'));
    if (!empty($_SERVER['HTTP_X_FORWARDED_FOR'])) {
        $ips = explode(',', (string)$_SERVER['HTTP_X_FORWARDED_FOR']);
        $candidate = trim($ips[0]);
        if (filter_var($candidate, FILTER_VALIDATE_IP) !== false) {
            $ip = $candidate;
        }
    }
    $timestamp = date('Y-m-d H:i:s');
    $userAgent = (string)($_SERVER['HTTP_USER_AGENT'] ?? 'Unknown');
    $page = (string)($_SERVER['REQUEST_URI'] ?? '/');
    $logEntry = "[$timestamp] IP: $ip - Page: $page - UA: $userAgent" . PHP_EOL;
    @file_put_contents($logFile, $logEntry, FILE_APPEND | LOCK_EX);
}
logVisitorIP();

/**
 * 2. SESSION & CONFIG
 */
$demoUrl = 'https://demo-shield.4webhub.com';
$buyUrl  = 'https://4webhub.com/en-firewall.html';

$phpFileSnippet = <<<'PHP'
<?php
// Load firewall security first at the top of your PHP entry file
require_once __DIR__ . '/phpshield/phpshield.php';
PHP;

$globalConfigSnippet = <<<'PHP'
<?php
// config.php — Global website security & DB connection

// Load firewall security first
require_once __DIR__ . '/phpshield/phpshield.php';
require_once __DIR__ . '/phpshield/headers.php';

// Database Credentials
define('DB_HOST', 'localhost');
define('DB_NAME', 'firewall_db');
define('DB_USERNAME', 'user');
define('DB_PASSWORD', 'password');

// Global PDO Connection
try {
    global $pdo;
    $dsn = "mysql:host=" . DB_HOST . ";dbname=" . DB_NAME . ";charset=utf8mb4";
    $pdo = new PDO($dsn, DB_USERNAME, DB_PASSWORD, [
        PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES   => false,
    ]);
} catch (\PDOException $e) {
    exit('Database connection failed: ' . $e->getMessage());
}
PHP;
?>
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>PHPShield Light — Functionality &amp; Setup | 4webHUB</title>
  <script src="https://cdn.tailwindcss.com"></script>
</head>
<body class="bg-slate-50 text-slate-800 antialiased">
  <div class="max-w-5xl mx-auto px-4 sm:px-8 py-10 space-y-8">

    <header class="bg-slate-900 text-white rounded-3xl p-8 sm:p-10 shadow-lg border border-slate-800">
      <div class="flex flex-wrap items-center gap-2 text-xs font-semibold uppercase tracking-wider text-orange-400 mb-3">
        <span>4webHUB</span>
        <span>&bull;</span>
        <span>PHPShield Light Edition</span>
      </div>
      <h1 class="text-3xl sm:text-4xl font-extrabold tracking-tight">PHPShield Light</h1>
      <p class="mt-3 text-slate-300 text-base sm:text-lg max-w-3xl leading-relaxed">
        A lightweight, self-hosted PHP firewall layer for controlling firewall status and default policy, protecting sensitive IPs and URLs, inspecting logs, and banning IPs—with a clear path to the Full WAF edition when you need deeper rules, risk scoring, GeoIP, threat maps, and alerts.
      </p>
      <div class="mt-6 flex flex-wrap gap-3 text-sm font-semibold">
        <a href="admin_login.php" class="px-5 py-2.5 rounded-xl bg-indigo-600 hover:bg-indigo-700 text-white transition">
          Open Admin Panel
        </a>
        <a href="<?= htmlspecialchars($demoUrl, ENT_QUOTES) ?>" target="_blank" rel="noopener noreferrer"
           class="px-5 py-2.5 rounded-xl bg-orange-500 hover:bg-orange-600 text-white transition">
          Full Version Demo
        </a>
        <a href="<?= htmlspecialchars($buyUrl, ENT_QUOTES) ?>" target="_blank" rel="noopener noreferrer"
           class="px-5 py-2.5 rounded-xl bg-emerald-600 hover:bg-emerald-700 text-white transition">
          Read About &amp; Buy Full Version
        </a>
      </div>
    </header>

    <section class="bg-white rounded-2xl p-6 sm:p-8 border border-slate-200 shadow-xs space-y-6">
      <div>
        <h2 class="text-2xl font-bold text-slate-900">Functionality (Light Edition)</h2>
        <p class="text-sm text-slate-600 mt-1">
          What PHPShield Light provides out of the box for self-hosted PHP apps and sites:
        </p>
      </div>

      <div class="grid grid-cols-1 md:grid-cols-2 gap-5 text-sm">
        <div class="p-5 rounded-2xl bg-slate-50 border border-slate-200 space-y-1.5">
          <h3 class="font-bold text-slate-900 text-base">Firewall Status &amp; Policy Controls</h3>
          <p class="text-slate-600 leading-relaxed">
            Toggle firewall state (<code>enabled</code>/<code>disabled</code>), set default policy (<code>allow</code>/<code>drop</code>), enable global protection, and toggle blocking of unusual requests via <code>firewall_settings</code> in MariaDB/MySQL.
          </p>
        </div>

        <div class="p-5 rounded-2xl bg-slate-50 border border-slate-200 space-y-1.5">
          <h3 class="font-bold text-slate-900 text-base">Protected IPs &amp; Protected URLs</h3>
          <p class="text-slate-600 leading-relaxed">
            Define protected IP addresses/CIDRs and sensitive routes/URLs (such as admin folders or webhooks) and reload configuration cleanly.
          </p>
        </div>

        <div class="p-5 rounded-2xl bg-slate-50 border border-slate-200 space-y-1.5">
          <h3 class="font-bold text-slate-900 text-base">IP Banning &amp; Blacklist</h3>
          <p class="text-slate-600 leading-relaxed">
            Ban IPs directly from logs or active connections into <code>phpshield/blacklist.json</code> and review current banned entries.
          </p>
        </div>

        <div class="p-5 rounded-2xl bg-slate-50 border border-slate-200 space-y-1.5">
          <h3 class="font-bold text-slate-900 text-base">Logs &amp; Connection Visibility</h3>
          <p class="text-slate-600 leading-relaxed">
            Read, highlight, and clear firewall logs from <code>phpshield/logs.txt</code>, check last reload timestamps, and view active TCP connections on the dashboard.
          </p>
        </div>
      </div>
    </section>

    <section class="bg-white rounded-2xl p-6 sm:p-8 border border-slate-200 shadow-xs space-y-6">
      <div>
        <h2 class="text-2xl font-bold text-slate-900">How to Use It on a Website</h2>
        <p class="text-sm text-slate-600 mt-1">
          Connect PHPShield before your main application logic runs—either in a specific PHP file or globally in your shared <code>config.php</code> / DB config file.
        </p>
      </div>

      <div class="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div class="space-y-2.5">
          <h3 class="font-bold text-slate-900 text-base">1. Include in a PHP File</h3>
          <p class="text-xs text-slate-600 leading-relaxed">
            Place this at the top of a specific PHP script or entry point so it runs first on every request to that file:
          </p>
          <pre class="bg-slate-900 text-slate-100 rounded-xl p-4 text-xs font-mono overflow-x-auto leading-relaxed"><code><?= htmlspecialchars($phpFileSnippet) ?></code></pre>
        </div>

        <div class="space-y-2.5">
          <h3 class="font-bold text-slate-900 text-base">2. Include in Global <code>config.php</code> (Whole Site)</h3>
          <p class="text-xs text-slate-600 leading-relaxed">
            Put it at the top of your global <code>config.php</code> (where your database connection lives) so every page using that config gets firewall protection and security headers:
          </p>
          <pre class="bg-slate-900 text-slate-100 rounded-xl p-4 text-xs font-mono overflow-x-auto leading-relaxed"><code><?= htmlspecialchars($globalConfigSnippet) ?></code></pre>
        </div>
      </div>

      <div class="p-4 rounded-xl bg-amber-50 border border-amber-200 text-xs text-amber-900 space-y-1">
        <div class="font-bold">Setup Checklist</div>
        <p>Ensure <code>phpshield/</code> is writable by your web server/PHP user for <code>blacklist.json</code>, <code>logs.txt</code>, and <code>firewall_reload.log</code>, and verify your database credentials in <code>config.php</code>.</p>
      </div>
    </section>

    <footer class="bg-white rounded-2xl p-6 border border-slate-200 text-xs text-slate-500 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
      <span><strong>4webHUB</strong> &bull; PHPShield Light</span>
      <span>
        Full Demo: <a href="<?= htmlspecialchars($demoUrl, ENT_QUOTES) ?>" target="_blank" rel="noopener noreferrer" class="text-indigo-600 hover:underline"><?= htmlspecialchars($demoUrl) ?></a>
        &bull;
        Full Version: <a href="<?= htmlspecialchars($buyUrl, ENT_QUOTES) ?>" target="_blank" rel="noopener noreferrer" class="text-indigo-600 hover:underline"><?= htmlspecialchars($buyUrl) ?></a>
      </span>
    </footer>
  </div>
</body>
</html>