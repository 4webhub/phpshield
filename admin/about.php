<?php
// about.php

session_start();
if (empty($_SESSION['admin_logged_in'])) {
    header('Location: admin_login.php');
    exit;
}

require_once __DIR__ . '/../config.php';
require __DIR__ . '/lang/bootstrap.php';

if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}
$csrf = $_SESSION['csrf_token'];

$demoUrl = 'https://demo-shield.4webhub.com';
$buyUrl  = 'https://4webhub.com/en-firewall.html';

$phpshieldDir  = __DIR__ . '/../phpshield';
$logFile       = $phpshieldDir . '/logs.txt';
$blacklistFile = $phpshieldDir . '/blacklist.json';
$reloadLogFile = $phpshieldDir . '/firewall_reload.log';

$phpVersion    = PHP_VERSION;
$serverSoft    = $_SERVER['SERVER_SOFTWARE'] ?? 'Web Server';
$pdoMysqlReady = extension_loaded('pdo_mysql');
$pcreReady     = extension_loaded('pcre');
$mbstringReady = extension_loaded('mbstring');
$jsonReady     = extension_loaded('json');

$bannedCount = 0;
if (is_readable($blacklistFile)) {
    $decoded = json_decode((string)file_get_contents($blacklistFile), true);
    if (is_array($decoded)) {
        $bannedCount = count($decoded);
    }
}

$logLinesCount = (is_readable($logFile) && filesize($logFile) > 0)
    ? count(file($logFile, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [])
    : 0;

$lastReloadLog = (is_readable($reloadLogFile) && $rl = file($reloadLogFile, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES))
    ? trim(end($rl)) : 'Never';
?>
<!DOCTYPE html>
<html lang="en" class="h-full">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0"/>
  <title>About PHPShield • Admin</title>
  <link href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.0/css/all.min.css" rel="stylesheet">
  <script src="https://cdn.jsdelivr.net/npm/@tailwindcss/browser@4"></script>
  <style type="text/tailwindcss">
    .sidebar-active { @apply bg-indigo-700 text-white; }
    .sidebar-hover:hover { @apply bg-indigo-500 text-white; }
    #mobileMenu { transition: transform 0.3s ease-in-out; }
    #mobileMenu.closed { transform: translateX(-100%); }
    @media (min-width: 1024px) {
      #mobileMenu.closed { transform: translateX(0) !important; }
    }
  </style>
</head>
<body class="h-full bg-gray-100 flex font-sans">

<?php require_once __DIR__ . '/header.php'; ?>

<div class="flex-1 flex flex-col w-full">

  <header class="bg-white shadow-sm border-b border-gray-200 px-4 sm:px-8 py-4 flex justify-between items-center">
    <div class="flex items-center gap-4">
      <button id="menuToggle" class="lg:hidden text-gray-700 text-2xl">
        <i class="fas fa-bars"></i>
      </button>
      <h2 class="text-2xl sm:text-3xl font-bold text-gray-800"><?= $t['about'] ?? 'About PHPShield' ?></h2>
    </div>

    <div class="flex items-center gap-3">
      <a href="dashboard.php" class="bg-gray-100 hover:bg-gray-200 text-gray-800 text-sm font-semibold px-4 py-2 rounded-lg transition">
        <i class="fas fa-tachometer-alt mr-1"></i> Dashboard
      </a>
      <a href="admin_firewall.php" class="bg-indigo-600 hover:bg-indigo-700 text-white text-sm font-semibold px-4 py-2 rounded-lg shadow transition">
        <i class="fas fa-shield-alt mr-1"></i> <?= $t['firewall'] ?? 'Firewall' ?>
      </a>
      <form method="get" class="flex items-center gap-2">
        <i class="fas fa-language text-gray-500"></i>
        <select name="ui_lang" onchange="this.form.submit()" class="border border-gray-300 rounded-lg px-3 py-2 text-sm focus:ring-2 focus:ring-indigo-500">
          <?php foreach (['en','de','es','fr','pl','pt','ua','ru'] as $code): ?>
            <option value="<?= $code ?>" <?= ($lang ?? 'en') === $code ? 'selected' : '' ?>><?= strtoupper($code) ?></option>
          <?php endforeach; ?>
        </select>
      </form>
    </div>
  </header>

  <main class="flex-1 p-4 sm:p-8 overflow-auto space-y-8">

    <!-- HERO BANNER WITH DEMO & BUY ACTIONS -->
    <section class="bg-slate-900 text-white rounded-2xl p-6 sm:p-10 shadow-lg border border-slate-800">
      <div class="flex flex-wrap items-center gap-2 text-xs font-semibold uppercase tracking-wider text-orange-400 mb-3">
        <span>4webHUB</span>
        <span>&bull;</span>
        <span>Current Panel: Light Edition</span>
        <span>&bull;</span>
        <span>Full Version: PHPShield Firewall &amp; WAF</span>
      </div>
      <h3 class="text-2xl sm:text-4xl font-extrabold tracking-tight">PHPShield Firewall &amp; WAF</h3>
      <p class="mt-3 text-slate-300 text-sm sm:text-base max-w-3xl leading-relaxed">
        You are currently using the <strong>Light</strong> edition of PHPShield. Need context-aware WAF rules, weighted IP risk scoring &amp; auto-bans, GeoIP country/route guards, honeypots, upload/flood protection, a live threat map, hit logs, and SMTP alerts? Try the live Full Version demo or read more and get the Full Version below.
      </p>

      <div class="mt-6 flex flex-wrap gap-3">
        <a href="<?= htmlspecialchars($demoUrl, ENT_QUOTES) ?>" target="_blank" rel="noopener noreferrer"
           class="inline-flex items-center gap-2 bg-orange-500 hover:bg-orange-600 text-white font-bold text-sm px-5 py-3 rounded-xl shadow transition">
          <i class="fas fa-play-circle"></i> Try Full Version Demo
        </a>
        <a href="<?= htmlspecialchars($buyUrl, ENT_QUOTES) ?>" target="_blank" rel="noopener noreferrer"
           class="inline-flex items-center gap-2 bg-emerald-600 hover:bg-emerald-700 text-white font-bold text-sm px-5 py-3 rounded-xl shadow transition">
          <i class="fas fa-shopping-cart"></i> Read About &amp; Get Full Version
        </a>
      </div>

      <div class="mt-6 flex flex-wrap gap-2 text-xs font-medium">
        <span class="px-3 py-1 rounded-full bg-slate-800 border border-slate-700 text-emerald-400">Context-Aware WAF Rules</span>
        <span class="px-3 py-1 rounded-full bg-slate-800 border border-slate-700 text-orange-300">IP Risk Scoring &amp; Auto-Bans</span>
        <span class="px-3 py-1 rounded-full bg-slate-800 border border-slate-700 text-amber-300">GeoIP, Honeypots &amp; Upload Guards</span>
        <span class="px-3 py-1 rounded-full bg-slate-800 border border-slate-700 text-sky-300">Live Threat Map &amp; Hit Logs</span>
        <span class="px-3 py-1 rounded-full bg-slate-800 border border-slate-700 text-indigo-300">Email Alerts &amp; Demo Sandbox</span>
      </div>
    </section>

    <!-- DEDICATED DEMO & GET FULL VERSION CARDS -->
    <section class="grid grid-cols-1 md:grid-cols-2 gap-6">
      <div class="bg-white rounded-2xl p-6 sm:p-8 border border-gray-200 shadow-lg flex flex-col justify-between space-y-5">
        <div class="space-y-2">
          <span class="text-xs font-bold uppercase tracking-wider text-orange-600">Interactive Sandbox</span>
          <h3 class="text-xl font-bold text-gray-900">Full Version Live Demo</h3>
          <p class="text-sm text-gray-600 leading-relaxed">
            Explore the Full Version interface, rule engine, logs, and threat tools before upgrading:
          </p>
          <p class="font-mono text-xs bg-gray-100 text-gray-800 px-3 py-2 rounded-lg break-all">
            <?= htmlspecialchars($demoUrl) ?>
          </p>
        </div>
        <div>
          <a href="<?= htmlspecialchars($demoUrl, ENT_QUOTES) ?>" target="_blank" rel="noopener noreferrer"
             class="inline-flex items-center gap-2 bg-slate-900 hover:bg-slate-800 text-white text-sm font-semibold px-4 py-2.5 rounded-lg transition">
            Open Demo <i class="fas fa-external-link-alt text-xs"></i>
          </a>
        </div>
      </div>

      <div class="bg-white rounded-2xl p-6 sm:p-8 border border-gray-200 shadow-lg flex flex-col justify-between space-y-5">
        <div class="space-y-2">
          <span class="text-xs font-bold uppercase tracking-wider text-emerald-700">Details &amp; Purchase</span>
          <h3 class="text-xl font-bold text-gray-900">Read About &amp; Buy Full Version</h3>
          <p class="text-sm text-gray-600 leading-relaxed">
            Read the full overview, check edition details, and get the Full Version of PHPShield Firewall &amp; WAF on 4webHUB:
          </p>
          <p class="font-mono text-xs bg-gray-100 text-gray-800 px-3 py-2 rounded-lg break-all">
            <?= htmlspecialchars($buyUrl) ?>
          </p>
        </div>
        <div>
          <a href="<?= htmlspecialchars($buyUrl, ENT_QUOTES) ?>" target="_blank" rel="noopener noreferrer"
             class="inline-flex items-center gap-2 bg-emerald-600 hover:bg-emerald-700 text-white text-sm font-semibold px-4 py-2.5 rounded-lg transition">
            Go to 4webHUB Firewall Page <i class="fas fa-external-link-alt text-xs"></i>
          </a>
        </div>
      </div>
    </section>

    <!-- LIGHT VS FULL EDITION COMPARISON -->
    <section class="bg-white rounded-2xl p-6 sm:p-8 border border-gray-200 shadow-lg space-y-5">
      <div class="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
        <div>
          <h3 class="text-xl sm:text-2xl font-bold text-gray-800">Light Edition (Active Here) vs. Full Edition</h3>
          <p class="text-sm text-gray-600 mt-1">Comparison between your current Light panel and the Full PHPShield WAF edition.</p>
        </div>
        <span class="inline-flex items-center px-3 py-1 rounded-full text-xs font-bold bg-amber-100 text-amber-800">
          Active: Light Edition
        </span>
      </div>

      <div class="overflow-x-auto">
        <table class="w-full text-left border-collapse text-sm">
          <thead>
            <tr class="border-b bg-gray-50 text-gray-700 text-xs uppercase">
              <th class="py-3 px-4">Feature</th>
              <th class="py-3 px-4">Light Edition (Current)</th>
              <th class="py-3 px-4">Full Edition (PHPShield WAF)</th>
            </tr>
          </thead>
          <tbody class="divide-y divide-gray-100">
            <tr>
              <td class="py-3 px-4 font-semibold text-gray-800">Firewall Status, Policy &amp; IP/URL Guards</td>
              <td class="py-3 px-4 text-emerald-700 font-medium"><i class="fas fa-check mr-1"></i> Included (<code>firewall_settings</code>)</td>
              <td class="py-3 px-4 text-emerald-700 font-medium"><i class="fas fa-check mr-1"></i> Included + granular rule engine</td>
            </tr>
            <tr>
              <td class="py-3 px-4 font-semibold text-gray-800">Manual IP Ban &amp; Log Viewer</td>
              <td class="py-3 px-4 text-emerald-700 font-medium"><i class="fas fa-check mr-1"></i> Included (<code>blacklist.json</code>, <code>logs.txt</code>)</td>
              <td class="py-3 px-4 text-emerald-700 font-medium"><i class="fas fa-check mr-1"></i> Included + hit logs, search &amp; pruning</td>
            </tr>
            <tr>
              <td class="py-3 px-4 font-semibold text-gray-800">Context &amp; Field Length Awareness</td>
              <td class="py-3 px-4 text-gray-500">Basic toggle only</td>
              <td class="py-3 px-4 text-gray-800">Short-field strict checks vs. long text/notes safety</td>
            </tr>
            <tr>
              <td class="py-3 px-4 font-semibold text-gray-800">Weighted IP Risk Scoring &amp; Rule Cache</td>
              <td class="py-3 px-4 text-gray-500">Manual IP bans</td>
              <td class="py-3 px-4 text-gray-800">Cumulative risk scores, auto-bans, custom rules &amp; compiled cache</td>
            </tr>
            <tr>
              <td class="py-3 px-4 font-semibold text-gray-800">GeoIP Country Controls &amp; Honeypots</td>
              <td class="py-3 px-4 text-gray-500">Not included</td>
              <td class="py-3 px-4 text-gray-800">MaxMind GeoIP country/route rules, honeypots &amp; upload/flood guards</td>
            </tr>
            <tr>
              <td class="py-3 px-4 font-semibold text-gray-800">Threat Map, SMTP Alerts &amp; OTP Demo</td>
              <td class="py-3 px-4 text-gray-500">Not included</td>
              <td class="py-3 px-4 text-gray-800">Live threat map events, cooldown SMTP alerts &amp; one-time-password demo login</td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>

    <!-- CORE CAPABILITIES (FULL EDITION OVERVIEW) -->
    <section class="bg-white rounded-2xl p-6 sm:p-8 border border-gray-200 shadow-lg space-y-6">
      <div>
        <h3 class="text-xl sm:text-2xl font-bold text-gray-800">Full Edition Capabilities</h3>
        <p class="text-sm text-gray-600 mt-1">
          Built for developers, site owners, and self-hosted stacks that need context-aware protection without heavy bloat or unnecessary false positives.
        </p>
      </div>

      <div class="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-5 text-sm">
        <div class="p-5 rounded-xl bg-gray-50 border border-gray-200 space-y-2">
          <h4 class="font-bold text-gray-900">Smart Context &amp; Field Length</h4>
          <p class="text-gray-600 leading-relaxed">
            Strict checks on short inputs like phones, names, emails, and dates while keeping descriptive text and customer notes safe from false positives.
          </p>
        </div>

        <div class="p-5 rounded-xl bg-gray-50 border border-gray-200 space-y-2">
          <h4 class="font-bold text-gray-900">IP Risk Scoring &amp; Auto-Bans</h4>
          <p class="text-gray-600 leading-relaxed">
            Accumulates risk scores across repeat probes and enforces temporary or permanent bans on critical exploit attempts.
          </p>
        </div>

        <div class="p-5 rounded-xl bg-gray-50 border border-gray-200 space-y-2">
          <h4 class="font-bold text-gray-900">Multi-Surface Attack Defense</h4>
          <p class="text-gray-600 leading-relaxed">
            Covers SQLi, XSS, path traversal, file inclusion, command execution, bad user agents, oversized payloads, parameter floods, unsafe uploads, and honeypots.
          </p>
        </div>

        <div class="p-5 rounded-xl bg-gray-50 border border-gray-200 space-y-2">
          <h4 class="font-bold text-gray-900">GeoIP &amp; Route Protection</h4>
          <p class="text-gray-600 leading-relaxed">
            Restricts sensitive routes or admin panels by country using MaxMind GeoIP credentials and allowed country lists alongside custom IP/URL guards.
          </p>
        </div>

        <div class="p-5 rounded-xl bg-gray-50 border border-gray-200 space-y-2">
          <h4 class="font-bold text-gray-900">Threat Map &amp; Hit Intelligence</h4>
          <p class="text-gray-600 leading-relaxed">
            Tracks rule matches, banned IPs, target paths, severity levels, visit counts, and geo-located attack events in one workspace.
          </p>
        </div>

        <div class="p-5 rounded-xl bg-gray-50 border border-gray-200 space-y-2">
          <h4 class="font-bold text-gray-900">SMTP Alerts &amp; OTP Demo Access</h4>
          <p class="text-gray-600 leading-relaxed">
            Sends severity-filtered email alerts with cooldowns to prevent inbox spam and supports safe one-time-password demo logins.
          </p>
        </div>
      </div>
    </section>

    <!-- ENVIRONMENT & REQUIREMENTS -->
    <section class="grid grid-cols-1 lg:grid-cols-2 gap-8">
      <div class="bg-white rounded-2xl p-6 sm:p-8 border border-gray-200 shadow-lg space-y-4">
        <h3 class="text-xl font-bold text-gray-800">Current Runtime &amp; Light Status</h3>
        <ul class="text-sm text-gray-700 space-y-2.5">
          <li class="flex justify-between border-b border-gray-100 pb-2">
            <span>PHP Runtime</span>
            <span class="font-mono font-semibold text-gray-900"><?= htmlspecialchars($phpVersion) ?></span>
          </li>
          <li class="flex justify-between border-b border-gray-100 pb-2">
            <span>Web Server</span>
            <span class="font-mono font-semibold text-gray-900"><?= htmlspecialchars($serverSoft) ?></span>
          </li>
          <li class="flex justify-between border-b border-gray-100 pb-2">
            <span>Required Extensions (PDO, PCRE, mbstring, JSON)</span>
            <span class="font-semibold <?= ($pdoMysqlReady && $pcreReady && $mbstringReady && $jsonReady) ? 'text-emerald-600' : 'text-amber-600' ?>">
              <?= ($pdoMysqlReady && $pcreReady && $mbstringReady && $jsonReady) ? 'All Loaded' : 'Check Extensions' ?>
            </span>
          </li>
          <li class="flex justify-between border-b border-gray-100 pb-2">
            <span>Blacklisted IPs / Log Entries</span>
            <span class="font-mono font-semibold text-gray-900"><?= $bannedCount ?> IPs / <?= $logLinesCount ?> lines</span>
          </li>
          <li class="flex justify-between">
            <span>Last Firewall Reload</span>
            <span class="font-mono text-xs text-gray-700"><?= htmlspecialchars($lastReloadLog) ?></span>
          </li>
        </ul>
      </div>

      <div class="bg-white rounded-2xl p-6 sm:p-8 border border-gray-200 shadow-lg space-y-4">
        <h3 class="text-xl font-bold text-gray-800">System Requirements &amp; Setup Flow</h3>
        <p class="text-sm text-gray-700">
          PHP <strong>8.1+</strong> (8.4 tested), <strong>MariaDB 10.6+</strong> or <strong>MySQL 8.0+</strong>, <strong>Nginx</strong> or <strong>Apache</strong> (PHP-FPM / mod_php), with <code>pdo_mysql</code>, <code>pcre</code>, <code>mbstring</code>, and <code>json</code>.
        </p>
        <ol class="text-sm text-gray-700 space-y-2 list-decimal pl-5 leading-relaxed">
          <li><strong>Upload Files:</strong> Deploy PHPShield and ensure cache, log, and storage directories are writable.</li>
          <li><strong>Import Schema &amp; Rules:</strong> Create the database and import the SQL tables and starter WAF rules.</li>
          <li><strong>Hook Into Your App:</strong> Include PHPShield early in your application entry point and configure database access.</li>
          <li><strong>Compile Cache &amp; Enable:</strong> Rebuild the WAF rule cache, set firewall/alert options, and turn on protection.</li>
        </ol>
      </div>
    </section>

    <!-- FOOTER -->
    <footer class="bg-white rounded-2xl p-6 border border-gray-200 shadow text-xs text-gray-500 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
      <span><strong>4webHUB</strong> &bull; PHPShield Firewall &amp; WAF (Light Panel + Full Edition Guide)</span>
      <span>
        Demo: <a href="<?= htmlspecialchars($demoUrl, ENT_QUOTES) ?>" target="_blank" rel="noopener noreferrer" class="text-indigo-600 hover:underline"><?= htmlspecialchars($demoUrl) ?></a>
        &bull;
        Get Full Version: <a href="<?= htmlspecialchars($buyUrl, ENT_QUOTES) ?>" target="_blank" rel="noopener noreferrer" class="text-indigo-600 hover:underline"><?= htmlspecialchars($buyUrl) ?></a>
      </span>
    </footer>

  </main>

  <?php require_once __DIR__ . '/footer.php'; ?>
</div>

<div id="overlay" class="fixed inset-0 bg-black/50 z-40 hidden lg:hidden"></div>

<script>
  const menuToggle = document.getElementById('menuToggle');
  const mobileMenu = document.getElementById('mobileMenu');
  const overlay = document.getElementById('overlay');

  menuToggle?.addEventListener('click', () => {
    mobileMenu.classList.toggle('closed');
    overlay.classList.toggle('hidden');
  });
  overlay?.addEventListener('click', () => {
    mobileMenu.classList.add('closed');
    overlay.classList.add('hidden');
  });
</script>
</body>
</html>
