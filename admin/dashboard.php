<?php
// dashboard.php

if (session_status() === PHP_SESSION_NONE) {
    session_start();
}
if (empty($_SESSION['admin_logged_in'])) {
    header('Location: admin_login.php');
    exit;
}

require_once __DIR__ . '/../config.php';
require __DIR__ . '/lang/bootstrap.php';

if (!isset($pdo) || !$pdo instanceof PDO) {
    die("Database connection (\$pdo) not found in config.php");
}

if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}
$csrf = $_SESSION['csrf_token'];

$phpshieldDir   = __DIR__ . '/../phpshield';
$logFile        = $phpshieldDir . '/logs.txt';
$blacklistFile  = $phpshieldDir . '/blacklist.json';
$reloadLogFile  = $phpshieldDir . '/firewall_reload.log';
$visitorLogFile = __DIR__ . '/../clientsIPs.log';

function _is_valid_ip($s): bool {
    return is_string($s) && filter_var($s, FILTER_VALIDATE_IP) !== false;
}

function _extract_ips_from_line(string $line): array {
    $found = [];

    if (preg_match('/\bIP:\s*([^\s\-]+)/', $line, $m)) {
        $cand = trim($m[1]);
        if (_is_valid_ip($cand)) {
            $found[] = $cand;
            return $found;
        }
    }

    $withoutUa = preg_replace('/\s+-\s+UA:.*$/', '', $line) ?? $line;

    preg_match_all('/\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b/', $withoutUa, $v4Matches);
    foreach ($v4Matches[0] ?? [] as $ip) {
        if (_is_valid_ip($ip) && !in_array($ip, $found, true)) {
            $found[] = $ip;
        }
    }

    preg_match_all('/\b(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}\b/', $withoutUa, $v6Matches);
    foreach ($v6Matches[0] ?? [] as $ip) {
        if (_is_valid_ip($ip) && !in_array($ip, $found, true)) {
            $found[] = $ip;
        }
    }

    return $found;
}

// Settings from DB
$stmt = $pdo->prepare("SELECT * FROM firewall_settings WHERE id = 1 LIMIT 1");
$stmt->execute();
$settings = $stmt->fetch(PDO::FETCH_ASSOC) ?: [];

$firewallStatus       = $settings['firewall_status'] ?? 'disabled';
$defaultPolicy        = $settings['default_policy'] ?? 'drop';
$firewallEnabled      = !empty($settings['firewall_enabled']);
$blockUnusualRequests = !empty($settings['block_unusual_requests']);

// Banned IPs from blacklist.json
$bannedList = [];
if (is_readable($blacklistFile)) {
    $decoded = json_decode((string)file_get_contents($blacklistFile), true);
    if (is_array($decoded)) {
        foreach ($decoded as $key => $entry) {
            $ip = null;
            $meta = null;
            if (_is_valid_ip($key)) {
                $ip = $key;
                $meta = is_array($entry) ? $entry : null;
            } elseif (is_string($entry) && _is_valid_ip($entry)) {
                $ip = $entry;
            } elseif (is_array($entry) && !empty($entry['ip']) && _is_valid_ip($entry['ip'])) {
                $ip = $entry['ip'];
                $meta = $entry;
            }
            if ($ip) {
                $expires = 'Permanent';
                $banUntil = is_array($meta) ? ($meta['ban_until'] ?? 0) : 0;
                if (!empty($banUntil) && (int)$banUntil > 0) {
                    $expires = date('Y-m-d H:i', (int)$banUntil);
                }
                $reason = 'Blacklisted';
                if (is_array($meta)) {
                    if (!empty($meta['meta']['reason'])) {
                        $reason = (string)$meta['meta']['reason'];
                    } elseif (!empty($meta['reason'])) {
                        $reason = (string)$meta['reason'];
                    }
                }
                $bannedList[] = ['ip' => $ip, 'reason' => $reason, 'expires' => $expires];
            }
        }
    }
}

// Active TCP connections
$connections = [];
if (function_exists('shell_exec')) {
    $out = @shell_exec('ss -tupn state established 2>/dev/null');
    if ($out) {
        $lines = explode("\n", trim($out));
        array_shift($lines);
        foreach ($lines as $line) {
            $parts = preg_split('/\s+/', trim($line));
            if (count($parts) >= 5) {
                $connections[] = [
                    'proto'  => strtoupper($parts[0] ?? 'tcp'),
                    'local'  => $parts[3] ?? '',
                    'remote' => $parts[4] ?? '',
                    'state'  => 'ESTABLISHED',
                ];
                if (count($connections) >= 25) break;
            }
        }
    }
}
if (empty($connections) && is_readable('/proc/net/tcp')) {
    $lines = file('/proc/net/tcp', FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [];
    array_shift($lines);
    foreach ($lines as $line) {
        $cols = preg_split('/\s+/', trim($line));
        if (count($cols) < 4 || ($cols[3] ?? '') !== '01') continue;
        $fmt = function (string $hexEndpoint): string {
            [$ipHex, $portHex] = explode(':', $hexEndpoint);
            $bytes = array_reverse(str_split($ipHex, 2));
            $ip = inet_ntop(hex2bin(implode('', $bytes))) ?: $ipHex;
            return $ip . ':' . hexdec($portHex);
        };
        $connections[] = [
            'proto'  => 'TCP',
            'local'  => $fmt($cols[1]),
            'remote' => $fmt($cols[2]),
            'state'  => 'ESTABLISHED',
        ];
        if (count($connections) >= 25) break;
    }
}

// Visitor connection logs from ../clientsIPs.log
$visitorLogLines = (is_readable($visitorLogFile) && filesize($visitorLogFile) > 0)
    ? array_slice(array_reverse(file($visitorLogFile, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: []), 0, 30)
    : [];

// Firewall logs from ../phpshield/logs.txt
$logLines = (is_readable($logFile) && filesize($logFile) > 0)
    ? array_slice(array_reverse(file($logFile, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: []), 0, 20)
    : [];

$lastReloadLog = (is_readable($reloadLogFile) && $rl = file($reloadLogFile, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES))
    ? trim(end($rl)) : 'Never';
?>
<!DOCTYPE html>
<html lang="en" class="h-full">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0"/>
  <title>Dashboard • Firewall Admin</title>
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
      <h2 class="text-2xl sm:text-3xl font-bold text-gray-800"><?= htmlspecialchars((string)($t['dashboard'] ?? 'Dashboard'), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?></h2>
    </div>
    <a href="admin_firewall.php" class="bg-indigo-600 hover:bg-indigo-700 text-white text-sm font-semibold px-4 py-2 rounded-lg shadow transition">
      <i class="fas fa-shield-alt mr-1"></i> <?= htmlspecialchars((string)($t['firewall'] ?? 'Firewall Settings'), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?>
    </a>
  </header>

  <main class="flex-1 p-4 sm:p-8 overflow-auto space-y-8">

    <div class="grid grid-cols-1 sm:grid-cols-3 gap-6">
      <div class="bg-white rounded-xl shadow p-6 border-l-4 <?= ($firewallEnabled && $firewallStatus === 'enabled') ? 'border-emerald-500' : 'border-red-500' ?>">
        <div class="text-sm text-gray-500">Firewall</div>
        <div class="mt-1 text-2xl font-bold text-gray-800"><?= strtoupper(htmlspecialchars((string)$firewallStatus, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8')) ?> (<?= strtoupper(htmlspecialchars((string)$defaultPolicy, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8')) ?>)</div>
      </div>
      <div class="bg-white rounded-xl shadow p-6 border-l-4 border-red-600">
        <div class="text-sm text-gray-500">Banned IPs</div>
        <div class="mt-1 text-2xl font-bold text-gray-800"><?= count($bannedList) ?></div>
      </div>
      <div class="bg-white rounded-xl shadow p-6 border-l-4 border-indigo-600">
        <div class="text-sm text-gray-500">Active Connections</div>
        <div class="mt-1 text-2xl font-bold text-gray-800"><?= count($connections) ?></div>
      </div>
    </div>

    <div class="grid grid-cols-1 lg:grid-cols-2 gap-8">
      <!-- CONNECTIONS -->
      <div class="bg-white rounded-xl shadow-lg p-6">
        <h3 class="text-xl font-bold text-gray-800 mb-4"><i class="fas fa-network-wired text-indigo-600 mr-2"></i>Active Connections</h3>
        <div class="overflow-x-auto">
          <table class="w-full text-left text-sm font-mono">
            <thead>
              <tr class="border-b bg-gray-50 text-gray-600 text-xs uppercase">
                <th class="py-2 px-3">Proto</th>
                <th class="py-2 px-3">Local</th>
                <th class="py-2 px-3">Remote</th>
                <th class="py-2 px-3">Ban</th>
              </tr>
            </thead>
            <tbody class="divide-y divide-gray-100">
              <?php if (empty($connections)): ?>
                <tr><td colspan="4" class="py-6 text-center text-gray-500 font-sans italic">No active TCP connections found.</td></tr>
              <?php else: ?>
                <?php foreach ($connections as $c): ?>
                  <?php $ip = trim(preg_replace('/:\d+$/', '', trim((string)$c['remote'], '[]')), '[]'); ?>
                  <tr>
                    <td class="py-2 px-3 font-sans font-semibold text-indigo-700"><?= htmlspecialchars((string)$c['proto'], ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?></td>
                    <td class="py-2 px-3"><?= htmlspecialchars((string)$c['local'], ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?></td>
                    <td class="py-2 px-3"><?= htmlspecialchars((string)$c['remote'], ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?></td>
                    <td class="py-2 px-3 font-sans">
                      <?php if (_is_valid_ip($ip) && !in_array($ip, ['127.0.0.1', '::1'], true)): ?>
                        <button class="ban-ip bg-red-600 hover:bg-red-700 text-white text-xs px-2.5 py-1 rounded cursor-pointer" data-ip="<?= htmlspecialchars($ip, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?>">Ban IP</button>
                      <?php else: ?>
                        <span class="text-gray-400">—</span>
                      <?php endif; ?>
                    </td>
                  </tr>
                <?php endforeach; ?>
              <?php endif; ?>
            </tbody>
          </table>
        </div>
      </div>

      <!-- BANNED IPS -->
      <div class="bg-white rounded-xl shadow-lg p-6">
        <h3 class="text-xl font-bold text-gray-800 mb-4"><i class="fas fa-ban text-red-600 mr-2"></i><?= htmlspecialchars((string)($t['banned_ips'] ?? 'Banned IPs'), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?></h3>
        <?php if (empty($bannedList)): ?>
          <p class="text-gray-500 italic text-sm">No banned IPs yet.</p>
        <?php else: ?>
          <div class="flex flex-wrap gap-2">
            <?php foreach ($bannedList as $b): ?>
              <div class="bg-red-100 text-red-800 px-3 py-1.5 rounded-full text-xs font-medium">
                <span class="font-mono font-bold"><?= htmlspecialchars((string)$b['ip'], ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?></span>
                <span class="ml-1 opacity-80">(<?= htmlspecialchars((string)$b['reason'], ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?> • <?= htmlspecialchars((string)$b['expires'], ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?>)</span>
              </div>
            <?php endforeach; ?>
          </div>
        <?php endif; ?>
        <p class="text-xs text-gray-500 font-mono mt-6">Last reload: <?= htmlspecialchars((string)$lastReloadLog, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?></p>
      </div>
    </div>

    <!-- CLIENT CONNECTION LOGS (/clientsIPs.log) -->
    <div class="bg-white rounded-xl shadow-lg p-6 sm:p-8">
      <div class="flex flex-wrap justify-between items-center gap-2 mb-4">
        <h3 class="text-2xl font-bold text-gray-800 flex items-center gap-3">
          <i class="fas fa-users text-indigo-600"></i> Client Connection Logs (<span class="font-mono text-base">/clientsIPs.log</span>)
        </h3>
        <span class="text-xs font-mono text-gray-500">clientsIPs.log</span>
      </div>

      <div class="bg-gray-50 rounded-lg p-4 max-h-96 overflow-y-auto font-mono text-sm border">
        <?php if (empty($visitorLogLines)): ?>
          <p class="text-gray-500 italic text-center py-6">No entries in clientsIPs.log yet.</p>
        <?php else: ?>
          <?php foreach ($visitorLogLines as $line): ?>
            <?php
              $ips = _extract_ips_from_line($line);
              $safe = htmlspecialchars($line, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
              $safe = preg_replace('/\[(.+?)\]/', '<span class="text-blue-600 font-bold">[$1]</span>', $safe);
              $safe = preg_replace('/\bIP:\s*([0-9a-fA-F:\.]+)/', 'IP: <span class="text-indigo-700 font-bold">$1</span>', $safe);
            ?>
            <div class="py-3 border-b border-gray-200 last:border-b-0 flex flex-col sm:flex-row justify-between items-start sm:items-center gap-3">
              <div class="flex-1 text-xs sm:text-sm break-all"><?= $safe ?></div>
              <?php if (!empty($ips)): ?>
                <div class="flex gap-2 flex-wrap shrink-0">
                  <?php foreach ($ips as $ip): ?>
                    <button class="ban-ip bg-red-600 hover:bg-red-700 text-white text-xs px-3 py-1.5 rounded-lg shadow transition cursor-pointer" data-ip="<?= htmlspecialchars($ip, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?>">
                      Ban IP <?= htmlspecialchars($ip, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?>
                    </button>
                  <?php endforeach; ?>
                </div>
              <?php endif; ?>
            </div>
          <?php endforeach; ?>
        <?php endif; ?>
      </div>
    </div>

    <!-- FIREWALL LOGS AT BOTTOM -->
    <div class="bg-white rounded-xl shadow-lg p-6 sm:p-8">
      <div class="flex justify-between items-center mb-4">
        <h3 class="text-2xl font-bold text-gray-800 flex items-center gap-3">
          <i class="fas fa-file-alt text-red-600"></i> <?= htmlspecialchars((string)($t['firewall_logs'] ?? 'Firewall Logs'), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?>
        </h3>
        <a href="firewall.php" class="text-sm text-indigo-600 hover:underline font-semibold">Manage in Firewall</a>
      </div>

      <div class="bg-gray-50 rounded-lg p-4 max-h-96 overflow-y-auto font-mono text-sm border">
        <?php if (empty($logLines)): ?>
          <p class="text-gray-500 italic text-center py-6">No Logs available</p>
        <?php else: ?>
          <?php foreach ($logLines as $line): ?>
            <?php
              $ips = _extract_ips_from_line($line);
              $safe = htmlspecialchars($line, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
              $safe = preg_replace('/\[(.+?)\]/', '<span class="text-blue-600 font-bold">[$1]</span>', $safe);
              $safe = preg_replace('/\b(BLOCKED)\b/', '<span class="text-red-600 font-bold">$1</span>', $safe);
              $safe = preg_replace('/\b(ALLOWED)\b/', '<span class="text-green-600 font-bold">$1</span>', $safe);
              $safe = preg_replace('/\b(ALERT)\b/', '<span class="text-yellow-600 font-bold">$1</span>', $safe);
            ?>
            <div class="py-3 border-b border-gray-200 last:border-b-0 flex flex-col sm:flex-row justify-between items-start sm:items-center gap-3">
              <div class="flex-1 text-xs sm:text-sm break-all"><?= $safe ?></div>
              <?php if (!empty($ips)): ?>
                <div class="flex gap-2 flex-wrap shrink-0">
                  <?php foreach ($ips as $ip): ?>
                    <button class="ban-ip bg-red-600 hover:bg-red-700 text-white text-xs px-3 py-1.5 rounded-lg shadow transition cursor-pointer" data-ip="<?= htmlspecialchars($ip, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?>">
                      Ban IP <?= htmlspecialchars($ip, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?>
                    </button>
                  <?php endforeach; ?>
                </div>
              <?php endif; ?>
            </div>
          <?php endforeach; ?>
        <?php endif; ?>
      </div>
    </div>

  </main>

  <?php require_once __DIR__ . '/footer.php'; ?>
</div>

<div id="overlay" class="fixed inset-0 bg-black/50 z-40 hidden lg:hidden"></div>

<script src="https://code.jquery.com/jquery-3.7.1.min.js"></script>
<script src="https://cdn.jsdelivr.net/npm/sweetalert2@11"></script>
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

  $(document).on('click', '.ban-ip', function(){
    const ip = $(this).data('ip');
    $.post('firewall_save.php', {
      action: 'ban_ip',
      ip: ip,
      csrf: '<?= htmlspecialchars($csrf, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?>'
    }, function(r){
      if (!r || r.status !== 'ok') {
        Swal.fire('Error', (r && r.msg) ? r.msg : 'Could not ban IP.', 'error');
        return;
      }
      Swal.fire('Banned!', r.msg || 'IP added to blacklist.', 'success').then(() => location.reload());
    }, 'json').fail(function(){
      Swal.fire('Error', 'Request to firewall_save.php failed.', 'error');
    });
  });

  setTimeout(() => location.reload(), 60000);
</script>
</body>
</html>
