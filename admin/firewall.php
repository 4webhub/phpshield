<?php
// firewall.php

session_start();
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

$phpshieldDir  = __DIR__ . '/../phpshield';
$logFile       = $phpshieldDir . '/logs.txt';
$blacklistFile = $phpshieldDir . '/blacklist.json';
$reloadLogFile = $phpshieldDir . '/firewall_reload.log';

function _is_valid_ip($s): bool {
    return is_string($s) && filter_var($s, FILTER_VALIDATE_IP) !== false;
}

function _ensure_phpshield_dir(string $dir): bool {
    if (is_dir($dir)) {
        return true;
    }
    return @mkdir($dir, 0775, true);
}

// Handle AJAX POST actions directly in firewall.php
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action'])) {
    header('Content-Type: application/json; charset=utf-8');

    $token = (string)($_POST['csrf'] ?? '');
    if (!hash_equals($csrf, $token)) {
        echo json_encode(['status' => 'error', 'msg' => 'Invalid CSRF token.']);
        exit;
    }

    $action = (string)$_POST['action'];

    if ($action === 'update_firewall_general') {
        $status   = in_array($_POST['firewall_status'] ?? '', ['enabled', 'disabled'], true) ? $_POST['firewall_status'] : 'disabled';
        $policy   = in_array($_POST['default_policy'] ?? '', ['allow', 'drop'], true) ? $_POST['default_policy'] : 'drop';
        $enabled  = !empty($_POST['firewall_enabled']) ? 1 : 0;
        $unusual  = !empty($_POST['block_unusual_requests']) ? 1 : 0;
        $protIp   = trim((string)($_POST['protection_ip'] ?? ''));
        $protUrl  = trim((string)($_POST['protection_url'] ?? ''));

        try {
            $stmt = $pdo->prepare("
                UPDATE firewall_settings
                SET firewall_status = :status,
                    default_policy = :policy,
                    firewall_enabled = :enabled,
                    block_unusual_requests = :unusual,
                    protection_ip = :prot_ip,
                    protection_url = :prot_url
                WHERE id = 1
            ");
            $stmt->execute([
                ':status'   => $status,
                ':policy'   => $policy,
                ':enabled'  => $enabled,
                ':unusual'  => $unusual,
                ':prot_ip'  => $protIp,
                ':prot_url' => $protUrl,
            ]);
            echo json_encode(['status' => 'ok', 'msg' => 'Firewall configuration updated successfully.']);
        } catch (Throwable $e) {
            echo json_encode(['status' => 'error', 'msg' => 'Database error: ' . $e->getMessage()]);
        }
        exit;
    }

    if ($action === 'clear_logs') {
        if (!_ensure_phpshield_dir($phpshieldDir)) {
            echo json_encode(['status' => 'error', 'msg' => 'Cannot create phpshield directory. Check permissions.']);
            exit;
        }
        if (@file_put_contents($logFile, '', LOCK_EX) === false) {
            echo json_encode(['status' => 'error', 'msg' => 'Cannot clear logs.txt. Check file permissions.']);
            exit;
        }
        echo json_encode(['status' => 'ok', 'msg' => 'Firewall logs cleared.']);
        exit;
    }

    if ($action === 'ban_ip') {
        $ip = trim((string)($_POST['ip'] ?? ''));
        if (!_is_valid_ip($ip)) {
            echo json_encode(['status' => 'error', 'msg' => 'Invalid IP address.']);
            exit;
        }
        if (!_ensure_phpshield_dir($phpshieldDir)) {
            echo json_encode(['status' => 'error', 'msg' => 'Cannot create phpshield directory. Check permissions.']);
            exit;
        }

        $list = [];
        if (is_readable($blacklistFile)) {
            $raw = @file_get_contents($blacklistFile);
            if ($raw !== false && trim($raw) !== '') {
                $decoded = json_decode($raw, true);
                if (is_array($decoded)) {
                    $list = $decoded;
                }
            }
        }

        $list[$ip] = [
            'ip'        => $ip,
            'reason'    => 'Banned via admin panel',
            'banned_at' => time(),
        ];

        $json = json_encode($list, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
        if ($json === false || @file_put_contents($blacklistFile, $json . PHP_EOL, LOCK_EX) === false) {
            echo json_encode(['status' => 'error', 'msg' => 'Failed to write blacklist.json. Check folder/file permissions.']);
            exit;
        }

        echo json_encode(['status' => 'ok', 'msg' => "IP {$ip} added to blacklist.json."]);
        exit;
    }

    if ($action === 'reload_firewall') {
        if (!_ensure_phpshield_dir($phpshieldDir)) {
            echo json_encode(['status' => 'error', 'msg' => 'Cannot create phpshield directory. Check permissions.']);
            exit;
        }
        $adminUser = $_SESSION['admin_username'] ?? 'admin';
        $entry = '[' . date('Y-m-d H:i:s') . '] Firewall reloaded by ' . $adminUser;
        if (@file_put_contents($reloadLogFile, $entry . PHP_EOL, FILE_APPEND | LOCK_EX) === false) {
            echo json_encode(['status' => 'error', 'msg' => 'Failed to write firewall_reload.log. Check permissions.']);
            exit;
        }
        echo json_encode(['status' => 'ok', 'msg' => 'Firewall reload recorded.']);
        exit;
    }

    echo json_encode(['status' => 'error', 'msg' => 'Unknown action.']);
    exit;
}

// Fetch settings using PDO
$stmt = $pdo->prepare("SELECT * FROM firewall_settings WHERE id = 1 LIMIT 1");
$stmt->execute();
$settings = $stmt->fetch(PDO::FETCH_ASSOC) ?: [];

$firewallStatus       = $settings['firewall_status'] ?? 'disabled';
$defaultPolicy        = $settings['default_policy'] ?? 'drop';
$firewallEnabled      = !empty($settings['firewall_enabled']);
$blockUnusualRequests = !empty($settings['block_unusual_requests']);
$protectionIp         = $settings['protection_ip'] ?? '';
$protectionUrl        = $settings['protection_url'] ?? '';

$lastReloadLog = (is_readable($reloadLogFile) && $lines = file($reloadLogFile, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES))
    ? trim(end($lines)) : 'Never';
?>
<!DOCTYPE html>
<html lang="en" class="h-full">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0"/>
  <title>Firewall • Admin</title>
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
      <h2 class="text-2xl sm:text-3xl font-bold text-gray-800"><?= $t['firewall'] ?? 'Firewall' ?></h2>
    </div>
    <form method="get" class="flex items-center gap-2">
      <i class="fas fa-language text-gray-500"></i>
      <select name="ui_lang" onchange="this.form.submit()" class="border border-gray-300 rounded-lg px-3 py-2 text-sm focus:ring-2 focus:ring-indigo-500">
        <option value="en" <?= ($lang ?? 'en')==='en'?'selected':'' ?>>EN</option>
        <option value="de" <?= ($lang ?? 'en')==='de'?'selected':'' ?>>DE</option>
        <option value="es" <?= ($lang ?? 'en')==='es'?'selected':'' ?>>ES</option>
      </select>
    </form>
  </header>

  <main class="flex-1 p-4 sm:p-8 overflow-auto">

    <!-- FIREWALL SETTINGS -->
    <div class="bg-white rounded-xl shadow-lg p-6 sm:p-8 mb-8">
      <h3 class="text-2xl font-bold mb-8 text-gray-800 flex items-center gap-3">
        <i class="fas fa-cog text-indigo-600"></i> <?= $t['firewall_configuration'] ?? 'Firewall Configuration' ?>
      </h3>
      <form id="firewallForm">
        <input type="hidden" name="csrf" value="<?= htmlspecialchars($csrf) ?>">
        <input type="hidden" name="action" value="update_firewall_general">

        <div class="grid grid-cols-1 md:grid-cols-2 gap-6 mb-8">
          <div>
            <label class="block text-lg font-semibold mb-3"><?= $t['firewall_status'] ?? 'Firewall Status' ?></label>
            <select name="firewall_status" class="w-full border border-gray-300 rounded-lg px-5 py-4 text-lg focus:ring-4 focus:ring-indigo-200 focus:border-indigo-500">
              <option value="enabled" <?= $firewallStatus === 'enabled' ? 'selected' : '' ?>><?= $t['enabled'] ?? 'Enabled' ?></option>
              <option value="disabled" <?= $firewallStatus === 'disabled' ? 'selected' : '' ?>><?= $t['disabled'] ?? 'Disabled' ?></option>
            </select>
          </div>
          <div>
            <label class="block text-lg font-semibold mb-3"><?= $t['default_policy'] ?? 'Default Policy' ?></label>
            <select name="default_policy" class="w-full border border-gray-300 rounded-lg px-5 py-4 text-lg focus:ring-4 focus:ring-indigo-200 focus:border-indigo-500">
              <option value="allow" <?= $defaultPolicy === 'allow' ? 'selected' : '' ?>><?= $t['allow'] ?? 'Allow' ?></option>
              <option value="drop"  <?= $defaultPolicy === 'drop'  ? 'selected' : '' ?>><?= $t['drop'] ?? 'Drop' ?></option>
            </select>
          </div>
        </div>

        <div class="space-y-5 mb-8">
          <label class="flex items-center gap-4 text-lg cursor-pointer">
            <input type="checkbox" name="firewall_enabled" <?= $firewallEnabled ? 'checked' : '' ?> class="w-6 h-6 text-indigo-600 rounded focus:ring-indigo-500">
            <span class="font-medium"><?= $t['firewall_globally_enabled'] ?? 'Firewall Globally Enabled' ?></span>
          </label>
          <label class="flex items-center gap-4 text-lg cursor-pointer">
            <input type="checkbox" name="block_unusual_requests" <?= $blockUnusualRequests ? 'checked' : '' ?> class="w-6 h-6 text-indigo-600 rounded focus:ring-indigo-500">
            <span class="font-medium"><?= $t['block_unusual_requests'] ?? 'Block Unusual Requests' ?></span>
          </label>
        </div>

        <div class="grid grid-cols-1 md:grid-cols-2 gap-6">
          <div>
            <label class="block text-lg font-semibold mb-3"><?= $t['protected_ips'] ?? 'Protected IPs' ?></label>
            <textarea name="protection_ip" rows="6" class="w-full border border-gray-300 rounded-lg p-4 font-mono text-sm focus:ring-4 focus:ring-indigo-200"><?= htmlspecialchars($protectionIp) ?></textarea>
            <p class="text-sm text-gray-500 mt-2"><?= $t['example'] ?? 'Example' ?>: 192.168.1.100, 10.0.0.5</p>
          </div>
          <div>
            <label class="block text-lg font-semibold mb-3"><?= $t['protected_urls'] ?? 'Protected URLs' ?></label>
            <textarea name="protection_url" rows="6" class="w-full border border-gray-300 rounded-lg p-4 font-mono text-sm focus:ring-4 focus:ring-indigo-200"><?= htmlspecialchars($protectionUrl) ?></textarea>
            <p class="text-sm text-gray-500 mt-2"><?= $t['example'] ?? 'Example' ?>: /superadm/, /webhook_stripe.php</p>
          </div>
        </div>

        <div class="flex flex-col sm:flex-row gap-4 mt-10">
          <button type="submit" class="bg-gradient-to-r from-green-600 to-emerald-600 hover:from-green-700 hover:to-emerald-700 text-white font-bold py-4 px-10 rounded-xl shadow-lg transition transform hover:scale-105">
            <?= $t['save_settings'] ?? 'Save Settings' ?>
          </button>
          <button type="button" id="reloadFirewall" class="bg-gradient-to-r from-yellow-500 to-orange-500 hover:from-yellow-600 hover:to-orange-600 text-white font-bold py-4 px-10 rounded-xl shadow-lg transition transform hover:scale-105">
            <?= $t['reload_firewall'] ?? 'Reload Firewall' ?>
          </button>
        </div>
      </form>
    </div>

    <!-- LOGS + BANS -->
    <div class="grid grid-cols-1 lg:grid-cols-2 gap-8">
      <div class="bg-white rounded-xl shadow-lg p-6 sm:p-8">
        <div class="flex justify-between items-center mb-6">
          <h3 class="text-2xl font-bold text-gray-800 flex items-center gap-3">
            <i class="fas fa-file-alt text-red-600"></i> <?= $t['firewall_logs'] ?? 'Firewall Logs' ?>
          </h3>
          <button id="clearLogs" class="bg-red-600 hover:bg-red-700 text-white font-bold py-2 px-6 rounded-lg shadow transition">
            <?= $t['clear_logs'] ?? 'Clear Logs' ?>
          </button>
        </div>
        <div class="bg-gray-50 rounded-lg p-5 max-h-96 overflow-y-auto font-mono text-sm border">
          <?php
          if (file_exists($logFile) && filesize($logFile) > 0) {
              $lines = array_reverse(file($logFile, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES));
              foreach ($lines as $line) {
                  preg_match_all('/\b\d{1,3}(\.\d{1,3}){3}\b/', $line, $m);
                  $ips = array_unique($m[0]);

                  $safeLine = htmlspecialchars($line);
                  $safeLine = preg_replace('/\[(.+?)\]/', '<span class="text-blue-600 font-bold">[$1]</span>', $safeLine);
                  $safeLine = preg_replace('/\b(BLOCKED)\b/', '<span class="text-red-600 font-bold">$1</span>', $safeLine);
                  $safeLine = preg_replace('/\b(ALLOWED)\b/', '<span class="text-green-600 font-bold">$1</span>', $safeLine);
                  $safeLine = preg_replace('/\b(ALERT)\b/', '<span class="text-yellow-600 font-bold">$1</span>', $safeLine);

                  echo '<div class="py-3 border-b border-gray-200 flex flex-col sm:flex-row justify-between items-start sm:items-center gap-3">';
                  echo '<div class="flex-1 text-xs sm:text-sm break-all">' . $safeLine . '</div>';
                  if ($ips) {
                      echo '<div class="flex gap-2 flex-wrap">';
                      foreach ($ips as $ip) {
                          echo '<button class="ban-ip bg-red-600 hover:bg-red-700 text-white text-xs px-3 py-1.5 rounded-lg shadow transition" data-ip="'.htmlspecialchars($ip).'">Ban '.htmlspecialchars($ip).'</button>';
                      }
                      echo '</div>';
                  }
                  echo '</div>';
              }
          } else {
              echo '<p class="text-gray-500 italic text-center py-8">No Logs available</p>';
          }
          ?>
        </div>
      </div>

      <div class="space-y-8">
        <div class="bg-white rounded-xl shadow-lg p-8">
          <h3 class="text-2xl font-bold mb-6 text-gray-800"><?= $t['banned_ips'] ?? 'Banned IPs' ?></h3>
          <div class="flex flex-wrap gap-3">
            <?php
            if (file_exists($blacklistFile)) {
                $content = @file_get_contents($blacklistFile);
                $bannedIps = @json_decode($content, true);

                if (!is_array($bannedIps) || empty($bannedIps)) {
                    echo '<div class="text-gray-500 italic">No banned IPs yet.</div>';
                } else {
                    echo '<div class="flex flex-wrap gap-2">';
                    foreach ($bannedIps as $key => $entry) {
                        $ip = null;
                        $meta = null;

                        if (_is_valid_ip($key)) {
                            $ip = $key;
                            $meta = $entry;
                        } elseif (is_string($entry) && _is_valid_ip($entry)) {
                            $ip = $entry;
                        } elseif (is_array($entry)) {
                            if (!empty($entry['ip']) && _is_valid_ip($entry['ip'])) {
                                $ip = $entry['ip'];
                                $meta = $entry;
                            } else {
                                foreach ($entry as $k => $v) {
                                    if (_is_valid_ip($k)) { $ip = $k; $meta = $v; break; }
                                }
                                if (!$ip) {
                                    $ip = json_encode($entry, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
                                }
                            }
                        } else {
                            $ip = (string)$key;
                            $meta = $entry;
                        }

                        $label = htmlspecialchars($ip, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
                        $subtitle = '';
                        if (is_array($meta)) {
                            if (!empty($meta['ban_until']) && (int)$meta['ban_until'] > 0) {
                                $subtitle = 'Expires: ' . date('Y-m-d H:i', (int)$meta['ban_until']);
                            } elseif (!empty($meta['reason'])) {
                                $subtitle = htmlspecialchars($meta['reason'], ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
                            }
                        }

                        echo '<div class="flex items-center bg-red-200 text-red-800 px-3 py-1 rounded-full text-sm font-medium shadow-sm">';
                        echo '<span class="mr-2">' . $label . '</span>';
                        if ($subtitle) {
                            echo '<span class="text-xs text-red-700/80 ml-2 bg-red-100 px-2 py-0.5 rounded">' . $subtitle . '</span>';
                        }
                        echo '</div>';
                    }
                    echo '</div>';
                }
            } else {
                echo '<div class="text-gray-500 italic">No blacklist file found.</div>';
            }
            ?>
          </div>
        </div>

        <div class="bg-gradient-to-br from-indigo-50 to-purple-50 rounded-xl shadow-lg p-8">
          <h3 class="text-2xl font-bold mb-4 text-indigo-800"><?= $t['last_firewall_reload'] ?? 'Last Firewall Reload' ?></h3>
          <p class="font-mono text-indigo-700"><?= htmlspecialchars($lastReloadLog) ?></p>
        </div>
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

  $(function(){
    $('#firewallForm').on('submit', function(e){
      e.preventDefault();
      Swal.fire({
        title: 'Saving...',
        text: 'Applying new firewall settings...',
        allowOutsideClick: false,
        showConfirmButton: false,
        didOpen: () => { Swal.showLoading(); }
      });

      $.ajax({
        url: 'firewall.php',
        type: 'POST',
        data: $(this).serialize(),
        dataType: 'json',
        timeout: 15000,
        success: function(r){
          Swal.close();
          if (r.status === 'ok') {
            Swal.fire({ icon: 'success', title: 'Saved!', text: r.msg || 'Firewall configuration updated successfully.', timer: 2500, showConfirmButton: false });
          } else {
            Swal.fire({ icon: 'error', title: 'Error', text: r.msg || 'Failed to save settings.' });
          }
        },
        error: function(xhr){
          Swal.close();
          console.error(xhr.responseText);
          Swal.fire({ icon: 'error', title: 'Connection Error', text: 'Could not reach server or save settings.' });
        }
      });
    });

    $('#reloadFirewall').click(function(){
      Swal.fire({
        title: 'Reload Firewall?',
        text: 'This will apply the latest configuration and restart the firewall service.',
        icon: 'question',
        showCancelButton: true,
        confirmButtonColor: '#f59e0b',
        confirmButtonText: 'Yes, Reload Now',
        cancelButtonText: 'Cancel'
      }).then((result) => {
        if (result.isConfirmed) {
          Swal.fire({
            title: 'Reloading...',
            text: 'Please wait while the firewall is restarted',
            allowOutsideClick: false,
            showConfirmButton: false,
            didOpen: () => { Swal.showLoading(); }
          });

          $.ajax({
            url: 'firewall.php',
            type: 'POST',
            data: {action: 'reload_firewall', csrf: '<?= $csrf ?>'},
            dataType: 'json',
            timeout: 15000,
            success: function(r){
              Swal.close();
              if (r.status === 'ok') {
                Swal.fire({ icon: 'success', title: 'Firewall Reloaded!', text: r.msg || 'The latest configuration has been applied.', timer: 2500, showConfirmButton: false });
              } else {
                Swal.fire({ icon: 'error', title: 'Reload Failed', text: r.msg || 'Could not reload the firewall.' });
              }
            },
            error: function(){
              Swal.close();
              Swal.fire({ icon: 'error', title: 'Reload Failed', text: 'Could not reload the firewall. Please check logs.' });
            }
          });
        }
      });
    });

    $('#clearLogs').click(function(){
      Swal.fire({title: 'Clear all logs?', icon: 'warning', showCancelButton: true, confirmButtonText: 'Yes, delete!'}).then((result) => {
        if (result.isConfirmed) {
          $.post('firewall.php', {action:'clear_logs', csrf:'<?= $csrf ?>'}, function(r){
            if (r.status === 'ok') {
              location.reload();
            } else {
              Swal.fire('Error', r.msg || 'Could not clear logs.', 'error');
            }
          }, 'json').fail(function(){
            Swal.fire('Error', 'Request failed.', 'error');
          });
        }
      });
    });

    $(document).on('click', '.ban-ip', function(){
      const ip = $(this).data('ip');
      $.post('firewall.php', {action:'ban_ip', ip:ip, csrf:'<?= $csrf ?>'}, function(r){
        if (r.status === 'ok') {
          Swal.fire('Banned!', r.msg, 'success').then(() => location.reload());
        } else {
          Swal.fire('Error', r.msg || 'Could not ban IP.', 'error');
        }
      }, 'json').fail(function(){
        Swal.fire('Error', 'Request failed.', 'error');
      });
    });
  });

  setTimeout(() => location.reload(), 60000);
</script>
</body>
</html>
