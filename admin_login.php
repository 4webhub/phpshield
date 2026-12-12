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
ob_start();
session_start();
require_once __DIR__ . '/config.php';

$error = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $username = trim($_POST['username'] ?? '');
    $password = $_POST['password'] ?? '';

    if (!$username || !$password) {
        $error = "Please enter username and password";
    } else {
        try {
            global $pdo;
            $stmt = $pdo->prepare("SELECT password_hash FROM admins WHERE username = ?");
            $stmt->execute([$username]);
            $hash = $stmt->fetchColumn();

            if ($hash && password_verify($password, $hash)) {
                $_SESSION['admin_logged_in'] = true;
                $_SESSION['admin_username'] = $username;
                header('Location: admin/firewall.php');
                exit;
            } else {
                $error = "Invalid username or password";
            }
        } catch (PDOException $e) {
            $error = "Database error: " . $e->getMessage();
        }
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>PHPShield Light — Admin Login | 4webHUB</title>
  <script src="https://cdn.tailwindcss.com"></script>
  <script src="https://cdn.jsdelivr.net/npm/sweetalert2@11"></script>
</head>
<body class="min-h-screen bg-slate-50 text-slate-800 antialiased flex items-center justify-center px-4 py-10">

  <div class="w-full max-w-md space-y-6">
    <div class="text-center space-y-3">
      <div class="w-20 h-20 rounded-2xl bg-slate-900 border border-slate-800 shadow-lg flex items-center justify-center mx-auto text-orange-400">
        <svg class="w-10 h-10" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24" aria-hidden="true">
          <path stroke-linecap="round" stroke-linejoin="round" d="M12 3l7 4v5c0 5.25-3.5 9.75-7 11-3.5-1.25-7-5.75-7-11V7l7-4z" />
          <path stroke-linecap="round" stroke-linejoin="round" d="M9.5 12l1.75 1.75L15 10" />
        </svg>
      </div>
      <div>
        <div class="text-xs font-semibold uppercase tracking-wider text-orange-500">4webHUB • Light Edition</div>
        <h1 class="text-3xl font-extrabold tracking-tight text-slate-900 mt-1">PHPShield Light</h1>
        <p class="text-sm text-slate-600 mt-1">Firewall Administration Sign In</p>
      </div>
    </div>

    <div class="bg-white rounded-2xl p-6 sm:p-8 border border-slate-200 shadow-xs space-y-5">
      <div class="flex items-center justify-between gap-2 border-b border-slate-100 pb-4">
        <h2 class="text-lg font-bold text-slate-900">Admin Login</h2>
        <span class="text-xs font-medium px-2.5 py-1 rounded-full bg-amber-50 text-amber-800 border border-amber-200">
          Demo Credentials
        </span>
      </div>

      <form method="post" id="loginForm" class="space-y-4">
        <div>
          <label for="username" class="block text-sm font-semibold text-slate-700 mb-1">
            Username <span class="font-normal text-slate-500">(demo: admin)</span>
          </label>
          <input type="text" name="username" id="username" value="admin" required autocomplete="username"
                 class="w-full rounded-xl border border-slate-300 bg-slate-50 px-3.5 py-2.5 text-sm text-slate-900 focus:border-indigo-500 focus:bg-white focus:outline-none transition"
                 placeholder="Enter your username" />
        </div>

        <div>
          <label for="password" class="block text-sm font-semibold text-slate-700 mb-1">
            Password <span class="font-normal text-slate-500">(demo: Tomik2026!)</span>
          </label>
          <input type="password" name="password" id="password" value="Tomik2026!" required autocomplete="current-password"
                 class="w-full rounded-xl border border-slate-300 bg-slate-50 px-3.5 py-2.5 text-sm text-slate-900 focus:border-indigo-500 focus:bg-white focus:outline-none transition"
                 placeholder="Enter your password" />
        </div>

        <button type="submit"
                class="w-full rounded-xl bg-indigo-600 hover:bg-indigo-700 text-white font-semibold py-2.5 px-4 text-sm shadow-xs transition cursor-pointer">
          Login to Firewall Panel
        </button>
      </form>

      <div class="pt-3 border-t border-slate-100 text-center text-xs text-slate-500">
        &copy; <?= date('Y') ?> 4webHUB &bull; PHPShield Light
      </div>
    </div>
  </div>

<?php if (!empty($error)): ?>
<script>
  document.addEventListener('DOMContentLoaded', () => {
    Swal.fire({
      icon: 'error',
      title: 'Login Failed',
      text: <?= json_encode($error) ?>,
      confirmButtonColor: '#4f46e5'
    });
  });
</script>
<?php endif; ?>
</body>
</html>