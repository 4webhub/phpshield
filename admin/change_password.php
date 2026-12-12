<?php
ob_start();
session_start();

if (empty($_SESSION['admin_logged_in'])) {
    header('Location: ../admin_login.php');
    exit;
}

require __DIR__ . '/../config.php';
require __DIR__ . '/lang/bootstrap.php';

if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}
$csrf = $_SESSION['csrf_token'];

$err     = '';
$success = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $postedCsrf = (string)($_POST['csrf'] ?? '');
    if (!hash_equals($csrf, $postedCsrf)) {
        $err = 'Invalid CSRF token.';
    } else {
        $username = (string)($_SESSION['admin_username'] ?? '');
        $current  = (string)($_POST['current_password'] ?? '');
        $new1     = (string)($_POST['new_password'] ?? '');
        $new2     = (string)($_POST['confirm_password'] ?? '');

        if ($username === '') {
            $err = 'Admin username missing from session.';
        } elseif (!$current || !$new1 || !$new2) {
            $err = 'Please fill all fields.';
        } elseif ($new1 !== $new2) {
            $err = 'New passwords do not match.';
        } elseif (strlen($new1) < 8) {
            $err = 'Password must be at least 8 characters.';
        } else {
            try {
                if (isset($pdo) && $pdo instanceof PDO) {
                    $stmt = $pdo->prepare("SELECT password_hash FROM admins WHERE username = :username LIMIT 1");
                    $stmt->execute([':username' => $username]);
                    $row = $stmt->fetch(PDO::FETCH_ASSOC);

                    if (!$row) {
                        $err = 'User not found.';
                    } elseif (!password_verify($current, (string)$row['password_hash'])) {
                        $err = 'Current password is incorrect.';
                    } else {
                        $newHash = password_hash($new1, PASSWORD_DEFAULT);
                        $upd = $pdo->prepare("UPDATE admins SET password_hash = :hash WHERE username = :username");
                        $upd->execute([
                            ':hash'     => $newHash,
                            ':username' => $username,
                        ]);
                        $success = 'Password changed successfully!';
                    }
                } else {
                    $conn = new mysqli(DB_HOST, DB_USERNAME, DB_PASSWORD, DB_NAME);
                    if ($conn->connect_error) {
                        throw new RuntimeException('DB Connection failed: ' . $conn->connect_error);
                    }

                    $stmt = $conn->prepare("SELECT password_hash FROM admins WHERE username = ? LIMIT 1");
                    if (!$stmt) {
                        throw new RuntimeException('Database error (prepare select).');
                    }
                    $stmt->bind_param("s", $username);
                    $stmt->execute();
                    $result = $stmt->get_result();
                    $row = $result->fetch_assoc();
                    $stmt->close();

                    if (!$row) {
                        $err = 'User not found.';
                    } elseif (!password_verify($current, (string)$row['password_hash'])) {
                        $err = 'Current password is incorrect.';
                    } else {
                        $newHash = password_hash($new1, PASSWORD_DEFAULT);
                        $update = $conn->prepare("UPDATE admins SET password_hash = ? WHERE username = ?");
                        if (!$update) {
                            throw new RuntimeException('Database error (prepare update).');
                        }
                        $update->bind_param("ss", $newHash, $username);
                        if ($update->execute()) {
                            $success = 'Password changed successfully!';
                        } else {
                            $err = 'Failed to update password.';
                        }
                        $update->close();
                    }
                    $conn->close();
                }
            } catch (Throwable $e) {
                $err = 'Database error: ' . $e->getMessage();
            }
        }
    }
}
?>
<!DOCTYPE html>
<html lang="en" class="h-full">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0"/>
  <title>Change Password • Admin</title>
  <link href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.0/css/all.min.css" rel="stylesheet">
  <script src="https://cdn.jsdelivr.net/npm/sweetalert2@11"></script>
  <script src="https://cdn.jsdelivr.net/npm/@tailwindcss/browser@4"></script>
  <style type="text/tailwindcss">
.sidebar-active { @apply bg-indigo-700 text-white; }
.sidebar-hover:hover { @apply bg-indigo-500 text-white; }

#mobileMenu {
    transition: transform 0.3s ease-in-out;
}
#mobileMenu.closed {
    transform: translateX(-100%);
}

@media (min-width: 1024px) {
    #mobileMenu.closed {
        transform: translateX(0) !important;
    }
}
</style>
</head>
<body class="h-full bg-gray-100 flex font-sans">

  <?php require_once __DIR__ . '/header.php'; ?>

<!-- MAIN CONTENT AREA -->
<div class="flex-1 flex flex-col w-full">

<header class="bg-white shadow-sm border-b border-gray-200 px-4 sm:px-8 py-4 flex justify-between items-center">
  <div class="flex items-center gap-4">
    <button id="menuToggle" class="lg:hidden text-gray-700 text-2xl">
      <i class="fas fa-bars"></i>
    </button>
    <h2 class="text-2xl sm:text-3xl font-bold text-gray-800"><?= $t['change_password'] ?? 'Change Password' ?></h2>
  </div>
  <form method="get" class="flex items-center gap-2">
    <i class="fas fa-language text-gray-500"></i>
    <select
      name="ui_lang"
      onchange="this.form.submit()"
      class="border border-gray-300 rounded-lg px-3 py-2 text-sm focus:ring-2 focus:ring-indigo-500"
    >
      <option value="en" <?= ($lang ?? 'en')==='en'?'selected':'' ?>>EN</option>
      <option value="de" <?= ($lang ?? 'en')==='de'?'selected':'' ?>>DE</option>
      <option value="es" <?= ($lang ?? 'en')==='es'?'selected':'' ?>>ES</option>
      <option value="fr" <?= ($lang ?? 'en')==='fr'?'selected':'' ?>>FR</option>
      <option value="pl" <?= ($lang ?? 'en')==='pl'?'selected':'' ?>>PL</option>
      <option value="pt" <?= ($lang ?? 'en')==='pt'?'selected':'' ?>>PT</option>
      <option value="ua" <?= ($lang ?? 'en')==='ua'?'selected':'' ?>>UA</option>
      <option value="ru" <?= ($lang ?? 'en')==='ru'?'selected':'' ?>>RU</option>
    </select>
  </form>
</header>

<main class="flex-1 p-4 sm:p-8 overflow-auto">
    <div class="w-full max-w-3xl mx-auto">
      <div class="bg-white rounded-2xl shadow-2xl p-8 sm:p-12 border border-gray-100">

        <div class="text-center mb-10">
          <div class="w-20 h-20 bg-gradient-to-br from-indigo-500 to-purple-600 rounded-full flex items-center justify-center mx-auto shadow-2xl">
            <i class="fas fa-user-shield text-white text-4xl"></i>
          </div>
          <h3 class="text-3xl font-bold text-gray-800 mt-6"><?= $t['update_password_title'] ?? 'Update Admin Password' ?></h3>
          <p class="text-gray-500 mt-3 text-lg"><?= $t['update_password_subtitle'] ?? 'Enter your current password and choose a new strong password.' ?></p>
        </div>

        <form method="POST" class="space-y-7">
          <input type="hidden" name="csrf" value="<?= htmlspecialchars($csrf, ENT_QUOTES) ?>">

          <div>
            <label class="block text-lg font-semibold text-gray-700 mb-3">
              <i class="fas fa-lock mr-2 text-indigo-600"></i> <?= $t['current_password_label'] ?? 'Current Password' ?>
            </label>
            <input
              type="password"
              name="current_password"
              required
              autocomplete="current-password"
              class="w-full px-6 py-5 border border-gray-300 bg-white text-gray-900 rounded-xl text-lg shadow-sm focus:outline-none focus:ring-4 focus:ring-indigo-200 focus:border-indigo-500"
              placeholder="<?= htmlspecialchars($t['current_password_placeholder'] ?? 'Enter current password', ENT_QUOTES) ?>"
            >
          </div>

          <div>
            <label class="block text-lg font-semibold text-gray-700 mb-3">
              <i class="fas fa-key mr-2 text-indigo-600"></i> <?= $t['new_password_label'] ?? 'New Password' ?>
            </label>
            <input
              type="password"
              name="new_password"
              required
              minlength="8"
              autocomplete="new-password"
              class="w-full px-6 py-5 border border-gray-300 bg-white text-gray-900 rounded-xl text-lg shadow-sm focus:outline-none focus:ring-4 focus:ring-indigo-200 focus:border-indigo-500"
              placeholder="<?= htmlspecialchars($t['new_password_placeholder'] ?? 'Enter new password (min 8 chars)', ENT_QUOTES) ?>"
            >
          </div>

          <div>
            <label class="block text-lg font-semibold text-gray-700 mb-3">
              <i class="fas fa-check-circle mr-2 text-indigo-600"></i> <?= $t['confirm_password_label'] ?? 'Confirm New Password' ?>
            </label>
            <input
              type="password"
              name="confirm_password"
              required
              minlength="8"
              autocomplete="new-password"
              class="w-full px-6 py-5 border border-gray-300 bg-white text-gray-900 rounded-xl text-lg shadow-sm focus:outline-none focus:ring-4 focus:ring-indigo-200 focus:border-indigo-500"
              placeholder="<?= htmlspecialchars($t['confirm_password_placeholder'] ?? 'Repeat new password', ENT_QUOTES) ?>"
            >
          </div>

          <button
            type="submit"
            class="w-full bg-indigo-600 hover:bg-indigo-700 text-white font-bold py-5 rounded-xl shadow-lg text-xl transition cursor-pointer"
          >
            <i class="fas fa-save mr-3"></i> <?= $t['save_password_button'] ?? 'Update Password' ?>
          </button>
        </form>

      </div>
    </div>
  </main>

 <?php require_once __DIR__ . '/footer.php'; ?>
  </div>

  <div id="overlay" class="fixed inset-0 bg-black/60 z-40 hidden lg:hidden"></div>

  <?php if ($err): ?>
  <script>
    Swal.fire({icon:'error', title:'Error', text:<?= json_encode($err) ?>, confirmButtonColor:'#6366f1'});
  </script>
  <?php endif; ?>

  <?php if ($success): ?>
  <script>
    Swal.fire({icon:'success', title:'Success!', text:<?= json_encode($success) ?>, timer:3500, timerProgressBar:true, confirmButtonColor:'#10b981'});
  </script>
  <?php endif; ?>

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
