<?php
// header.php — Mobile Sidebar & Desktop Sidebar
if (!isset($t)) {
    $t = [];
}
$current_page = basename($_SERVER['PHP_SELF']);
?>

<?php
// header.php — Unified Responsive Sidebar
if (!isset($t)) {
    $t = [];
}
$current_page = basename($_SERVER['PHP_SELF']);
?>

<!-- UNIFIED SIDEBAR (Mobile Slide-out & Desktop Static) -->
<aside id="mobileMenu" class="closed fixed inset-y-0 left-0 z-50 w-64 bg-indigo-600 text-white flex flex-col shadow-2xl transition-transform duration-300 ease-in-out lg:translate-x-0 lg:static lg:inset-auto flex-shrink-0">
  <div class="p-6 border-b border-indigo-700 flex items-center justify-between">
    <h1 class="text-2xl font-bold flex items-center gap-3">
      <i class="fas fa-credit-card"></i> <?= htmlspecialchars($t['admin_title'] ?? 'Admin Panel') ?>
    </h1>
    <!-- Close button for mobile view -->
    <button id="menuClose" class="lg:hidden text-white text-xl focus:outline-none">
      <i class="fas fa-times"></i>
    </button>
  </div>

  <nav class="flex-1 px-4 py-6 space-y-1 overflow-y-auto">
    <a href="dashboard.php" class="flex items-center gap-3 px-4 py-3 rounded-lg <?= $current_page === 'dashboard.php' ? 'bg-indigo-700 font-semibold' : 'hover:bg-indigo-500' ?>">
      <i class="fa-solid fa-chart-line"></i> <?= htmlspecialchars($t['dashboard'] ?? 'Dashboard') ?>
    </a>
    <a href="firewall.php" class="flex items-center gap-3 px-4 py-3 rounded-lg <?= $current_page === 'firewall.php' ? 'bg-indigo-700 font-semibold' : 'hover:bg-indigo-500' ?>">
      <i class="fas fa-shield-alt"></i> <?= htmlspecialchars($t['firewall'] ?? 'Firewall') ?>
    </a>
    <a href="change_password.php" class="flex items-center gap-3 px-4 py-3 rounded-lg <?= $current_page === 'change_password.php' ? 'bg-indigo-700 font-semibold' : 'hover:bg-indigo-500' ?>">
      <i class="fas fa-key"></i> <?= htmlspecialchars($t['change_password'] ?? 'Change Password') ?>
    </a>
   <a href="about.php" class="flex items-center gap-3 px-4 py-3 rounded-lg <?= $current_page === 'about.php' ? 'bg-indigo-700 font-semibold' : 'hover:bg-indigo-500' ?>">
      <i class="fa-solid fa-info"></i> <?= htmlspecialchars($t['about'] ?? 'About Firewall') ?>
    </a>
  </nav>

  <div class="p-4 border-t border-indigo-700 mt-auto">
    <form action="logout.php" method="post" class="w-full">
      <button type="submit" class="w-full flex items-center justify-center gap-2 bg-red-600 hover:bg-red-700 py-3.5 rounded-lg font-medium transition shadow-lg text-white">
        <i class="fas fa-sign-out-alt"></i> <?= htmlspecialchars($t['logout'] ?? 'Logout') ?>
      </button>
    </form>
  </div>
</aside>
