<?php
if (session_status() === PHP_SESSION_NONE) {
    session_start();
}

$allowedLangs = ['en', 'de', 'es','fr','pl', 'pt', 'ua', 'ru'];
$defaultLang  = 'en';

/* Change language via selector */
if (isset($_GET['ui_lang']) && in_array($_GET['ui_lang'], $allowedLangs)) {
    $_SESSION['admin_lang'] = $_GET['ui_lang'];
}

/* Active language */
$lang = $_SESSION['admin_lang'] ?? $defaultLang;

/* Load translation file */
$langFile = __DIR__ . "/$lang.php";
if (!file_exists($langFile)) {
    $langFile = __DIR__ . "/en.php";
}

$t = require $langFile;
