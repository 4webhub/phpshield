<?php
// config.php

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

// Load dynamic settings directly from database
try {
    $stmt = $pdo->query("SELECT * FROM general_settings WHERE id = 1 LIMIT 1");
    $settings = $stmt->fetch(PDO::FETCH_ASSOC) ?: [];
} catch (Exception $e) {
    $settings = [];
}
?>
