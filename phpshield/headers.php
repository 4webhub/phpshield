<?php
/**
 * Global Security Headers
 * Applies to all PHP responses that include config_admin.php
 */

// Content & encoding
header('Content-Type: text/html; charset=utf-8');

// Security headers
header('X-Content-Type-Options: nosniff');               // Prevent MIME sniffing
header('X-Frame-Options: DENY');                         // Block embedding in iframes
header('Referrer-Policy: no-referrer');                  // Don’t leak referrers
header('Permissions-Policy: geolocation=(), microphone=(), camera=()'); // Optional: restrict features
header('X-XSS-Protection: 1; mode=block');               // Basic XSS filter (legacy)

// В headers.php — добавь проверку
if (!($input['action'] ?? '') && ($_SERVER['REQUEST_URI'] ?? '') !== '/pay.php') {
    header('Content-Type: text/html; charset=utf-8');
}

// If site uses HTTPS, also add:
if (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') {
    header('Strict-Transport-Security: max-age=31536000; includeSubDomains; preload');
}
