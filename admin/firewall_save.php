<?php
// firewall_save.php

if (session_status() === PHP_SESSION_NONE) {
    session_start();
}
header('Content-Type: application/json; charset=utf-8');

function send_json(string $status, string $msg): void {
    echo json_encode(['status' => $status, 'msg' => $msg]);
    exit;
}

// 1. Check Authentication
if (empty($_SESSION['admin_logged_in'])) {
    send_json('error', 'Unauthorized access.');
}

// 2. Check Request Method
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    send_json('error', 'Invalid request method.');
}

// 3. CSRF Validation
$csrfInput = (string)($_POST['csrf'] ?? '');
if ($csrfInput === '' || empty($_SESSION['csrf_token']) || !hash_equals((string)$_SESSION['csrf_token'], $csrfInput)) {
    send_json('error', 'Invalid CSRF token.');
}

// 4. Load Database Config (uses PDO `$pdo`)
require_once __DIR__ . '/../config.php';

if (!isset($pdo) || !$pdo instanceof PDO) {
    send_json('error', 'Database connection error.');
}

$action = (string)($_POST['action'] ?? '');

switch ($action) {
    case 'update_firewall_general':
        $stmtCurrent = $pdo->query("SELECT firewall_status, default_policy, firewall_enabled, block_unusual_requests, protection_ip, protection_url FROM firewall_settings WHERE id = 1");
        $currentSettings = $stmtCurrent ? $stmtCurrent->fetch(PDO::FETCH_ASSOC) : [];
        if (!is_array($currentSettings)) {
            $currentSettings = [];
        }

        $firewallStatus       = isset($_POST['firewall_status']) ? ($_POST['firewall_status'] === 'enabled' ? 'enabled' : 'disabled') : ($currentSettings['firewall_status'] ?? 'enabled');
        $defaultPolicy        = isset($_POST['default_policy']) ? ($_POST['default_policy'] === 'allow' ? 'allow' : 'drop') : ($currentSettings['default_policy'] ?? 'drop');
        $firewallEnabled      = isset($_POST['firewall_enabled']) ? 1 : (isset($currentSettings['firewall_enabled']) ? (int)$currentSettings['firewall_enabled'] : 1);
        $blockUnusualRequests = isset($_POST['block_unusual_requests']) ? 1 : (isset($currentSettings['block_unusual_requests']) ? (int)$currentSettings['block_unusual_requests'] : 1);
        $protectionIp         = isset($_POST['protection_ip']) ? trim((string)$_POST['protection_ip']) : (string)($currentSettings['protection_ip'] ?? '');
        $protectionUrl        = isset($_POST['protection_url']) ? trim((string)$_POST['protection_url']) : (string)($currentSettings['protection_url'] ?? '');

        try {
            $stmt = $pdo->prepare("
                UPDATE firewall_settings
                SET firewall_status = ?,
                    default_policy = ?,
                    firewall_enabled = ?,
                    block_unusual_requests = ?,
                    protection_ip = ?,
                    protection_url = ?
                WHERE id = 1
            ");
            $stmt->execute([
                $firewallStatus,
                $defaultPolicy,
                $firewallEnabled,
                $blockUnusualRequests,
                $protectionIp,
                $protectionUrl
            ]);

            $updatedAt = date('c');

            // 1. Update physical JSON configuration file used by PHPShield
            $jsonFile = __DIR__ . '/../phpshield/firewall_settings.json';
            $jsonData = [
                'firewall_status'        => $firewallStatus,
                'default_policy'         => $defaultPolicy,
                'block_unusual_requests' => (bool)$blockUnusualRequests,
                'firewall_enabled'       => (bool)$firewallEnabled,
                'protection_ip'          => $protectionIp,
                'protection_url'         => $protectionUrl,
                'updated_at'             => $updatedAt,
            ];
            @file_put_contents(
                $jsonFile,
                json_encode($jsonData, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . PHP_EOL,
                LOCK_EX
            );

            // 2. Automatically update AUTO-CONFIG block inside phpshield.php
            $phpshieldFile = __DIR__ . '/../phpshield/phpshield.php';
            if (is_readable($phpshieldFile)) {
                $phpshieldContent = (string)file_get_contents($phpshieldFile);
                $startMarker = '/** AUTO-CONFIG START **/';
                $endMarker   = '/** AUTO-CONFIG END **/';

                $startPos = strpos($phpshieldContent, $startMarker);
                $endPos   = strpos($phpshieldContent, $endMarker);

                if ($startPos !== false && $endPos !== false && $endPos > $startPos) {
                    $newAutoConfig = "/** AUTO-CONFIG START **/\n"
                        . "\$firewall_config = array (\n"
                        . "  'firewall_status' => " . var_export($firewallStatus, true) . ",\n"
                        . "  'default_policy' => " . var_export($defaultPolicy, true) . ",\n"
                        . "  'block_unusual_requests' => " . var_export((bool)$blockUnusualRequests, true) . ",\n"
                        . "  'firewall_enabled' => " . var_export((bool)$firewallEnabled, true) . ",\n"
                        . "  'protection_ip' => " . var_export($protectionIp, true) . ",\n"
                        . "  'protection_url' => " . var_export($protectionUrl, true) . ",\n"
                        . "  'updated_at' => " . var_export($updatedAt, true) . ",\n"
                        . ");\n"
                        . "/** AUTO-CONFIG END **/";

                    $updatedContent = substr_replace(
                        $phpshieldContent,
                        $newAutoConfig,
                        $startPos,
                        ($endPos + strlen($endMarker)) - $startPos
                    );
                    @file_put_contents($phpshieldFile, $updatedContent, LOCK_EX);
                }
            }

            send_json('ok', 'Firewall configuration updated successfully.');
        } catch (PDOException $e) {
            send_json('error', 'Database error: ' . $e->getMessage());
        }
        break;

    case 'reload_firewall':
        $logFile = __DIR__ . '/../phpshield/firewall_reload.log';
        $timestamp = date('Y-m-d H:i:s');
        $logEntry = "[$timestamp] Firewall configuration manually reloaded via Admin Panel." . PHP_EOL;

        if (@file_put_contents($logFile, $logEntry, FILE_APPEND | LOCK_EX) === false) {
            send_json('error', 'Could not write reload log.');
        }
        send_json('ok', 'Firewall reloaded successfully.');
        break;

    case 'clear_logs':
        $logFile = __DIR__ . '/../phpshield/logs.txt';
        if (file_exists($logFile) && @file_put_contents($logFile, '', LOCK_EX) === false) {
            send_json('error', 'Could not clear firewall logs.');
        }
        send_json('ok', 'Logs cleared successfully.');
        break;

    case 'ban_ip':
        $ipToBan = trim((string)($_POST['ip'] ?? ''));
        if ($ipToBan === '' || filter_var($ipToBan, FILTER_VALIDATE_IP) === false) {
            send_json('error', 'Invalid IP address.');
        }

        if (in_array($ipToBan, ['127.0.0.1', '::1'], true)) {
            send_json('error', 'Refusing to ban localhost.');
        }

        $banDurationDays = 7;
        $banUntilTime = time() + (86400 * $banDurationDays);
        $reason = 'Manually banned via admin panel';

        // 1. Update/Write to blacklist.json used by PHPShield
        $blacklistFile = __DIR__ . '/../phpshield/blacklist.json';
        $blacklist = [];
        if (is_readable($blacklistFile)) {
            $content = (string)file_get_contents($blacklistFile);
            $decoded = json_decode($content, true);
            if (is_array($decoded)) {
                $blacklist = $decoded;
            }
        }

        $blacklist[$ipToBan] = [
            'ban_until' => $banUntilTime,
            'meta' => [
                'auto' => false,
                'reason' => $reason,
                'created' => time(),
                'duration' => 86400 * $banDurationDays,
            ],
        ];

        $tmp = $blacklistFile . '.tmp.' . bin2hex(random_bytes(4));
        $encoded = json_encode($blacklist, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
        if ($encoded === false || @file_put_contents($tmp, $encoded . PHP_EOL, LOCK_EX) === false || !@rename($tmp, $blacklistFile)) {
            @unlink($tmp);
            send_json('error', 'Failed to update blacklist.json.');
        }

        // 2. Save/Sync to Database
        try {
            $stmt = $pdo->prepare("
                INSERT INTO firewall_blacklist (ip_address, ban_until, reason, created_at)
                VALUES (?, FROM_UNIXTIME(?), ?, NOW())
                ON DUPLICATE KEY UPDATE ban_until = FROM_UNIXTIME(?), reason = ?
            ");
            $stmt->execute([$ipToBan, $banUntilTime, $reason, $banUntilTime, $reason]);
        } catch (PDOException $e) {
            // Non-fatal if JSON write succeeded
        }

        send_json('ok', "IP {$ipToBan} has been successfully banned for {$banDurationDays} days.");
        break;

    default:
        send_json('error', 'Unknown action.');
}
