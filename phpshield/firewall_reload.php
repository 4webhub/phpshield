<?php
/**
 * PHPShield Firewall Reload Script (Safe Version)
 * Only updates the config block in phpshield.php — preserves all custom logic.
 */

error_reporting(E_ALL);
ini_set('display_errors', 1);

$baseDir = __DIR__;
$configFile = $baseDir . '/firewall_settings.json';
$rulesFile  = $baseDir . '/phpshield.php';
$logFile    = $baseDir . '/firewall_reload.log';

function log_reload($message) {
    global $logFile;
    $entry = '[' . date('Y-m-d H:i:s') . '] ' . $message . PHP_EOL;
    file_put_contents($logFile, $entry, FILE_APPEND);
}

// --- Load settings ---
if (!file_exists($configFile)) {
    log_reload("ERROR: Missing firewall_settings.json");
    echo json_encode(['status' => 'error', 'msg' => 'Missing firewall_settings.json']);
    exit;
}
$configData = json_decode(file_get_contents($configFile), true);
if (!$configData) {
    log_reload("ERROR: Invalid JSON in firewall_settings.json");
    echo json_encode(['status' => 'error', 'msg' => 'Invalid JSON configuration']);
    exit;
}

// --- Prepare config code ---
$newConfigBlock = "/** AUTO-CONFIG START **/\n";
$newConfigBlock .= "\$firewall_config = " . var_export($configData, true) . ";\n";
$newConfigBlock .= "/** AUTO-CONFIG END **/\n\n";

// --- Update phpshield.php safely ---
if (file_exists($rulesFile)) {
    $existing = file_get_contents($rulesFile);

    // Replace existing AUTO-CONFIG section if present
    if (preg_match('/\/\*\* AUTO-CONFIG START \*\*\/.*?\/\*\* AUTO-CONFIG END \*\*\//s', $existing)) {
        $updated = preg_replace(
            '/\/\*\* AUTO-CONFIG START \*\*\/.*?\/\*\* AUTO-CONFIG END \*\*\//s',
            $newConfigBlock,
            $existing
        );
    } else {
        // Insert config block after the opening PHP tag
        $updated = preg_replace('/<\?php\s*/', "<?php\n" . $newConfigBlock, $existing, 1);
    }

    // Save safely
    if (file_put_contents($rulesFile, $updated)) {
        log_reload("Firewall config block updated successfully");
        echo json_encode(['status' => 'ok', 'msg' => 'Firewall config updated.']);
    } else {
        log_reload("ERROR: Failed to update phpshield.php");
        echo json_encode(['status' => 'error', 'msg' => 'Failed to update phpshield.php']);
    }

} else {
    // If file doesn't exist yet, create minimal base with config
    $template = "<?php\n";
    $template .= "/** Auto-generated base firewall (no logic yet) */\n";
    $template .= $newConfigBlock;
    $template .= "?>\n";
    file_put_contents($rulesFile, $template);
    log_reload("phpshield.php created fresh with config only");
    echo json_encode(['status' => 'ok', 'msg' => 'phpshield.php created fresh.']);
}
?>
