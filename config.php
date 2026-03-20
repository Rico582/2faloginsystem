<?php
// ============================================================
//  config.php  –  Database & applicatie-instellingen
// ============================================================

// ── Database ─────────────────────────────────────────────────
define('DB_HOST', 'localhost');
define('DB_NAME', 'gebruikers');          // jouw databasenaam
define('DB_USER', 'root');                // jouw db-gebruiker
define('DB_PASS', '');                    // jouw db-wachtwoord
define('DB_CHARSET', 'utf8mb4');

// ── Applicatie ────────────────────────────────────────────────
define('APP_NAME',    'MijnApp');
define('APP_URL',     'http://localhost'); // pas aan naar jouw URL
define('SESSION_TTL', 1800);              // sessietime-out in seconden (30 min)

// ── 2FA / TOTP ────────────────────────────────────────────────
define('TOTP_ISSUER',  APP_NAME);         // naam die in de authenticator-app verschijnt
define('TOTP_DIGITS',  6);
define('TOTP_PERIOD',  30);

// ── Beveiliging ───────────────────────────────────────────────
define('PASSWORD_ALGO', PASSWORD_BCRYPT);
define('PASSWORD_COST', 12);

// ============================================================
//  PDO-verbinding  (beschikbaar als $pdo overal waar je
//  config.php includeert)
// ============================================================
try {
    $dsn = sprintf(
        'mysql:host=%s;dbname=%s;charset=%s',
        DB_HOST, DB_NAME, DB_CHARSET
    );
    $pdo = new PDO($dsn, DB_USER, DB_PASS, [
        PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES   => false,
    ]);
} catch (PDOException $e) {
    // Laat nooit de echte foutmelding zien in productie!
    error_log('DB-verbindingsfout: ' . $e->getMessage());
    die('Er is een databasefout opgetreden. Probeer het later opnieuw.');
}

// ============================================================
//  Sessie-instellingen  (vóór elke session_start() aanroepen)
// ============================================================
function secureSessionStart(): void
{
    if (session_status() === PHP_SESSION_NONE) {
        session_set_cookie_params([
            'lifetime' => 0,
            'path'     => '/',
            'secure'   => isset($_SERVER['HTTPS']),  // true op HTTPS
            'httponly' => true,
            'samesite' => 'Strict',
        ]);
        session_start();

        // Vernieuw sessie-ID periodiek (sessiefixatie-preventie)
        if (empty($_SESSION['_initiated'])) {
            session_regenerate_id(true);
            $_SESSION['_initiated'] = true;
        }
    }
}

// ============================================================
//  TOTP-hulpfuncties  (geen externe bibliotheek nodig)
// ============================================================

/**
 * Genereer een willekeurig Base32-gecodeerd TOTP-geheim.
 */
function generateTotpSecret(int $length = 16): string
{
    $chars  = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    $secret = '';
    for ($i = 0; $i < $length; $i++) {
        $secret .= $chars[random_int(0, 31)];
    }
    return $secret;
}

/**
 * Decodeer Base32 naar binair.
 */
function base32Decode(string $base32): string
{
    $base32  = strtoupper($base32);
    $chars   = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    $buffer  = 0;
    $bufLen  = 0;
    $output  = '';

    foreach (str_split($base32) as $char) {
        $pos = strpos($chars, $char);
        if ($pos === false) continue;
        $buffer = ($buffer << 5) | $pos;
        $bufLen += 5;
        if ($bufLen >= 8) {
            $bufLen -= 8;
            $output .= chr(($buffer >> $bufLen) & 0xFF);
        }
    }
    return $output;
}

/**
 * Genereer de huidige TOTP-code.
 */
function generateTotp(string $secret): string
{
    $key       = base32Decode($secret);
    $timeSlice = (int) floor(time() / TOTP_PERIOD);
    $msg       = pack('N*', 0) . pack('N*', $timeSlice);
    $hash      = hash_hmac('sha1', $msg, $key, true);
    $offset    = ord(substr($hash, -1)) & 0x0F;
    $code      = (
        ((ord($hash[$offset])     & 0x7F) << 24) |
        ((ord($hash[$offset + 1]) & 0xFF) << 16) |
        ((ord($hash[$offset + 2]) & 0xFF) <<  8) |
         (ord($hash[$offset + 3]) & 0xFF)
    ) % (10 ** TOTP_DIGITS);
    return str_pad((string) $code, TOTP_DIGITS, '0', STR_PAD_LEFT);
}

/**
 * Verifieer een ingevoerde TOTP-code (±1 tijdvenster tolerantie).
 */
function verifyTotp(string $secret, string $inputCode): bool
{
    $inputCode = trim($inputCode);
    for ($offset = -1; $offset <= 1; $offset++) {
        $key       = base32Decode($secret);
        $timeSlice = (int) floor(time() / TOTP_PERIOD) + $offset;
        $msg       = pack('N*', 0) . pack('N*', $timeSlice);
        $hash      = hash_hmac('sha1', $msg, $key, true);
        $o         = ord(substr($hash, -1)) & 0x0F;
        $code      = (
            ((ord($hash[$o])     & 0x7F) << 24) |
            ((ord($hash[$o + 1]) & 0xFF) << 16) |
            ((ord($hash[$o + 2]) & 0xFF) <<  8) |
             (ord($hash[$o + 3]) & 0xFF)
        ) % (10 ** TOTP_DIGITS);
        $valid = str_pad((string) $code, TOTP_DIGITS, '0', STR_PAD_LEFT);
        if (hash_equals($valid, $inputCode)) {
            return true;
        }
    }
    return false;
}

/**
 * Bouw de otpauth-URI voor een QR-code.
 */
function buildOtpauthUri(string $username, string $secret): string
{
    return sprintf(
        'otpauth://totp/%s:%s?secret=%s&issuer=%s&digits=%d&period=%d',
        rawurlencode(TOTP_ISSUER),
        rawurlencode($username),
        $secret,
        rawurlencode(TOTP_ISSUER),
        TOTP_DIGITS,
        TOTP_PERIOD
    );
}

/**
 * Geeft een Google-Charts QR-code URL terug (of gebruik een
 * lokale bibliotheek voor productie).
 */
function qrCodeUrl(string $otpauthUri): string
{
    return 'https://api.qrserver.com/v1/create-qr-code/?size=200x200&data='
         . rawurlencode($otpauthUri);
}
