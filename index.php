<?php
// index.php  –  Dashboard (beveiligd)
require_once 'config.php';
secureSessionStart();

// ── Sessie-time-out ──────────────────────────────────────────
if (isset($_SESSION['_last_activity']) &&
    (time() - $_SESSION['_last_activity']) > SESSION_TTL) {
    session_unset();
    session_destroy();
    header('Location: login.php?timeout=1');
    exit;
}
$_SESSION['_last_activity'] = time();

// ── Toegangscontrole ─────────────────────────────────────────
if (empty($_SESSION['user_id'])) {
    header('Location: login.php');
    exit;
}

$userId = (int) $_SESSION['user_id'];
$stmt   = $pdo->prepare('SELECT * FROM users WHERE id = ?');
$stmt->execute([$userId]);
$user   = $stmt->fetch();

if (!$user) {
    session_destroy();
    header('Location: login.php');
    exit;
}

// ── 2FA inschakelen ──────────────────────────────────────────
$qrUrl       = null;
$newSecret   = null;
$setup2fa    = false;
$message     = '';
$messageType = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    // ─ Stap 1: start 2FA-setup ────────────────────────────────
    if (isset($_POST['action']) && $_POST['action'] === 'setup_2fa') {
        $newSecret = generateTotpSecret();
        $_SESSION['pending_totp_secret'] = $newSecret;
        $setup2fa = true;
        $qrUrl    = qrCodeUrl(buildOtpauthUri($user['username'], $newSecret));
    }

    // ─ Stap 2: bevestig 2FA-setup ────────────────────────────
    elseif (isset($_POST['action']) && $_POST['action'] === 'confirm_2fa') {
        $code   = trim($_POST['totp_code'] ?? '');
        $secret = $_SESSION['pending_totp_secret'] ?? '';

        if (!$secret) {
            $message = 'Sessie verlopen. Begin opnieuw.';
            $messageType = 'error';
        } elseif (!verifyTotp($secret, $code)) {
            $message = 'Code ongeldig. Probeer opnieuw.';
            $messageType = 'error';
            $setup2fa = true;
            $newSecret = $secret;
            $qrUrl    = qrCodeUrl(buildOtpauthUri($user['username'], $secret));
        } else {
            $pdo->prepare('UPDATE users SET totp_secret=? WHERE id=?')
                ->execute([$secret, $userId]);
            unset($_SESSION['pending_totp_secret']);
            $message = '✅ Twee-factor authenticatie is ingeschakeld!';
            $messageType = 'success';
            $user['totp_secret'] = $secret;
        }
    }

    // ─ 2FA uitschakelen ──────────────────────────────────────
    elseif (isset($_POST['action']) && $_POST['action'] === 'disable_2fa') {
        $code = trim($_POST['totp_code'] ?? '');
        if (!verifyTotp($user['totp_secret'], $code)) {
            $message = 'Code ongeldig. 2FA niet uitgeschakeld.';
            $messageType = 'error';
        } else {
            $pdo->prepare('UPDATE users SET totp_secret=NULL WHERE id=?')
                ->execute([$userId]);
            $user['totp_secret'] = null;
            $message = '2FA is uitgeschakeld.';
            $messageType = 'success';
        }
    }
}
?>
<!DOCTYPE html>
<html lang="nl">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Dashboard – <?= APP_NAME ?></title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=DM+Serif+Display&family=DM+Sans:wght@400;500;600&display=swap" rel="stylesheet">
<style>
  *,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
  :root{
    --bg:#0d0f14;--surface:#161a23;--surface2:#1c2130;
    --border:#252b38;--accent:#6c63ff;--accent2:#a78bfa;
    --text:#e8eaf0;--muted:#7a8099;
    --error:#f87171;--success:#4ade80;--radius:14px;
  }
  body{
    background:var(--bg);color:var(--text);
    font-family:'DM Sans',sans-serif;
    min-height:100vh;padding:2rem;
  }
  body::before{
    content:'';position:fixed;inset:0;
    background-image:
      linear-gradient(rgba(108,99,255,.05) 1px,transparent 1px),
      linear-gradient(90deg,rgba(108,99,255,.05) 1px,transparent 1px);
    background-size:40px 40px;pointer-events:none;
  }
  .navbar{
    display:flex;align-items:center;justify-content:space-between;
    max-width:800px;margin:0 auto 2.5rem;
  }
  .brand{
    font-family:'DM Serif Display',serif;font-size:1.5rem;
    background:linear-gradient(135deg,var(--accent),var(--accent2));
    -webkit-background-clip:text;-webkit-text-fill-color:transparent;
  }
  .logout-btn{
    background:transparent;border:1px solid var(--border);
    border-radius:8px;color:var(--muted);font-family:inherit;
    font-size:.85rem;padding:.5rem .9rem;cursor:pointer;
    transition:border-color .2s,color .2s;text-decoration:none;
    display:inline-block;
  }
  .logout-btn:hover{border-color:var(--error);color:var(--error);}
  .container{max-width:800px;margin:0 auto;}
  .welcome{
    font-family:'DM Serif Display',serif;font-size:2rem;
    margin-bottom:.4rem;
  }
  .welcome span{
    background:linear-gradient(135deg,var(--accent),var(--accent2));
    -webkit-background-clip:text;-webkit-text-fill-color:transparent;
  }
  .sub{color:var(--muted);margin-bottom:2rem;}
  .card{
    background:var(--surface);border:1px solid var(--border);
    border-radius:var(--radius);padding:1.8rem;margin-bottom:1.5rem;
    animation:fadeUp .5s ease both;
  }
  @keyframes fadeUp{
    from{opacity:0;transform:translateY(16px)}
    to{opacity:1;transform:translateY(0)}
  }
  .card-title{
    font-weight:600;font-size:1rem;margin-bottom:1.2rem;
    display:flex;align-items:center;gap:.5rem;
  }
  .badge{
    font-size:.7rem;padding:.25rem .55rem;border-radius:20px;font-weight:600;
  }
  .badge-on {background:rgba(74,222,128,.15);color:var(--success);}
  .badge-off{background:rgba(120,128,160,.15);color:var(--muted);}
  .info-row{
    display:flex;align-items:center;justify-content:space-between;
    font-size:.9rem;color:var(--muted);
    padding:.6rem 0;border-bottom:1px solid var(--border);
  }
  .info-row:last-child{border-bottom:none;}
  .info-row strong{color:var(--text);}
  .btn{
    background:linear-gradient(135deg,var(--accent),var(--accent2));
    border:none;border-radius:8px;color:#fff;
    font-family:inherit;font-size:.9rem;font-weight:600;
    padding:.7rem 1.2rem;cursor:pointer;
    transition:opacity .2s,transform .15s;
  }
  .btn:hover{opacity:.88;transform:translateY(-1px)}
  .btn-danger{
    background:rgba(248,113,113,.15);border:1px solid rgba(248,113,113,.3);
    color:var(--error);
  }
  .btn-danger:hover{background:rgba(248,113,113,.25);}
  label{
    display:block;font-size:.78rem;font-weight:600;
    letter-spacing:.06em;text-transform:uppercase;
    color:var(--muted);margin-bottom:.4rem;margin-top:1rem;
  }
  input[type="text"]{
    background:var(--bg);border:1px solid var(--border);
    border-radius:8px;color:var(--text);font-family:'DM Sans',monospace;
    font-size:1.4rem;font-weight:600;letter-spacing:.4rem;text-align:center;
    padding:.65rem 1rem;outline:none;width:100%;max-width:240px;
    transition:border-color .2s,box-shadow .2s;
  }
  input:focus{border-color:var(--accent);box-shadow:0 0 0 3px rgba(108,99,255,.2);}
  .qr-wrap{
    display:flex;flex-direction:column;align-items:center;gap:1rem;
    padding:1.5rem;background:var(--surface2);border-radius:10px;
    margin:1rem 0;
  }
  .qr-wrap img{border-radius:8px;background:#fff;padding:8px;}
  .secret-code{
    font-family:monospace;font-size:.85rem;letter-spacing:.1em;
    color:var(--accent2);background:var(--bg);
    border:1px dashed var(--border);border-radius:6px;
    padding:.4rem .8rem;word-break:break-all;text-align:center;
  }
  .alert{
    border-radius:8px;padding:.7rem 1rem;font-size:.88rem;margin-bottom:1.2rem;
  }
  .alert-error  {background:rgba(248,113,113,.12);border:1px solid rgba(248,113,113,.3);color:var(--error);}
  .alert-success{background:rgba(74,222,128,.12);border:1px solid rgba(74,222,128,.3);color:var(--success);}
  .form-row{display:flex;align-items:flex-end;gap:.8rem;flex-wrap:wrap;}
</style>
</head>
<body>
<nav class="navbar">
  <span class="brand"><?= APP_NAME ?></span>
  <a class="logout-btn" href="logout.php">Uitloggen</a>
</nav>

<div class="container">
  <h1 class="welcome">Hallo, <span><?= htmlspecialchars($user['username']) ?></span></h1>
  <p class="sub">Welkom op je dashboard. Beheer je accountbeveiliging hieronder.</p>

  <?php if ($message): ?>
    <div class="alert alert-<?= $messageType ?>"><?= htmlspecialchars($message) ?></div>
  <?php endif; ?>

  <!-- Accountinfo -->
  <div class="card">
    <div class="card-title">👤 Accountinformatie</div>
    <div class="info-row"><span>Gebruikersnaam</span><strong><?= htmlspecialchars($user['username']) ?></strong></div>
    <div class="info-row"><span>Account aangemaakt</span><strong><?= htmlspecialchars($user['created_at'] ?? '–') ?></strong></div>
    <div class="info-row">
      <span>Twee-factor authenticatie</span>
      <?php if ($user['totp_secret']): ?>
        <span class="badge badge-on">✓ Ingeschakeld</span>
      <?php else: ?>
        <span class="badge badge-off">Uitgeschakeld</span>
      <?php endif; ?>
    </div>
  </div>

  <!-- 2FA Beheer -->
  <div class="card">
    <div class="card-title">🔐 Twee-factor authenticatie</div>

    <?php if (!$user['totp_secret'] && !$setup2fa): ?>
      <!-- 2FA nog niet actief -->
      <p style="color:var(--muted);font-size:.9rem;margin-bottom:1.2rem;">
        Voeg een extra beveiligingslaag toe aan je account. Na het inschakelen heb je
        naast je wachtwoord ook een tijdelijke code nodig om in te loggen.
      </p>
      <form method="POST">
        <input type="hidden" name="action" value="setup_2fa">
        <button class="btn" type="submit">2FA inschakelen</button>
      </form>

    <?php elseif ($setup2fa && $qrUrl): ?>
      <!-- QR-code stap -->
      <p style="color:var(--muted);font-size:.9rem;margin-bottom:.5rem;">
        <strong style="color:var(--text);">Stap 1:</strong>
        Scan de QR-code hieronder met je authenticator-app
        (Google Authenticator, Authy, etc.).
      </p>
      <div class="qr-wrap">
        <img src="<?= htmlspecialchars($qrUrl) ?>" alt="QR-code 2FA" width="200" height="200">
        <div>
          <div style="font-size:.78rem;color:var(--muted);margin-bottom:.3rem;text-align:center;">
            Of voer dit geheim handmatig in:
          </div>
          <div class="secret-code"><?= htmlspecialchars($newSecret ?? $_SESSION['pending_totp_secret'] ?? '') ?></div>
        </div>
      </div>
      <p style="color:var(--muted);font-size:.9rem;margin-bottom:.5rem;">
        <strong style="color:var(--text);">Stap 2:</strong>
        Voer de 6-cijferige code uit je app in om te bevestigen.
      </p>
      <form method="POST">
        <input type="hidden" name="action" value="confirm_2fa">
        <input type="hidden" name="pending_secret" value="<?= htmlspecialchars($_SESSION['pending_totp_secret'] ?? '') ?>">
        <div class="form-row">
          <div>
            <label for="totp_code">Verificatiecode</label>
            <input type="text" id="totp_code" name="totp_code"
                   placeholder="000000" maxlength="6"
                   inputmode="numeric" pattern="\d{6}" required autofocus>
          </div>
          <button class="btn" type="submit">Bevestigen & activeren</button>
        </div>
      </form>

    <?php else: ?>
      <!-- 2FA actief: uitschakeloptie -->
      <p style="color:var(--muted);font-size:.9rem;margin-bottom:1.2rem;">
        Twee-factor authenticatie is <strong style="color:var(--success);">actief</strong>.
        Om het uit te schakelen, voer je huidige authenticator-code in.
      </p>
      <form method="POST">
        <input type="hidden" name="action" value="disable_2fa">
        <div class="form-row">
          <div>
            <label for="totp_code_disable">Huidige 2FA-code</label>
            <input type="text" id="totp_code_disable" name="totp_code"
                   placeholder="000000" maxlength="6"
                   inputmode="numeric" pattern="\d{6}" required>
          </div>
          <button class="btn btn-danger" type="submit"
                  onclick="return confirm('2FA uitschakelen?')">
            2FA uitschakelen
          </button>
        </div>
      </form>
    <?php endif; ?>
  </div>
</div>

<script>
  // Auto-submit 2FA bevestigingsformulier na 6 cijfers
  ['totp_code','totp_code_disable'].forEach(id => {
    const el = document.getElementById(id);
    if (!el) return;
    el.addEventListener('input', function(){
      if (this.value.replace(/\D/g,'').length === 6) {
        this.value = this.value.replace(/\D/g,'');
        this.form.submit();
      }
    });
  });
</script>
</body>
</html>
