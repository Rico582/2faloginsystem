<?php
// verify_2fa.php  –  stap 2 van het inlogproces (TOTP-code invoeren)
require_once 'config.php';
secureSessionStart();

// Geen tijdelijke 2FA-sessie? Terug naar login.
if (empty($_SESSION['2fa_user_id'])) {
    header('Location: login.php');
    exit;
}

// Al volledig ingelogd? Doorsturen.
if (!empty($_SESSION['user_id'])) {
    header('Location: index.php');
    exit;
}

$error  = '';
$userId = (int) $_SESSION['2fa_user_id'];

// Haal gebruiker op
$stmt = $pdo->prepare('SELECT * FROM users WHERE id = ?');
$stmt->execute([$userId]);
$user = $stmt->fetch();

if (!$user) {
    unset($_SESSION['2fa_user_id']);
    header('Location: login.php');
    exit;
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $code = trim(preg_replace('/\s+/', '', $_POST['totp_code'] ?? ''));

    if ($code === '') {
        $error = 'Voer de 6-cijferige code in.';
    } elseif (!verifyTotp($user['totp_secret'], $code)) {
        $error = 'Ongeldige of verlopen code. Probeer opnieuw.';
    } else {
        // ✅ 2FA geslaagd → volledig inloggen
        session_regenerate_id(true);
        unset($_SESSION['2fa_user_id']);
        $_SESSION['user_id']          = $user['id'];
        $_SESSION['username']         = $user['username'];
        $_SESSION['_last_activity']   = time();
        header('Location: index.php');
        exit;
    }
}
?>
<!DOCTYPE html>
<html lang="nl">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>2FA Verificatie – <?= APP_NAME ?></title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=DM+Serif+Display&family=DM+Sans:wght@400;500;600&display=swap" rel="stylesheet">
<style>
  *,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
  :root{
    --bg:#0d0f14;--surface:#161a23;--border:#252b38;
    --accent:#6c63ff;--accent2:#a78bfa;
    --text:#e8eaf0;--muted:#7a8099;--error:#f87171;--radius:14px;
  }
  body{
    background:var(--bg);color:var(--text);
    font-family:'DM Sans',sans-serif;
    min-height:100vh;display:flex;
    align-items:center;justify-content:center;padding:2rem;
  }
  body::before{
    content:'';position:fixed;inset:0;
    background-image:
      linear-gradient(rgba(108,99,255,.06) 1px,transparent 1px),
      linear-gradient(90deg,rgba(108,99,255,.06) 1px,transparent 1px);
    background-size:40px 40px;pointer-events:none;
  }
  .card{
    background:var(--surface);border:1px solid var(--border);
    border-radius:var(--radius);padding:2.5rem 2rem;
    width:100%;max-width:400px;
    box-shadow:0 0 60px rgba(108,99,255,.12);
    animation:fadeUp .5s ease both;
  }
  @keyframes fadeUp{
    from{opacity:0;transform:translateY(20px)}
    to{opacity:1;transform:translateY(0)}
  }
  .logo{
    font-family:'DM Serif Display',serif;font-size:1.9rem;
    background:linear-gradient(135deg,var(--accent),var(--accent2));
    -webkit-background-clip:text;-webkit-text-fill-color:transparent;
    margin-bottom:.25rem;
  }
  .subtitle{color:var(--muted);font-size:.9rem;margin-bottom:.5rem;}
  .info-box{
    background:rgba(108,99,255,.1);border:1px solid rgba(108,99,255,.25);
    border-radius:8px;padding:.9rem 1rem;font-size:.88rem;
    color:var(--accent2);margin-bottom:1.8rem;line-height:1.5;
  }
  label{
    display:block;font-size:.8rem;font-weight:600;
    letter-spacing:.06em;text-transform:uppercase;
    color:var(--muted);margin-bottom:.4rem;
  }
  .code-input{
    width:100%;background:var(--bg);border:1px solid var(--border);
    border-radius:8px;color:var(--text);font-family:'DM Sans',monospace;
    font-size:1.6rem;font-weight:600;letter-spacing:.5rem;
    text-align:center;padding:.75rem 1rem;margin-bottom:1.2rem;
    transition:border-color .2s,box-shadow .2s;outline:none;
  }
  .code-input:focus{
    border-color:var(--accent);box-shadow:0 0 0 3px rgba(108,99,255,.2);
  }
  .btn{
    width:100%;
    background:linear-gradient(135deg,var(--accent),var(--accent2));
    border:none;border-radius:8px;color:#fff;
    font-family:inherit;font-size:.95rem;font-weight:600;
    padding:.85rem;cursor:pointer;
    transition:opacity .2s,transform .15s;
  }
  .btn:hover{opacity:.9;transform:translateY(-1px)}
  .btn:active{transform:translateY(0)}
  .alert-error{
    background:rgba(248,113,113,.12);border:1px solid rgba(248,113,113,.3);
    color:var(--error);border-radius:8px;
    padding:.7rem 1rem;font-size:.88rem;margin-bottom:1.2rem;
  }
  .back-link{
    text-align:center;margin-top:1.5rem;
    font-size:.88rem;color:var(--muted);
  }
  .back-link a{color:var(--accent2);text-decoration:none;}
  .back-link a:hover{text-decoration:underline;}

  /* Puls-animatie op het slotpictogram */
  .lock-icon{font-size:2rem;text-align:center;margin-bottom:.5rem;animation:pulse 2s infinite;}
  @keyframes pulse{0%,100%{transform:scale(1)}50%{transform:scale(1.1)}}
</style>
</head>
<body>
<div class="card">
  <div class="lock-icon">🔐</div>
  <div class="logo"><?= APP_NAME ?></div>
  <p class="subtitle">Twee-factor verificatie</p>

  <div class="info-box">
    Open je authenticator-app (bijv. Google Authenticator of Authy) en voer de
    6-cijferige code in voor <strong><?= htmlspecialchars($user['username']) ?></strong>.
  </div>

  <?php if ($error): ?>
    <div class="alert-error"><?= htmlspecialchars($error) ?></div>
  <?php endif; ?>

  <form method="POST">
    <label for="totp_code">Verificatiecode</label>
    <input type="text" id="totp_code" name="totp_code"
           class="code-input"
           placeholder="000000"
           maxlength="6"
           inputmode="numeric"
           pattern="\d{6}"
           autocomplete="one-time-code"
           required autofocus>

    <button class="btn" type="submit">Verifiëren</button>
  </form>

  <p class="back-link"><a href="login.php">← Terug naar inloggen</a></p>
</div>

<script>
  // Auto-submit wanneer 6 cijfers zijn ingevoerd
  document.getElementById('totp_code').addEventListener('input', function() {
    if (this.value.replace(/\D/g, '').length === 6) {
      this.value = this.value.replace(/\D/g, '');
      this.form.submit();
    }
  });
</script>
</body>
</html>
