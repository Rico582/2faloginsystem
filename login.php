<?php
// login.php
require_once 'config.php';
secureSessionStart();

if (!empty($_SESSION['user_id'])) {
    header('Location: index.php');
    exit;
}

$errors   = [];
$username = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $username = trim($_POST['username'] ?? '');
    $password = $_POST['password']      ?? '';

    if ($username === '' || $password === '') {
        $errors[] = 'Vul alle velden in.';
    } else {
        $stmt = $pdo->prepare('SELECT * FROM users WHERE username = ?');
        $stmt->execute([$username]);
        $user = $stmt->fetch();

        if (!$user || !password_verify($password, $user['password'])) {
            // Generiek bericht: geeft aanvaller geen info welk veld fout is
            $errors[] = 'Onjuiste gebruikersnaam of wachtwoord.';
        } else {
            // Credentials correct → check 2FA
            if (!empty($user['totp_secret'])) {
                // 2FA ingeschakeld: sla tijdelijk de user-ID op
                $_SESSION['2fa_user_id'] = $user['id'];
                header('Location: verify_2fa.php');
                exit;
            }
            // Geen 2FA: direct inloggen
            session_regenerate_id(true);
            $_SESSION['user_id']  = $user['id'];
            $_SESSION['username'] = $user['username'];
            $_SESSION['_last_activity'] = time();
            header('Location: index.php');
            exit;
        }
    }
}
?>
<!DOCTYPE html>
<html lang="nl">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Inloggen – <?= APP_NAME ?></title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=DM+Serif+Display&family=DM+Sans:wght@400;500;600&display=swap" rel="stylesheet">
<style>
  *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
  :root {
    --bg:#0d0f14; --surface:#161a23; --border:#252b38;
    --accent:#6c63ff; --accent2:#a78bfa;
    --text:#e8eaf0; --muted:#7a8099;
    --error:#f87171; --radius:14px;
  }
  body {
    background:var(--bg); color:var(--text);
    font-family:'DM Sans',sans-serif;
    min-height:100vh; display:flex;
    align-items:center; justify-content:center; padding:2rem;
  }
  body::before {
    content:''; position:fixed; inset:0;
    background-image:
      linear-gradient(rgba(108,99,255,.06) 1px,transparent 1px),
      linear-gradient(90deg,rgba(108,99,255,.06) 1px,transparent 1px);
    background-size:40px 40px; pointer-events:none;
  }
  .card {
    background:var(--surface); border:1px solid var(--border);
    border-radius:var(--radius); padding:2.5rem 2rem;
    width:100%; max-width:400px;
    box-shadow:0 0 60px rgba(108,99,255,.12);
    animation:fadeUp .5s ease both;
  }
  @keyframes fadeUp {
    from{opacity:0;transform:translateY(20px)}
    to{opacity:1;transform:translateY(0)}
  }
  .logo {
    font-family:'DM Serif Display',serif; font-size:1.9rem;
    background:linear-gradient(135deg,var(--accent),var(--accent2));
    -webkit-background-clip:text; -webkit-text-fill-color:transparent;
    margin-bottom:.25rem;
  }
  .subtitle { color:var(--muted); font-size:.9rem; margin-bottom:2rem; }
  label {
    display:block; font-size:.8rem; font-weight:600;
    letter-spacing:.06em; text-transform:uppercase;
    color:var(--muted); margin-bottom:.4rem;
  }
  input[type="text"],input[type="password"] {
    width:100%; background:var(--bg); border:1px solid var(--border);
    border-radius:8px; color:var(--text); font-family:inherit;
    font-size:.95rem; padding:.75rem 1rem; margin-bottom:1.2rem;
    transition:border-color .2s,box-shadow .2s; outline:none;
  }
  input:focus {
    border-color:var(--accent); box-shadow:0 0 0 3px rgba(108,99,255,.2);
  }
  .btn {
    width:100%;
    background:linear-gradient(135deg,var(--accent),var(--accent2));
    border:none; border-radius:8px; color:#fff;
    font-family:inherit; font-size:.95rem; font-weight:600;
    padding:.85rem; cursor:pointer;
    transition:opacity .2s,transform .15s; margin-top:.4rem;
  }
  .btn:hover{opacity:.9;transform:translateY(-1px)}
  .btn:active{transform:translateY(0)}
  .alert-error {
    background:rgba(248,113,113,.12); border:1px solid rgba(248,113,113,.3);
    color:var(--error); border-radius:8px;
    padding:.7rem 1rem; font-size:.88rem; margin-bottom:1.2rem;
  }
  .footer-link {
    text-align:center; margin-top:1.5rem;
    font-size:.88rem; color:var(--muted);
  }
  .footer-link a { color:var(--accent2); text-decoration:none; }
  .footer-link a:hover { text-decoration:underline; }
</style>
</head>
<body>
<div class="card">
  <div class="logo"><?= APP_NAME ?></div>
  <p class="subtitle">Welkom terug, log in om door te gaan</p>

  <?php foreach ($errors as $e): ?>
    <div class="alert-error"><?= htmlspecialchars($e) ?></div>
  <?php endforeach; ?>

  <form method="POST">
    <label for="username">Gebruikersnaam</label>
    <input type="text" id="username" name="username"
           value="<?= htmlspecialchars($username) ?>"
           placeholder="jouwgebruikersnaam" required autofocus>

    <label for="password">Wachtwoord</label>
    <input type="password" id="password" name="password"
           placeholder="••••••••" required>

    <button class="btn" type="submit">Inloggen</button>
  </form>

  <p class="footer-link">Nog geen account? <a href="register.php">Registreren</a></p>
</div>
</body>
</html>
