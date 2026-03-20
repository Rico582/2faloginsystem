<?php
// register.php
require_once 'config.php';
secureSessionStart();

// Al ingelogd? Doorsturen naar index.
if (!empty($_SESSION['user_id'])) {
    header('Location: index.php');
    exit;
}

$errors   = [];
$success  = '';
$username = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $username = trim($_POST['username'] ?? '');
    $password = $_POST['password']         ?? '';
    $confirm  = $_POST['confirm_password'] ?? '';

    // ── Validatie ───────────────────────────────────────────
    if ($username === '') {
        $errors[] = 'Gebruikersnaam is verplicht.';
    } elseif (strlen($username) < 3 || strlen($username) > 50) {
        $errors[] = 'Gebruikersnaam moet tussen 3 en 50 tekens zijn.';
    } elseif (!preg_match('/^[a-zA-Z0-9_]+$/', $username)) {
        $errors[] = 'Gebruikersnaam mag alleen letters, cijfers en _ bevatten.';
    }

    if (strlen($password) < 8) {
        $errors[] = 'Wachtwoord moet minimaal 8 tekens zijn.';
    }

    if ($password !== $confirm) {
        $errors[] = 'Wachtwoorden komen niet overeen.';
    }

    // ── Controleer of gebruikersnaam al bestaat ─────────────
    if (empty($errors)) {
        $stmt = $pdo->prepare('SELECT id FROM users WHERE username = ?');
        $stmt->execute([$username]);
        if ($stmt->fetch()) {
            $errors[] = 'Deze gebruikersnaam is al in gebruik.';
        }
    }

    // ── Account aanmaken ────────────────────────────────────
    if (empty($errors)) {
        $hash = password_hash($password, PASSWORD_ALGO, ['cost' => PASSWORD_COST]);
        $stmt = $pdo->prepare(
            'INSERT INTO users (username, password) VALUES (?, ?)'
        );
        $stmt->execute([$username, $hash]);
        $success = 'Account aangemaakt! Je kunt nu <a href="login.php">inloggen</a>.';
        $username = '';
    }
}
?>
<!DOCTYPE html>
<html lang="nl">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Registreren – <?= APP_NAME ?></title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=DM+Serif+Display&family=DM+Sans:wght@400;500;600&display=swap" rel="stylesheet">
<style>
  *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }

  :root {
    --bg:       #0d0f14;
    --surface:  #161a23;
    --border:   #252b38;
    --accent:   #6c63ff;
    --accent2:  #a78bfa;
    --text:     #e8eaf0;
    --muted:    #7a8099;
    --error:    #f87171;
    --success:  #4ade80;
    --radius:   14px;
  }

  body {
    background: var(--bg);
    color: var(--text);
    font-family: 'DM Sans', sans-serif;
    min-height: 100vh;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 2rem;
  }

  /* animated grid bg */
  body::before {
    content: '';
    position: fixed; inset: 0;
    background-image:
      linear-gradient(rgba(108,99,255,.06) 1px, transparent 1px),
      linear-gradient(90deg, rgba(108,99,255,.06) 1px, transparent 1px);
    background-size: 40px 40px;
    pointer-events: none;
  }

  .card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    padding: 2.5rem 2rem;
    width: 100%;
    max-width: 420px;
    position: relative;
    box-shadow: 0 0 60px rgba(108,99,255,.12);
    animation: fadeUp .5s ease both;
  }

  @keyframes fadeUp {
    from { opacity: 0; transform: translateY(20px); }
    to   { opacity: 1; transform: translateY(0); }
  }

  .logo {
    font-family: 'DM Serif Display', serif;
    font-size: 1.9rem;
    background: linear-gradient(135deg, var(--accent), var(--accent2));
    -webkit-background-clip: text;
    -webkit-text-fill-color: transparent;
    margin-bottom: .25rem;
  }

  .subtitle {
    color: var(--muted);
    font-size: .9rem;
    margin-bottom: 2rem;
  }

  label {
    display: block;
    font-size: .8rem;
    font-weight: 600;
    letter-spacing: .06em;
    text-transform: uppercase;
    color: var(--muted);
    margin-bottom: .4rem;
  }

  input[type="text"],
  input[type="password"] {
    width: 100%;
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: 8px;
    color: var(--text);
    font-family: inherit;
    font-size: .95rem;
    padding: .75rem 1rem;
    margin-bottom: 1.2rem;
    transition: border-color .2s, box-shadow .2s;
    outline: none;
  }

  input:focus {
    border-color: var(--accent);
    box-shadow: 0 0 0 3px rgba(108,99,255,.2);
  }

  .btn {
    width: 100%;
    background: linear-gradient(135deg, var(--accent), var(--accent2));
    border: none;
    border-radius: 8px;
    color: #fff;
    font-family: inherit;
    font-size: .95rem;
    font-weight: 600;
    padding: .85rem;
    cursor: pointer;
    transition: opacity .2s, transform .15s;
    margin-top: .4rem;
  }

  .btn:hover  { opacity: .9; transform: translateY(-1px); }
  .btn:active { transform: translateY(0); }

  .alerts { margin-bottom: 1.2rem; }

  .alert {
    border-radius: 8px;
    padding: .7rem 1rem;
    font-size: .88rem;
    margin-bottom: .5rem;
  }

  .alert-error   { background: rgba(248,113,113,.12); border: 1px solid rgba(248,113,113,.3); color: var(--error); }
  .alert-success { background: rgba(74,222,128,.12);  border: 1px solid rgba(74,222,128,.3);  color: var(--success); }
  .alert-success a { color: var(--accent2); }

  .footer-link {
    text-align: center;
    margin-top: 1.5rem;
    font-size: .88rem;
    color: var(--muted);
  }

  .footer-link a { color: var(--accent2); text-decoration: none; }
  .footer-link a:hover { text-decoration: underline; }
</style>
</head>
<body>
<div class="card">
  <div class="logo"><?= APP_NAME ?></div>
  <p class="subtitle">Maak een nieuw account aan</p>

  <?php if ($errors || $success): ?>
  <div class="alerts">
    <?php foreach ($errors as $e): ?>
      <div class="alert alert-error"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>
    <?php if ($success): ?>
      <div class="alert alert-success"><?= $success ?></div>
    <?php endif; ?>
  </div>
  <?php endif; ?>

  <?php if (!$success): ?>
  <form method="POST" autocomplete="off">
    <label for="username">Gebruikersnaam</label>
    <input type="text" id="username" name="username"
           value="<?= htmlspecialchars($username) ?>"
           placeholder="jouwgebruikersnaam" required autofocus>

    <label for="password">Wachtwoord</label>
    <input type="password" id="password" name="password"
           placeholder="Minimaal 8 tekens" required>

    <label for="confirm_password">Wachtwoord bevestigen</label>
    <input type="password" id="confirm_password" name="confirm_password"
           placeholder="Herhaal wachtwoord" required>

    <button class="btn" type="submit">Account aanmaken</button>
  </form>
  <?php endif; ?>

  <p class="footer-link">Al een account? <a href="login.php">Inloggen</a></p>
</div>
</body>
</html>
