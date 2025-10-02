<?php
session_start();
require_once 'config.php';

$errors = [];
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $usernameOrEmail = trim($_POST['username_or_email'] ?? '');
    $password = $_POST['password'] ?? '';

    if (!$usernameOrEmail || !$password) {
        $errors[] = 'Both fields are required.';
    } else {
        // find user by username or email
        $stmt = $pdo->prepare('SELECT id, username, email, password_hash FROM users WHERE username = :q OR email = :q LIMIT 1');
        $stmt->execute([':q' => $usernameOrEmail]);
        $user = $stmt->fetch();

        if ($user && password_verify($password, $user['password_hash'])) {
            // Successful login
            session_regenerate_id(true); // prevent session fixation
            $_SESSION['user_id'] = $user['id'];
            $_SESSION['username'] = $user['username'];
            // redirect to protected page
            header('Location: dashboard.php');
            exit;
        } else {
            $errors[] = 'Invalid credentials.';
        }
    }
}
$flash = $_SESSION['flash'] ?? null;
unset($_SESSION['flash']);
?>
<!doctype html>
<html>
<head><meta charset="utf-8"><title>Login</title></head>
<body>
  <h2>Login</h2>
  <?php if ($flash): ?>
    <p style="color:green"><?=htmlspecialchars($flash)?></p>
  <?php endif; ?>
  <?php if ($errors): ?>
    <ul style="color:red">
      <?php foreach ($errors as $err) echo "<li>" . htmlspecialchars($err) . "</li>"; ?>
    </ul>
  <?php endif; ?>
  <form method="post" action="">
    <label>Username or Email: <input name="username_or_email" required></label><br>
    <label>Password: <input name="password" type="password" required></label><br>
    <button type="submit">Login</button>
  </form>
  <p><a href="register.php">Register</a></p>
</body>
</html>
