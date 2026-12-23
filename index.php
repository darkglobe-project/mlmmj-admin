<?php
/**
 * mlmmj-admin - web panel for mlmmj mailing lists
 *
 * Login: system accounts checked by saslauthd, enabled in users_file.
 * All spool access goes through mlmmj-admin-helper.py, run by a PHP-FPM
 * pool that runs as the spool owner (normally mail).
 * Requires: PHP 7.4+, Python 3.7+, saslauthd.
 */

// --- Bootstrap ---
error_reporting(E_ALL);
ini_set('display_errors', 0);

$config = require __DIR__ . '/config.php';

session_start([
    'name'             => 'MLMMJADMIN',
    'cookie_path'      => rtrim(dirname($_SERVER['SCRIPT_NAME']), '/') . '/',
    'use_strict_mode'  => true,
    'cookie_httponly' => true,
    'cookie_secure'   => (isset($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off'),
    'cookie_samesite' => 'Strict',
    'gc_maxlifetime'  => $config['session_timeout'],
]);

// --- Helper ---
function helper(string ...$args): string {
    global $config;
    $cmd = $config['helper_cmd'];
    foreach ($args as $a) {
        $cmd .= ' ' . escapeshellarg($a);
    }
    $cmd .= ' 2>&1';
    return shell_exec($cmd) ?? '';
}

function helper_json(string ...$args) {
    $out = helper(...$args);
    return json_decode($out, true) ?? [];
}

// --- CSRF ---
function csrf_token(): string {
    if (empty($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf_token'];
}

function csrf_field(): string {
    return '<input type="hidden" name="_csrf" value="' . csrf_token() . '">';
}

function csrf_verify(): bool {
    return isset($_POST['_csrf']) && hash_equals($_SESSION['csrf_token'] ?? '', $_POST['_csrf']);
}

// --- Auth: password checked by saslauthd ---
function saslauthd_check(string $user, string $pass): bool {
    global $config;
    if ($user === '' || $pass === '') return false;
    $s = @stream_socket_client('unix://' . $config['saslauthd_socket'], $errno, $errstr, 5);
    if (!$s) { error_log("mlmmj-admin: cannot reach saslauthd: $errstr"); return false; }
    stream_set_timeout($s, 10);
    $pkt = '';
    foreach ([$user, $pass, $config['saslauthd_service'], $config['saslauthd_realm']] as $f) {
        $pkt .= pack('n', strlen($f)) . $f;
    }
    fwrite($s, $pkt);
    $len = fread($s, 2);
    if ($len === false || strlen($len) !== 2) { fclose($s); return false; }
    $n = unpack('n', $len)[1];
    $resp = $n > 0 ? (string)stream_get_contents($s, $n) : '';
    fclose($s);
    return strncmp($resp, 'OK', 2) === 0;
}

// --- Authorization: users_file, "name list list ..." or "name *" ---
function load_acl(): array {
    global $config;
    $acl = [];
    foreach (@file($config['users_file'], FILE_IGNORE_NEW_LINES) ?: [] as $line) {
        $line = trim(preg_replace('/#.*/', '', $line));
        if ($line === '') continue;
        $f = preg_split('/\s+/', $line);
        $u = array_shift($f);
        $acl[$u] = in_array('*', $f, true) ? '*' : $f;
    }
    return $acl;
}

function user_lists(?string $user) {
    if (!$user) return [];
    return load_acl()[$user] ?? [];
}

function is_logged_in(): bool {
    global $config;
    if (empty($_SESSION['user']) || empty($_SESSION['login_time'])) return false;
    // removed from users_file: out at the next request
    if (!array_key_exists($_SESSION['user'], load_acl())) {
        session_destroy();
        return false;
    }
    if (time() - $_SESSION['login_time'] > $config['session_timeout']) {
      session_destroy();
      session_start();
        return false;
    }
    return true;
}

function current_user(): ?string {
    return $_SESSION['user'] ?? null;
}

function user_can_access_list(string $listname): bool {
    $lists = user_lists(current_user());
    if ($lists !== '*' && !in_array($listname, $lists, true)) return false;
    // only lists that exist in the spool
    return in_array($listname, helper_json('lists'), true);
}

function get_accessible_lists(): array {
    $lists = user_lists(current_user());
    if ($lists === []) return [];
    $all = helper_json('lists');
    if ($lists === '*') return $all;
    return array_values(array_intersect($all, $lists));
}

// --- Routing ---
$action = $_GET['action'] ?? '';
$flash = '';
$flash_ok = false;

if (!empty($_SESSION['flash'])) {
    $flash = $_SESSION['flash'];
    $flash_ok = $_SESSION['flash_ok'] ?? false;
    unset($_SESSION['flash'], $_SESSION['flash_ok']);
}

// Handle login
if ($action === '' && $_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['username'])) {
    if (!csrf_verify()) { $flash = 'CSRF error'; }
    else {
        $username = trim($_POST['username'] ?? '');
        $password = $_POST['password'] ?? '';
        // users_file first: a name not listed there never reaches saslauthd
        if (preg_match('/^[A-Za-z0-9._@-]{1,64}$/', $username) &&
            array_key_exists($username, load_acl()) &&
            saslauthd_check($username, $password)) {
            session_regenerate_id(true);
            $_SESSION['user'] = $username;
            $_SESSION['login_time'] = time();
            header('Location: ' . $_SERVER['SCRIPT_NAME']);
            exit;
        }
        error_log('mlmmj-admin: login failed for "' . addcslashes(substr($username, 0, 64), "\0..\37\"") .
                  '" from ' . ($_SERVER['REMOTE_ADDR'] ?? '-'));
        sleep(2);
        $flash = 'Invalid credentials';
    }
}

// Handle logout
if ($action === 'logout') {
    session_destroy();
    header('Location: ' . $_SERVER['SCRIPT_NAME']);
    exit;
}

// Handle POST actions (require auth + CSRF)
if ($_SERVER['REQUEST_METHOD'] === 'POST' && is_logged_in()) {
    if (!csrf_verify()) {
        $flash = 'CSRF error';
    } else {
        $list = $_GET['list'] ?? '';
        if ($list && user_can_access_list($list)) {
            if ($action === 'add' && !empty($_POST['email'])) {
                $email = trim(strtolower($_POST['email']));
                if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
                    $flash = 'Invalid e-mail address';
                } else {
                    $result = helper_json('add', $list, $email);
                    $flash = $result['msg'] ?? 'Unknown error';
                    $flash_ok = $result['ok'] ?? false;
                }
            } elseif ($action === 'remove' && !empty($_POST['email'])) {
                $email = trim(strtolower($_POST['email']));
                $result = helper_json('remove', $list, $email);
                $flash = $result['msg'] ?? 'Unknown error';
                $flash_ok = $result['ok'] ?? false;
            }
        }
    }
}

// POST-Redirect-GET: back to the list after add/remove
if ($_SERVER['REQUEST_METHOD'] === 'POST' && is_logged_in() && in_array($action, ['add', 'remove'])) {
    $tab = $_GET['tab'] ?? 'subscribers';
    $_SESSION['flash'] = $flash;
    $_SESSION['flash_ok'] = $flash_ok;
    header('Location: ' . url('list', $_GET['list'] ?? '') . '&tab=' . $tab);
    exit;
}

// --- HTML Output ---
function e(string $s): string { return htmlspecialchars($s, ENT_QUOTES, 'UTF-8'); }
function url(string $action = '', string $list = ''): string {
    $params = [];
    if ($action) $params['action'] = $action;
    if ($list) $params['list'] = $list;
    return $_SERVER['SCRIPT_NAME'] . ($params ? '?' . http_build_query($params) : '');
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>mlmmj admin<?= isset($_GET['list']) ? ' - ' . e($_GET['list']) : '' ?></title>
<style>
:root {
    --bg: #f5f5f0;
    --fg: #1a1a1a;
    --muted: #666;
    --border: #ccc;
    --accent: #2855a0;
    --accent-light: #e8eff8;
    --danger: #b33;
    --danger-light: #fde8e8;
    --success: #2a7a2a;
    --success-light: #e8f5e8;
    --warn: #8a6d00;
    --warn-light: #fff8e0;
    --header-bg: #1a1a2e;
    --header-fg: #e0e0e0;
    --mono: 'JetBrains Mono', 'Fira Code', 'SF Mono', 'Consolas', monospace;
    --sans: 'Segoe UI', -apple-system, sans-serif;
}
* { box-sizing: border-box; margin: 0; padding: 0; }
body {
    font-family: var(--sans);
    font-size: 14px;
    color: var(--fg);
    background: var(--bg);
    line-height: 1.5;
}
header {
    background: var(--header-bg);
    color: var(--header-fg);
    padding: 12px 24px;
    display: flex;
    justify-content: space-between;
    align-items: center;
}
header h1 {
    font-family: var(--mono);
    font-size: 16px;
    font-weight: 600;
    letter-spacing: -0.5px;
}
header h1 span { color: var(--accent); }
header nav a {
    color: var(--header-fg);
    text-decoration: none;
    font-size: 13px;
    margin-left: 16px;
}
header nav a:hover { text-decoration: underline; }
main { max-width: 960px; margin: 24px auto; padding: 0 16px; }
.flash {
    padding: 10px 14px;
    border-radius: 4px;
    margin-bottom: 16px;
    font-size: 13px;
    border: 1px solid;
}
.flash-ok { background: var(--success-light); color: var(--success); border-color: #b5d8b5; }
.flash-err { background: var(--danger-light); color: var(--danger); border-color: #e8b5b5; }
.card {
    background: #fff;
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 20px;
    margin-bottom: 16px;
}
.card h2 {
    font-size: 15px;
    font-weight: 600;
    margin-bottom: 12px;
    padding-bottom: 8px;
    border-bottom: 1px solid #eee;
}
table {
    width: 100%;
    border-collapse: collapse;
    font-size: 13px;
}
th {
    text-align: left;
    padding: 8px 10px;
    background: #f8f8f5;
    border-bottom: 2px solid var(--border);
    font-weight: 600;
    font-size: 12px;
    text-transform: uppercase;
    letter-spacing: 0.5px;
    color: var(--muted);
}
td {
    padding: 7px 10px;
    border-bottom: 1px solid #eee;
    vertical-align: top;
}
tr:hover td { background: #fafaf8; }
.mono { font-family: var(--mono); font-size: 12px; }
.badge {
    display: inline-block;
    padding: 2px 8px;
    border-radius: 3px;
    font-size: 11px;
    font-weight: 600;
    text-transform: uppercase;
}
.badge-hard { background: var(--danger-light); color: var(--danger); }
.badge-soft { background: var(--warn-light); color: var(--warn); }
.badge-unknown { background: #eee; color: var(--muted); }
.badge-ok { background: var(--success-light); color: var(--success); }
.badge-mod { background: var(--accent-light); color: var(--accent); }
.stats { display: flex; gap: 16px; margin-bottom: 16px; flex-wrap: wrap; }
.stat {
    background: #fff;
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 14px 20px;
    min-width: 120px;
}
.stat-value { font-size: 28px; font-weight: 700; color: var(--accent); }
.stat-label { font-size: 11px; text-transform: uppercase; color: var(--muted); letter-spacing: 0.5px; }
input[type="text"], input[type="email"], input[type="password"],
input[type="number"], select {
    padding: 7px 10px;
    border: 1px solid var(--border);
    border-radius: 4px;
    font-family: var(--mono);
    font-size: 13px;
    background: #fff;
}
input:focus, select:focus { outline: none; border-color: var(--accent); }
button, .btn {
    padding: 7px 16px;
    border: none;
    border-radius: 4px;
    font-size: 13px;
    cursor: pointer;
    text-decoration: none;
    display: inline-block;
}
.btn-primary { background: var(--accent); color: #fff; }
.btn-primary:hover { background: #1e4080; }
.btn-danger { background: var(--danger); color: #fff; }
.btn-danger:hover { background: #922; }
.btn-small { padding: 4px 10px; font-size: 12px; }
.form-inline { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
.breadcrumb {
    font-size: 13px;
    margin-bottom: 16px;
    color: var(--muted);
}
.breadcrumb a { color: var(--accent); text-decoration: none; }
.breadcrumb a:hover { text-decoration: underline; }
.tabs { display: flex; gap: 0; margin-bottom: 16px; border-bottom: 2px solid var(--border); }
.tab {
    padding: 8px 16px;
    font-size: 13px;
    text-decoration: none;
    color: var(--muted);
    border-bottom: 2px solid transparent;
    margin-bottom: -2px;
}
.tab:hover { color: var(--fg); }
.tab.active { color: var(--accent); border-bottom-color: var(--accent); font-weight: 600; }
.diag { max-width: 400px; word-break: break-all; color: var(--muted); font-size: 12px; }
.empty { text-align: center; padding: 32px; color: var(--muted); }
.login-wrap {
    max-width: 360px;
    margin: 80px auto;
}
.login-wrap h1 {
    font-family: var(--mono);
    font-size: 20px;
    margin-bottom: 20px;
    text-align: center;
}
.login-wrap .card { padding: 28px; }
.login-wrap label { display: block; font-size: 12px; font-weight: 600; margin-bottom: 4px; color: var(--muted); }
.login-wrap input { width: 100%; margin-bottom: 14px; }
.login-wrap button { width: 100%; padding: 10px; }
.search-box { margin-bottom: 12px; }
.search-box input { width: 100%; max-width: 300px; }
@media (max-width: 600px) {
    main { padding: 0 8px; }
    .stats { flex-direction: column; }
    .form-inline { flex-direction: column; align-items: stretch; }
    table { font-size: 12px; }
    td, th { padding: 5px 6px; }
}
</style>
</head>
<body>
<?php if (!is_logged_in()): ?>
<!-- ==================== LOGIN ==================== -->
<div class="login-wrap">
    <h1><span>mlmmj</span> admin</h1>
    <?php if ($flash): ?>
        <div class="flash flash-err"><?= e($flash) ?></div>
    <?php endif; ?>
    <div class="card">
        <form method="post">
            <?= csrf_field() ?>
            <label for="username">User</label>
            <input type="text" name="username" id="username" autocomplete="username" required autofocus>
            <label for="password">Password</label>
            <input type="password" name="password" id="password" autocomplete="current-password" required>
            <button type="submit" class="btn btn-primary">Log in</button>
        </form>
    </div>
</div>

<?php elseif ($action === '' || $action === 'dashboard'): ?>
<!-- ==================== DASHBOARD ==================== -->
<?php $lists = get_accessible_lists(); ?>
<header>
    <h1><span>mlmmj</span> admin</h1>
    <nav>
        <span style="font-size:12px;color:#888"><?= e(current_user()) ?></span>
        <a href="<?= url('logout') ?>">Log out</a>
    </nav>
</header>
<main>
<?php if ($flash): ?>
    <div class="flash <?= $flash_ok ? 'flash-ok' : 'flash-err' ?>"><?= e($flash) ?></div>
<?php endif; ?>

<h2 style="font-size:18px; margin-bottom:16px;">Lists</h2>
<div class="stats">
    <div class="stat">
        <div class="stat-value"><?= count($lists) ?></div>
        <div class="stat-label">Lists</div>
    </div>
    <?php
    $total_subs = 0;
    foreach ($lists as $l) {
        $info = helper_json('list-info', $l);
        $total_subs += $info['subscribers'] ?? 0;
    }
    ?>
    <div class="stat">
        <div class="stat-value"><?= $total_subs ?></div>
        <div class="stat-label">Total subscribers</div>
    </div>
</div>

<div class="card">
<table>
    <tr>
        <th>List</th>
        <th>Subscribers</th>
        <th>Status</th>
        <th>Active bounces</th>
        <th></th>
    </tr>
    <?php foreach ($lists as $l):
        $info = helper_json('list-info', $l);
        $mlmmj_bounces = helper_json('bounces-mlmmj', $l);
    ?>
    <tr>
        <td class="mono"><strong><?= e($l) ?></strong></td>
        <td><?= $info['subscribers'] ?? 0 ?></td>
        <td>
            <?php if ($info['moderated'] ?? false): ?>
                <span class="badge badge-mod">Moderated</span>
            <?php endif; ?>
            <?php if ($info['subonlypost'] ?? false): ?>
                <span class="badge badge-ok">Subscribers only</span>
            <?php endif; ?>
        </td>
        <td>
            <?php if (count($mlmmj_bounces) > 0): ?>
                <span class="badge badge-hard"><?= count($mlmmj_bounces) ?></span>
            <?php else: ?>
                <span style="color:var(--muted)">0</span>
            <?php endif; ?>
        </td>
        <td style="text-align:right">
            <a href="<?= url('list', $l) ?>" class="btn btn-primary btn-small">Manage</a>
        </td>
    </tr>
    <?php endforeach; ?>
</table>
</div>
</main>

<?php elseif ($action === 'list' && isset($_GET['list'])): ?>
<!-- ==================== LIST VIEW ==================== -->
<?php
$list = $_GET['list'];
if (!user_can_access_list($list)) { echo '<p>Access denied</p>'; exit; }
$tab = $_GET['tab'] ?? 'subscribers';
$info = helper_json('list-info', $list);
$subs = helper_json('subscribers', $list);
?>
<header>
    <h1><span>mlmmj</span> admin</h1>
    <nav>
        <span style="font-size:12px;color:#888"><?= e(current_user()) ?></span>
        <a href="<?= url() ?>">Dashboard</a>
        <a href="<?= url('logout') ?>">Log out</a>
    </nav>
</header>
<main>
<div class="breadcrumb">
    <a href="<?= url() ?>">Lists</a> &rsaquo; <strong><?= e($list) ?></strong>
</div>

<?php if ($flash): ?>
    <div class="flash <?= $flash_ok ? 'flash-ok' : 'flash-err' ?>"><?= e($flash) ?></div>
<?php endif; ?>

<div class="stats">
    <div class="stat">
        <div class="stat-value"><?= $info['subscribers'] ?? 0 ?></div>
        <div class="stat-label">Subscribers</div>
    </div>
    <div class="stat">
        <div class="stat-value"><?= count(helper_json('bounces-mlmmj', $list)) ?></div>
        <div class="stat-label">Active bounces (mlmmj)</div>
    </div>
</div>

<div class="tabs">
    <a class="tab <?= $tab === 'subscribers' ? 'active' : '' ?>"
       href="<?= url('list', $list) ?>&tab=subscribers">Subscribers</a>
    <a class="tab <?= $tab === 'bounces' ? 'active' : '' ?>"
       href="<?= url('list', $list) ?>&tab=bounces">Bounce log</a>
    <a class="tab <?= $tab === 'mlmmj_bounces' ? 'active' : '' ?>"
       href="<?= url('list', $list) ?>&tab=mlmmj_bounces">mlmmj bounces</a>
</div>

<?php if ($tab === 'subscribers'): ?>
<!-- --- Subscribers tab --- -->
<div class="card">
    <h2>Add subscriber</h2>
    <form method="post" action="<?= url('add', $list) ?>&tab=subscribers" class="form-inline">
        <?= csrf_field() ?>
        <input type="email" name="email" placeholder="name@example.org" required>
        <button type="submit" class="btn btn-primary">Add</button>
    </form>
</div>

<div class="card">
    <h2>Subscribers (<?= count($subs) ?>)</h2>
    <div class="search-box">
        <input type="text" id="sub-search" placeholder="Search..." oninput="filterTable()">
    </div>
    <?php if (empty($subs)): ?>
        <div class="empty">No subscribers</div>
    <?php else: ?>
    <table id="sub-table">
        <tr><th>Indirizzo</th><th style="width:100px"></th></tr>
        <?php foreach ($subs as $sub): ?>
        <tr>
            <td class="mono"><?= e($sub) ?></td>
            <td style="text-align:right">
                <form method="post" action="<?= url('remove', $list) ?>&tab=subscribers"
                      style="display:inline"
                      onsubmit="return confirm(<?= e(json_encode('Remove ' . $sub . '?')) ?>)">
                    <?= csrf_field() ?>
                    <input type="hidden" name="email" value="<?= e($sub) ?>">
                    <button type="submit" class="btn btn-danger btn-small">Remove</button>
                </form>
            </td>
        </tr>
        <?php endforeach; ?>
    </table>
    <?php endif; ?>
</div>
<script>
function filterTable() {
    const q = document.getElementById('sub-search').value.toLowerCase();
    const rows = document.querySelectorAll('#sub-table tr:not(:first-child)');
    rows.forEach(r => {
        r.style.display = r.textContent.toLowerCase().includes(q) ? '' : 'none';
    });
}
</script>

<?php elseif ($tab === 'bounces'): ?>
<!-- --- Bounce log tab --- -->
<?php
$days = intval($_GET['days'] ?? $config['bounce_display_days']);
$bounces_summary = helper_json('bounces-summary', $list, (string)$days);
$bounces_detail = helper_json('bounces-log', $list, (string)$days);
?>
<div class="card">
    <h2>Filter</h2>
    <form class="form-inline" method="get">
        <input type="hidden" name="action" value="list">
        <input type="hidden" name="list" value="<?= e($list) ?>">
        <input type="hidden" name="tab" value="bounces">
        <label>Last</label>
        <select name="days" onchange="this.form.submit()">
            <?php foreach ([7, 14, 30, 60, 90] as $d): ?>
                <option value="<?= $d ?>" <?= $d === $days ? 'selected' : '' ?>><?= $d ?> days</option>
            <?php endforeach; ?>
        </select>
    </form>
</div>

<div class="card">
    <h2>Summary by address (last <?= $days ?> days)</h2>
    <?php if (empty($bounces_summary)): ?>
        <div class="empty">No bounces logged</div>
    <?php else: ?>
    <table>
        <tr>
            <th>Address</th>
            <th>Total</th>
            <th>Hard</th>
            <th>Soft</th>
            <th>Last</th>
            <th>Status</th>
            <th>Diagnostic</th>
        </tr>
        <?php foreach ($bounces_summary as $bs): ?>
        <tr>
            <td class="mono"><?= e($bs['address']) ?></td>
            <td><strong><?= $bs['count'] ?></strong></td>
            <td>
                <?php if ($bs['hard'] > 0): ?>
                    <span class="badge badge-hard"><?= $bs['hard'] ?></span>
                <?php else: ?>0<?php endif; ?>
            </td>
            <td>
                <?php if ($bs['soft'] > 0): ?>
                    <span class="badge badge-soft"><?= $bs['soft'] ?></span>
                <?php else: ?>0<?php endif; ?>
            </td>
            <td style="white-space:nowrap"><?= e($bs['last_bounce']) ?></td>
            <td class="mono"><?= e($bs['last_status']) ?></td>
            <td class="diag"><?= e($bs['last_diagnostic']) ?></td>
        </tr>
        <?php endforeach; ?>
    </table>
    <?php endif; ?>
</div>

<div class="card">
    <h2>Chronological detail</h2>
    <?php if (empty($bounces_detail)): ?>
        <div class="empty">No bounces logged</div>
    <?php else: ?>
    <table>
        <tr>
            <th>Date</th>
            <th>Address</th>
            <th>Type</th>
            <th>Status</th>
            <th>Diagnostic</th>
            <th>MTA</th>
        </tr>
        <?php foreach (array_slice($bounces_detail, 0, 200) as $b): ?>
        <tr>
            <td style="white-space:nowrap"><?= e($b['timestamp'] ?? '') ?></td>
            <td class="mono"><?= e($b['address'] ?? '') ?></td>
            <td>
                <?php $bt = $b['bounce_type'] ?? 'unknown'; ?>
                <span class="badge badge-<?= e($bt) ?>"><?= e($bt) ?></span>
            </td>
            <td class="mono"><?= e($b['status'] ?? '') ?></td>
            <td class="diag"><?= e($b['diagnostic'] ?? '') ?></td>
            <td class="mono" style="font-size:11px"><?= e($b['remote_mta'] ?? '') ?></td>
        </tr>
        <?php endforeach; ?>
    </table>
    <?php if (count($bounces_detail) > 200): ?>
        <p style="text-align:center;color:var(--muted);margin-top:8px;">
            Showing 200 of <?= count($bounces_detail) ?> bounces
        </p>
    <?php endif; ?>
    <?php endif; ?>
</div>

<?php elseif ($tab === 'mlmmj_bounces'): ?>
<!-- --- mlmmj native bounces tab --- -->
<?php $mlmmj_b = helper_json('bounces-mlmmj', $list); ?>
<div class="card">
    <h2>Active bounces in mlmmj (<?= count($mlmmj_b) ?>)</h2>
    <p style="font-size:12px;color:var(--muted);margin-bottom:12px">
        Addresses with pending bounces in mlmmj's own records.
        An address that keeps bouncing gets a probe from mlmmj-maintd and is
        unsubscribed once it has bounced for longer than bouncelife
        (<?= e((string)round(($info['bouncelife'] ?? 432000) / 86400, 1)) ?> days).
    </p>
    <?php if (empty($mlmmj_b)): ?>
        <div class="empty">No active bounces</div>
    <?php else: ?>
    <table>
        <tr><th>Indirizzo</th></tr>
        <?php foreach ($mlmmj_b as $addr): ?>
        <tr><td class="mono"><?= e($addr) ?></td></tr>
        <?php endforeach; ?>
    </table>
    <?php endif; ?>
</div>

<?php endif; // tab ?>

</main>

<?php endif; // action ?>

</body>
</html>
