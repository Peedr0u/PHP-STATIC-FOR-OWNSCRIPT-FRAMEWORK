<?php
/**
 * OwnScript 1.0.0A — simple CLI, plain functions, no OOP.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 Pedro Henriques Soares da Silva
 *
 * Flow: banner -> prompt -> typed commands.
 *
 * Commands:
 *   new app      create a Linux project
 *   play         finder -> open the project in Firefox
 *   build        build an AppImage with Firefox and PHP bundled
 *   server down  stop servers started by OwnScript
 *   status       show running servers
 *   doctor       environment checks
 *   version / info / help / stop
 */

define('OWNSCRIPT_VERSION', '1.0.0A');
define('OWNSCRIPT_ROOT', __DIR__);
define('OWNSCRIPT_TOKEN_PARAM', 'YOUR_TOKEN');
define('OWNSCRIPT_TOKEN_VALUE', 'YOUR-CUSTOMIZED-TOKEN');
define('OWNSCRIPT_PHP_URL', 'https://raw.githubusercontent.com/Peedr0u/PHP-STATIC-FOR-OWNSCRIPT-FRAMEWORK/main/php-8.3.0-cli-linux-x86_64.tar.gz');
define('OWNSCRIPT_DISTRIBUTOR_NAME', 'Pedro Henriques Soares da Silva');
define('OWNSCRIPT_DISTRIBUTOR_CONTACT', 'https://github.com/Peedr0u');
define('OWNSCRIPT_WMCTRL_VERSION', '1.07');
define('OWNSCRIPT_WMCTRL_DEBIAN_REVISION', '7');

/* =====================================================================
 * COLORS
 * ===================================================================== */

$GLOBALS['OS_COLOR'] = function_exists('stream_isatty')
    && @stream_isatty(STDOUT)
    && getenv('NO_COLOR') === false;

function os_paint($style, $text)
{
    if (!$GLOBALS['OS_COLOR']) return $text;
    return "\033[" . $style . "m" . $text . "\033[0m";
}

function os_green($t)  { return os_paint('0;32', $t); }
function os_cyan($t)   { return os_paint('1;36', $t); }
function os_yellow($t) { return os_paint('0;33', $t); }
function os_red($t)    { return os_paint('0;31', $t); }
function os_gray($t)   { return os_paint('0;90', $t); }
function os_bold($t)   { return os_paint('1;37', $t); }

function os_error($message) { fwrite(STDERR, os_red('❌ ' . $message) . PHP_EOL); }
function os_ok($message)    { echo os_green('✅ ' . $message) . PHP_EOL; }
function os_warn($message)  { echo os_yellow('⚠️  ' . $message) . PHP_EOL; }
function os_note($message)   { echo os_cyan('🔷 ' . $message) . PHP_EOL; }

/* =====================================================================
 * WROUDE CODE EMBEDDED
 * Window API, window-controls component, control.sh and Firefox profile.
 * ===================================================================== */

$GLOBALS['OS_COMMON_PHP'] = <<<'PHP'
<?php
// _common.php — origin allowlist, token and JSON helpers

$port = (int) (getenv('OWNSCRIPT_PORT') ?: {{PORT}});
$allowedOrigins = [
    'http://127.0.0.1:' . $port,
    'http://localhost:' . $port,
];

$origin = $_SERVER['HTTP_ORIGIN'] ?? '';
if ($origin !== '') {
    $ok = in_array($origin, $allowedOrigins, true);
    if (!$ok && $port === 0) {
        $ok = (strpos($origin, 'http://127.0.0.1:') === 0 || strpos($origin, 'http://localhost:') === 0);
    }
    if (!$ok) {
        http_response_code(403);
        exit;
    }
}
if ($origin !== '') {
    header('Access-Control-Allow-Origin: ' . $origin);
    header('Vary: Origin');
}
header('Access-Control-Allow-Headers: Content-Type, X-Ownscript-Token');
header('Access-Control-Allow-Methods: GET, POST, OPTIONS');
if (($_SERVER['REQUEST_METHOD'] ?? '') === 'OPTIONS') { http_response_code(204); exit; }
header('Content-Type: application/json; charset=utf-8');

function respond(array $data, int $code = 200): void
{
    http_response_code($code);
    echo json_encode($data, JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
    exit;
}

function fail(string $error, int $code = 400): void
{
    respond(['ok' => false, 'error' => $error], $code);
}

function request_body(): array
{
    $json = json_decode(file_get_contents('php://input'), true);
    return is_array($json) ? $json : [];
}

$expectedToken = getenv('OWNSCRIPT_TOKEN');
if ($expectedToken === false || $expectedToken === '') {
    $tokenFile = dirname(__DIR__) . '/.token';
    $expectedToken = is_file($tokenFile) ? trim((string) file_get_contents($tokenFile)) : '';
}
$receivedToken = $_SERVER['HTTP_X_OWNSCRIPT_TOKEN'] ?? '';
if ($expectedToken === '' || !hash_equals($expectedToken, $receivedToken)) {
    fail('unauthorized', 401);
}
PHP;

$GLOBALS['OS_WINDOW_API'] = <<<'PHP'
<?php
require __DIR__ . '/_common.php';

if ($_SERVER['REQUEST_METHOD'] !== 'POST') fail('method not allowed', 405);
if (!in_array($_SERVER['REMOTE_ADDR'] ?? '', ['127.0.0.1', '::1'], true)) {
    fail('window control is local only', 403);
}

$action = request_body()['action'] ?? '';
if (!is_string($action) || !in_array($action, ['minimize', 'maximize', 'close', 'focus'], true)) {
    fail('action not allowed');
}

function pids_listening_on_port(int $port): array
{
    $inodes = [];
    foreach (['/proc/net/tcp', '/proc/net/tcp6'] as $file) {
        $lines = @file($file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        if (!is_array($lines)) continue;
        foreach (array_slice($lines, 1) as $line) {
            $fields = preg_split('/\s+/', trim($line));
            if (count($fields) < 10 || $fields[3] !== '0A') continue;
            $separator = strrpos($fields[1], ':');
            if ($separator === false) continue;
            if (hexdec(substr($fields[1], $separator + 1)) !== $port) continue;
            $inodes[$fields[9]] = true;
        }
    }
    if (!$inodes) return [];
    $pids = [];
    foreach (glob('/proc/[0-9]*/fd') ?: [] as $dir) {
        if (!preg_match('#^/proc/(\d+)/fd$#D', $dir, $m)) continue;
        foreach (@scandir($dir) ?: [] as $fd) {
            $target = @readlink($dir . '/' . $fd);
            if (is_string($target) && preg_match('/^socket:\[(\d+)\]$/', $target, $s) && isset($inodes[$s[1]])) {
                $pids[(int) $m[1]] = true;
                break;
            }
        }
    }
    return array_map('intval', array_keys($pids));
}

function process_arguments(int $pid): array
{
    $line = @file_get_contents('/proc/' . $pid . '/cmdline');
    if (!is_string($line) || $line === '') return [];
    return array_values(array_filter(explode("\0", $line), static function ($v) { return $v !== ''; }));
}

function is_php_server(int $pid): bool
{
    return in_array('-S', process_arguments($pid), true);
}

function stop_workerman(string $serverFile): void
{
    $php = PHP_BINARY;
    if (!is_executable($php)) fail('PHP CLI not found', 500);
    $process = @proc_open([$php, $serverFile, 'stop'], [
        0 => ['file', '/dev/null', 'r'],
        1 => ['pipe', 'w'],
        2 => ['pipe', 'w'],
    ], $pipes, dirname($serverFile));
    if (!is_resource($process)) fail('could not stop Workerman', 500);
    stream_get_contents($pipes[1]);
    $error = stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    if (proc_close($process) !== 0) {
        fail(trim($error) !== '' ? trim($error) : 'failed to stop Workerman', 500);
    }
}

function schedule_stop(array $pids): void
{
    if (!$pids) return;
    $command = 'sleep 1; kill -TERM ' . implode(' ', array_map('intval', $pids));
    $shell = 'nohup sh -c ' . escapeshellarg($command) . ' >/dev/null 2>&1 </dev/null &';
    @proc_open(['/bin/sh', '-c', $shell], [
        0 => ['file', '/dev/null', 'r'],
        1 => ['file', '/dev/null', 'a'],
        2 => ['file', '/dev/null', 'a'],
    ], $pipes);
}

if ($action === 'close') {
    $server = realpath(dirname(__DIR__) . '/backend/server.php');
    if ($server !== false) stop_workerman($server);
    $port = (int) (getenv('OWNSCRIPT_PORT') ?: 8283);
    $pids = array_values(array_filter(pids_listening_on_port($port), 'is_php_server'));
    schedule_stop($pids);
}

$script = dirname(__DIR__) . '/backend/control.sh';
if (!is_file($script) || !is_executable($script)) {
    fail('control.sh is missing or not executable', 501);
}
$process = @proc_open([$script, $action], [
    0 => ['file', '/dev/null', 'r'],
    1 => ['file', '/dev/null', 'a'],
    2 => ['pipe', 'w'],
], $pipes, dirname($script));
if (!is_resource($process)) fail('could not start window control', 500);
$error = stream_get_contents($pipes[2]);
fclose($pipes[2]);
if (proc_close($process) !== 0) {
    fail(trim($error) !== '' ? trim($error) : 'window control failed', 500);
}
respond(['ok' => true, 'message' => 'Action completed.']);
PHP;

$GLOBALS['OS_WINDOW_JS'] = <<<'JS'
const OS_WC_CSS = `
window-controls { display: inline-flex; align-items: center; gap: 4px; }
window-controls .wwc-button {
  width: 30px; height: 30px; padding: 0;
  display: grid; place-items: center;
  border: 0; border-radius: 50%;
  background: transparent; color: #e8e8e8;
  font: 16px system-ui, "Cantarell", "Ubuntu", sans-serif;
  line-height: 1;
  cursor: pointer;
  transition: background-color .12s ease;
}
window-controls .wwc-button:hover { background: rgba(255, 255, 255, .14); }
window-controls .wwc-button:active { background: rgba(255, 255, 255, .24); }
window-controls .wwc-button:focus-visible { outline: 2px solid #3584e4; outline-offset: 1px; }
window-controls .wwc-button[data-action="close"]:hover { background: #e01b24; color: #ffffff; }
window-controls .wwc-status { position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); white-space: nowrap; }
`;

class WindowControls extends HTMLElement {
  connectedCallback() {
    if (this._started) return;
    this._started = true;
    if (!document.getElementById('os-wc-css')) {
      const style = document.createElement('style');
      style.id = 'os-wc-css';
      style.textContent = OS_WC_CSS;
      document.head.appendChild(style);
    }
    this.addEventListener('click', (event) => {
      const button = event.target.closest('[data-action]');
      if (button) this.sendAction(button.dataset.action);
    });
    this.innerHTML = `
      <button class="wwc-button" type="button" data-action="minimize" title="Minimize" aria-label="Minimize">−</button>
      <button class="wwc-button" type="button" data-action="maximize" title="Maximize" aria-label="Maximize">□</button>
      <button class="wwc-button" type="button" data-action="close" title="Close" aria-label="Close">×</button>
      <span class="wwc-status" role="status" aria-live="polite"></span>`;
  }

  get apiUrl() {
    return (this.getAttribute('api') || './api').replace(/\/+$/, '');
  }

  async sendAction(action) {
    const status = this.querySelector('.wwc-status');
    status.textContent = '';
    try {
      const response = await fetch(`${this.apiUrl}/window-action.php`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Ownscript-Token': this.getAttribute('token') || '',
        },
        body: JSON.stringify({ action }),
      });
      const data = await response.json();
      if (!response.ok || data.ok !== true) throw new Error(data.error || 'Window control failed.');
      status.textContent = data.message || 'Action completed.';
    } catch (error) {
      status.textContent = error.message;
    }
  }
}

customElements.define('window-controls', WindowControls);
JS;

$GLOBALS['OS_CONTROL_SH'] = <<<'SH'
#!/bin/bash
set -u

action="${1:-}"
BACKEND_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APPDIR="$(cd "$BACKEND_DIR/../../../../.." && pwd)"
TITLE="${OWNSCRIPT_WINDOW_TITLE:-OwnScript}"
LOG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/ownscript"
LOG_FILE="$LOG_DIR/window-control.log"

export LD_LIBRARY_PATH="$APPDIR/usr/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"

XDOTOOL="$APPDIR/usr/bin/xdotool"
[ -x "$XDOTOOL" ] || XDOTOOL="$(command -v xdotool 2>/dev/null || true)"
WMCTRL="$APPDIR/usr/bin/wmctrl"
[ -x "$WMCTRL" ] || WMCTRL="$(command -v wmctrl 2>/dev/null || true)"

fail() {
  local message="$1"
  mkdir -p "$LOG_DIR" 2>/dev/null || true
  printf '%s [%s] %s\n' "$(date '+%Y-%m-%dT%H:%M:%S%z')" "$action" "$message" >> "$LOG_FILE" 2>/dev/null || true
  printf '%s\n' "$message" >&2
  exit 1
}

run() {
  local tool="$1" output
  shift
  if output=$("$tool" "$@" 2>&1); then return 0; fi
  fail "${output:-failed to run $tool}"
}

[[ "$#" -ne 1 ]] && fail 'usage: control.sh minimize|maximize|close|focus'
case "$action" in minimize|maximize|close|focus) ;; *) fail 'action not allowed' ;; esac
[[ -n "${DISPLAY:-}" ]] || fail 'DISPLAY is not set; an X11/XWayland session is required.'

case "$action" in
  minimize)
    [[ -n "$XDOTOOL" ]] || fail 'xdotool not found'
    [[ -n "$WMCTRL" ]] || fail 'wmctrl not found'
    list="$("$WMCTRL" -l 2>&1)" || fail "wmctrl failed: ${list:-no details}"
    mapfile -t windows < <(awk -v t="$TITLE" 'tolower($0) ~ tolower(t) { print $1 }' <<< "$list")
    ((${#windows[@]} > 0)) || fail "no window named '$TITLE' found"
    for window in "${windows[@]}"; do run "$XDOTOOL" windowminimize "$window"; done
    ;;
  maximize)
    [[ -n "$WMCTRL" ]] || fail 'wmctrl not found'
    run "$WMCTRL" -x -r "$TITLE" -b toggle,maximized_vert,maximized_horz
    ;;
  close)
    [[ -n "$WMCTRL" ]] || fail 'wmctrl not found'
    run "$WMCTRL" -x -c "$TITLE"
    ;;
  focus)
    [[ -n "$WMCTRL" ]] || fail 'wmctrl not found'
    run "$WMCTRL" -x -a "$TITLE"
    ;;
esac
SH;


function os_profile_css($buttons)
{
    return $buttons === 'custom' ? $GLOBALS['OS_PROFILE_CSS_CUSTOM'] : $GLOBALS['OS_PROFILE_CSS_NATIVE'];
}
$GLOBALS['OS_PROFILE_JS'] = <<<'JS'
// OwnScript Firefox profile.
// Keeps the browser looking like a plain application window.

// 1. Allow native user interface customisation through CSS.
user_pref("toolkit.legacyUserProfileCustomizations.stylesheets", true);
// Keep Firefox title bar with native window buttons.
user_pref("browser.tabs.drawInTitlebar", true);

// 2. Suppress the welcome page and onboarding entirely.
user_pref("browser.aboutwelcome.enabled", false);
user_pref("startup.homepage_welcome_url", "");
user_pref("startup.homepage_override_url", "");
user_pref("browser.startup.homepage_override.mstone", "ignore");
user_pref("browser.shell.checkDefaultBrowser", false);
user_pref("trailhead.firstrun.didSeeAboutWelcome", true);
user_pref("browser.uitour.enabled", false);

// 3. Block privacy notices, terms of use and telemetry prompts.
user_pref("browser.termsofuse.prefMigrationCheck", false);
user_pref("browser.termsofuse.accepted", true);
user_pref("termsofuse.acceptedVersion", 4);
user_pref("toolkit.telemetry.reportingpolicy.firstRun", false);
user_pref("privacy.privacynotice.accepted", true);
user_pref("datareporting.healthreport.uploadEnabled", false);
user_pref("datareporting.policy.dataSubmissionEnabled", false);
user_pref("datareporting.policy.dataSubmissionPolicyAcceptedVersion", 2);
user_pref("privacy.trackingprotection.enabled", false);
user_pref("privacy.trackingprotection.introURL", "");
user_pref("nimbus.firstUpdateComplete", true);

// 4. Suppress crash and session restore dialogs.
user_pref("browser.sessionstore.resume_from_crash", false);
user_pref("browser.sessionstore.max_resumed_crashes", 0);
user_pref("browser.sessionstore.enabled", false);
user_pref("browser.startup.page", 1);
user_pref("browser.startup.couldRestoreSession.count", 0);
user_pref("browser.startup.couldRestoreSession.dismissed", true);
user_pref("browser.sessionstore.privacy_level", 2);
user_pref("browser.sessionstore.resume_session_once", false);

// 5. Disable developer tools.
user_pref("devtools.enabled", false);
user_pref("devtools.debugger.remote-enabled", false);
user_pref("devtools.chrome.enabled", false);
user_pref("devtools.policy.disabled", true);

// 6. Disable caret browsing (F7) and its confirmation prompt.
user_pref("accessibility.browsewithcaret", false);
user_pref("accessibility.warn_on_browsewithcaret", false);

// 7. Disable the password manager.
user_pref("signon.rememberSignons", false);
user_pref("signon.autofillForms", false);
user_pref("signon.showAutoCompleteFooter", false);
JS;

$GLOBALS['OS_PROFILE_CSS_NATIVE'] = <<<'CSS'
/* OwnScript - native Firefox title bar (tabs/extra UI hidden). */

/* Remove the navigation bar, address bar and their buttons. */
#nav-bar,
#urlbar-container,
#urlbar,
#identity-box,
#tracking-protection-icon-container,
#page-action-buttons {
  display: none !important;
  visibility: collapse !important;
  height: 0 !important;
}

/* Hide tabs and extra tab-strip items, but keep the title bar/window buttons. */
#tabbrowser-tabs,
#alltabs-button,
#new-tab-button,
#tabs-newtab-button,
#firefox-view-button,
#wrapper-firefox-view-button,
#private-browsing-indicator-with-label,
#tabbrowser-arrowscrollbox-periphery,
.titlebar-spacer[type="pre-tabs"],
.titlebar-spacer[type="post-tabs"] {
  display: none !important;
  visibility: collapse !important;
}

/* Keep TabsToolbar visible so native minimize/maximize/close buttons remain. */
#TabsToolbar {
  min-height: 29px !important;
  padding-top: 2px !important;
  padding-bottom: 2px !important;
}
#TabsToolbar-customization-target {
  min-height: 29px !important;
}

/* Remove the top menu (File, Edit, View, ...). */
#toolbar-menubar,
#menubar-items {
  display: none !important;
  visibility: collapse !important;
}

/* Remove the sidebar and its panels. */
#sidebar-box,
#sidebar-header,
#sidebar-splitter {
  display: none !important;
  visibility: collapse !important;
  width: 0 !important;
}

/* Let the content area fill the whole screen with no borders. */
#main-window,
#content-deck,
#browser,
appcontent,
#appcontent,
browser[type="content"] {
  margin: 0 !important;
  padding: 0 !important;
  border: none !important;
  background-color: #000000 !important;
}

/* Block the right-click context menu completely. */
#contentAreaContextMenu {
  display: none !important;
  visibility: collapse !important;
  pointer-events: none !important;
}

/* Hide the link/status panel in the bottom left corner. */
#statuspanel {
  display: none !important;
}
CSS;

$GLOBALS['OS_PROFILE_CSS_CUSTOM'] = <<<'CSS'
/* OwnScript - application-like Firefox window (custom HTML window controls). */

/* Remove the navigation bar, address bar and their buttons. */
#nav-bar,
#urlbar-container,
#urlbar,
#identity-box,
#tracking-protection-icon-container,
#page-action-buttons {
  display: none !important;
  visibility: collapse !important;
  height: 0 !important;
}

/* Remove the tab strip and its header completely. */
#TabsToolbar,
#TabsToolbar-customization-target,
.tabbrowser-tab,
#alltabs-button,
#new-tab-button,
#tabs-newtab-button,
#firefox-view-button {
  display: none !important;
  visibility: collapse !important;
  height: 0 !important;
}

/* Remove the top menu (File, Edit, View, ...). */
#toolbar-menubar,
#menubar-items {
  display: none !important;
  visibility: collapse !important;
}

/* Remove the sidebar and its panels. */
#sidebar-box,
#sidebar-header,
#sidebar-splitter {
  display: none !important;
  visibility: collapse !important;
  width: 0 !important;
}

/* Let the content area fill the whole screen with no borders. */
#main-window,
#content-deck,
#browser,
appcontent,
#appcontent,
browser[type="content"] {
  margin: 0 !important;
  padding: 0 !important;
  border: none !important;
  background-color: #000000 !important;
}

/* Block the right-click context menu completely. */
#contentAreaContextMenu {
  display: none !important;
  visibility: collapse !important;
  pointer-events: none !important;
}

/* Hide the link/status panel in the bottom left corner. */
#statuspanel {
  display: none !important;
}
CSS;

$GLOBALS['OS_FIREFOX_POLICIES'] = <<<'JSON'
{
  "policies": {
    "DisableTelemetry": true,
    "DisableFirefoxStudies": true,
    "DontCheckDefaultBrowser": true,
    "DisableAppUpdate": true,
    "DisableDeveloperTools": true,
    "DisablePocket": true,
    "SkipTermsOfUse": true,
    "OverrideFirstRunPage": "",
    "OverridePostUpdatePage": "",
    "UserMessaging": {
      "ExtensionRecommendations": false,
      "FeatureRecommendations": false,
      "UrlbarInterventions": false,
      "SkipOnboarding": true,
      "MoreFromMozilla": false,
      "Locked": true
    },
    "Preferences": {
      "browser.aboutwelcome.enabled": false,
      "browser.termsofuse.prefMigrationCheck": false,
      "browser.termsofuse.accepted": true,
      "termsofuse.acceptedVersion": 4,
      "privacy.privacynotice.accepted": true,
      "toolkit.telemetry.reportingpolicy.firstRun": false,
      "datareporting.healthreport.uploadEnabled": false,
      "datareporting.policy.dataSubmissionEnabled": false,
      "datareporting.policy.dataSubmissionPolicyAcceptedVersion": 2,
      "browser.sessionstore.resume_from_crash": false,
      "browser.startup.page": 1,
      "browser.sessionstore.max_resumed_crashes": 0
    }
  }
}
JSON;

$GLOBALS['OS_OWN_LICENSE'] = <<<'TXT'
MIT License

Copyright (c) 2026 Pedro Henriques Soares da Silva

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
TXT;

$GLOBALS['OS_ICON_B64'] = 'iVBORw0KGgoAAAANSUhEUgAAAQAAAAEACAIAAADTED8xAAAFtklEQVR42u3dy3HbWhAEUKwVBHN01g7B5fLCGagoCZ/p6dOFvcC5fS4APpjveIkU5zACAUAEABEARAAQAUAEABEARAAQAUAEABEARAAQAUAEABEARAAQAUAEABEARAAQAUAEABEARAAQAUAEABEARAAQAUAEABEARAAQAUAEABEAluT3r49vH6YHQEvXqQBA43kAQOlhAEDvSQBA70kAQO9JAED1MQBA9TEAQO9JAED1MQBA9TEAQPsZAED1MQBA9TEAQPsZAED1MQBA+xkoBqCyGPQC0FQGegHoKAOlAFQTg14AGslALwBdZKAXgBYy0AtA/xjoBbC7JQwAENwPHxmArvYbQqiBQ/vTl9xAigBYZsPpBWB1TakXgEU1rl4AFtLoegFYQgPsBWDlTBIAC2aelQCslqn2Ali2SOnns9XAof0Rr+4YMgABq+KcAWhckvQvWJoNHNof+hV76AcBYMNdxMo38gHQ/mvP8M/ff28eiZ8u1MCh/ded3vuNP90DAwA8U4uzSv9zDCsXYi2AsUMf0vtvS2AAgGt7cH/1v8pg04rsBDBw1vOrfwODBgOH9n/jlOZU/0sMGKgDcPr5zKz++wwWLNAqANrPAAAB7U+p/psM0ldqCYA5+8qOjf/SS8HWi8Bh+19Z/SsuBQBkADjrNHa0/3MDoUu2AcDw7X9T+080sO8icDRv/z3tn2+gC4D2MzDEQCmAzvafZQAA7WdgiQEA6tr/iQEAUgFo/w4D+wG4+XEjNMoAAKXtdxGoA6D9pxsAILv9APz8RijdwGH7dwCQCkD7VxrYCcD2D8BAA4ft39F8EQDAAUAZAF1/3wAAtn8Xgc0GDtu/o/kisBmA7f/OiwAA903H9t9wEQAAAABWAHD/4y5orIEiAJp99UUAAAAAAMADgMcAAJ4digeAHY8BALj/qb4LAgAAAMIBeAIGYLIBABwAeAJ2tD4HVwDQZo8BADgAAMABAAAOAABwAACAAwAAHAAA4AAAAAcAADgAAMABAAAAAAAAAAAAAAAAXof2OjQAjwNwEfAPYgAAAIAcAB4DAPCrEAAAAIDnYE/AAPhpRD+NCIC7IPc/AAAAAAAeAzwA7AfgMcADgP9HGAAAAOAuyP0PAC4Ctn8AHgPAwBXbPwAuArb/vPaXAmDA9g+AxgMQDoCBre3fCcBFAIBp7Y8HwIDtH4Af/Wntv2iwALgI2P6nt78LAAPnth+AJQBqDVw3TwBcBGz/Ae3fA4CBBe0HwI1Q9c1PCwAGtH9I+3sB1Bq4dHQAMKD9Se1fCICBxPY3ApizlzQYuHpWoe3fCeDEXW13+23/awGcu7Qrqz+n/b0Apm0qywzcNpzc9m8GcMUyF278u7f/5wEwoP0AfGQZGMvgkVEAUGpgFIMHhxDd/ikAxs56PoNnP3t6+4sAXN2DmdUf234Awob+/p8Y0vt7Pmx6++sA3FyL+0sf0X4Agqf/k797aeMf/3SJ7R8HIGUN7jnJlR9qWt9KAZy1Egt6nzj2zQASFyO6+s3tHwogd0mcc1b7AbhwbdrOEADLc+bHMd52AI/cW78KYqoxAKyWeQKQ/QWLSQIQ/F276q8f4GEJdxswug0AXgP+m6verxzXYVGXrasprQXwGvMWmuGsuVSGAXgNexPTQNIfmfIAvEa+jWwIoV8YRAJ4TX0jf9OrOyVfl6UCmF+Imb/DrP17AMS1ZOsRXaFsAAxofzsABrS/HQAD2t8OgAHtbweAgeoDwID21wNgQPvbAWCg+gAwoP31ADBQfQAY0P56ABioPgAYqD4ADGg/ABioPgAYfFh9ABolWGsAShlYXwBKGVhTABolWEEAGiVYLwAaJVgdAOowWAUAujyYMwAtKkwPABEARAAQAUAEABEARAAQAUAEABEARAAQAUAEABEARAAQAUAEABEARAAQAUAAEAFABAARAEQAEAFABAARAEQAEAFABAARAETy8x+LI/Z/ARR2GAAAAABJRU5ErkJggg==';

/* =====================================================================
 * GENERAL HELPERS
 * ===================================================================== */

function os_home()
{
    $home = getenv('HOME');
    if (is_string($home) && $home !== '') return rtrim($home, '/');
    if (function_exists('posix_getpwuid')) {
        $info = @posix_getpwuid(posix_geteuid());
        if (is_array($info) && !empty($info['dir'])) return rtrim($info['dir'], '/');
    }
    return sys_get_temp_dir();
}

function os_apps_dir()
{
    return os_home() . '/apps';
}

function os_config_dir()
{
    $base = getenv('XDG_CONFIG_HOME');
    if (!is_string($base) || $base === '') $base = os_home() . '/.config';
    return rtrim($base, '/') . '/ownscript';
}

function os_profiles_dir()
{
    return os_config_dir() . '/profiles';
}

function os_have($bin)
{
    if (DIRECTORY_SEPARATOR === '\\') {
        $output = @shell_exec('where ' . escapeshellarg($bin) . ' 2>nul');
        return is_string($output) && trim($output) !== '';
    }
    $output = @shell_exec('command -v ' . escapeshellarg($bin) . ' 2>/dev/null');
    return is_string($output) && trim($output) !== '';
}

function os_mkdir($dir)
{
    if (DIRECTORY_SEPARATOR === '\\') $dir = str_replace('/', '\\', $dir);
    if (is_dir($dir)) return;
    if (!@mkdir($dir, 0775, true) && !is_dir($dir)) {
        throw new RuntimeException('Could not create directory: ' . $dir);
    }
}

function os_put($path, $content, $mode = null)
{
    if (DIRECTORY_SEPARATOR === '\\') $path = str_replace('/', '\\', $path);
    os_mkdir(dirname($path));
    $tmp = $path . '.tmp.' . getmypid();
    if (@file_put_contents($tmp, $content) === false) {
        throw new RuntimeException('Could not write: ' . $path);
    }
    if (!@rename($tmp, $path)) {
        $copied = @copy($tmp, $path);
        @unlink($tmp);
        if (!$copied) throw new RuntimeException('Could not save: ' . $path);
    }
    if ($mode !== null) @chmod($path, $mode);
}

function os_render($template, array $vars)
{
    $search = [];
    $replace = [];
    foreach ($vars as $key => $value) {
        $search[] = '{{' . $key . '}}';
        $replace[] = (string) $value;
    }
    return str_replace($search, $replace, $template);
}

function os_read($label, $default = '')
{
    $suffix = ($default !== '') ? ' [' . $default . ']' : '';
    while (true) {
        echo os_yellow('📁 ' . $label . $suffix . ': ');
        $line = fgets(STDIN);
        if ($line === false) { echo PHP_EOL; exit(0); }
        $value = trim($line);
        if ($value !== '') return $value;
        if ($default !== '') return $default;
        echo os_red('  value required.') . PHP_EOL;
    }
}

function os_is_windows_os(): bool
{
    return DIRECTORY_SEPARATOR === '\\' || stripos(PHP_OS, 'WIN') === 0;
}

function os_read_key_windows(): string
{
    $cmd = "powershell -NoProfile -Command \"\$k=\$Host.UI.RawUI.ReadKey('NoEcho,IncludeKeyDown'); if(\$k.VirtualKeyCode -eq 38){'UP'} elseif(\$k.VirtualKeyCode -eq 40){'DOWN'} elseif(\$k.VirtualKeyCode -eq 13){'ENTER'} elseif(\$k.VirtualKeyCode -eq 27){'ESC'} else {Write-Output \$k.Character}\"";
    $out = trim((string) @shell_exec($cmd));
    return $out;
}

function os_choose($label, array $options, $default = 1)
{
    $count = count($options);
    $index = max(0, min($count - 1, ((int) $default) - 1));

    // Windows fallback: arrows via PowerShell ReadKey
    if (!os_raw_on()) {
        if (os_is_windows_os() && os_have('powershell')) {
            echo PHP_EOL . os_bold($label) . PHP_EOL;
            echo os_gray('  (↑/↓ and Enter)') . PHP_EOL;
            $render = function ($idx) use ($options) {
                foreach ($options as $i => $option) {
                    $active = ($i === $idx);
                    $prefix = $active ? os_cyan('> ') : '  ';
                    $text = $active ? os_bold($option) : $option;
                    echo "\033[2K" . $prefix . $text . PHP_EOL;
                }
            };
            $render($index);
            while (true) {
                $key = os_read_key_windows();
                if ($key === 'UP') {
                    $index = ($index - 1 + $count) % $count;
                } elseif ($key === 'DOWN') {
                    $index = ($index + 1) % $count;
                } elseif ($key === 'ENTER') {
                    echo PHP_EOL;
                    return $index + 1;
                } elseif ($key === 'ESC') {
                    echo PHP_EOL;
                    return $index + 1;
                } else {
                    continue;
                }
                echo "\033[" . $count . "A";
                $render($index);
            }
        }

        // Final fallback: numbered input (no default recommendation)
        echo PHP_EOL . os_bold($label) . PHP_EOL;
        foreach ($options as $i => $option) {
            echo '  ' . ($i + 1) . ') ' . $option . PHP_EOL;
        }
        while (true) {
            echo '> ';
            $line = fgets(STDIN);
            if ($line === false) { echo PHP_EOL; exit(0); }
            $value = trim($line);
            if (ctype_digit($value)) {
                $n = (int) $value;
                if ($n >= 1 && $n <= $count) return $n;
            }
            echo os_red('  invalid option.') . PHP_EOL;
        }
    }

    echo PHP_EOL . os_bold($label) . PHP_EOL;
    echo os_gray('  (↑/↓ and Enter)') . PHP_EOL;
    $render = function ($idx) use ($options) {
        foreach ($options as $i => $option) {
            $active = ($i === $idx);
            $prefix = $active ? os_cyan('> ') : '  ';
            $text = $active ? os_bold($option) : $option;
            echo "\033[2K" . $prefix . $text . PHP_EOL;
        }
    };

    $render($index);
    try {
        while (true) {
            $key = os_read_key();
            if ($key === "\033[A" || $key === 'k') {
                $index = ($index - 1 + $count) % $count;
            } elseif ($key === "\033[B" || $key === 'j') {
                $index = ($index + 1) % $count;
            } elseif ($key === "\n" || $key === "\r") {
                echo PHP_EOL;
                return $index + 1;
            } elseif ($key === 'q' || $key === "\004" || $key === "\003") {
                echo PHP_EOL;
                return $index + 1;
            } else {
                continue;
            }
            echo "\033[" . $count . "A";
            $render($index);
        }
    } finally {
        os_raw_off();
    }
}

function os_confirm($label, $default = true)
{
    $suffix = $default ? ' [Y/n]' : ' [y/N]';
    while (true) {
        echo os_yellow('📁 ' . $label . $suffix . ': ');
        $line = fgets(STDIN);
        if ($line === false) { echo PHP_EOL; exit(0); }
        $value = strtolower(trim($line));
        if ($value === '') return $default;
        if (in_array($value, ['y', 'yes'], true)) return true;
        if (in_array($value, ['n', 'no'], true)) return false;
        echo os_red('  answer y or n.') . PHP_EOL;
    }
}

function os_valid_name($name)
{
    if (!preg_match('/^[a-z0-9][a-z0-9._-]{0,62}$/', $name)) {
        return 'Use lowercase letters, numbers, dot, hyphen or underscore (start with a letter/number).';
    }
    $reserved = ['con', 'prn', 'aux', 'nul', 'com1', 'com2', 'com3', 'com4',
        'com5', 'com6', 'com7', 'com8', 'com9', 'lpt1', 'lpt2', 'lpt3'];
    if (in_array($name, $reserved, true)) return 'That name is reserved on Windows.';
    return null;
}

function os_pick_free_port(): int
{
    $sock = @stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
    if (!$sock) return 8283;
    $name = (string) stream_socket_get_name($sock, false);
    fclose($sock);
    $pos = strrpos($name, ':');
    $port = $pos !== false ? (int) substr($name, $pos + 1) : 8283;
    return $port > 0 ? $port : 8283;
}

function os_port_in_use($port)
{
    $connection = @fsockopen('127.0.0.1', (int) $port, $errno, $errstr, 0.2);
    if (is_resource($connection)) { fclose($connection); return true; }
    return false;
}

function os_suggest_port($start = 8283)
{
    for ($port = (int) $start; $port < $start + 80; $port++) {
        if (!os_port_in_use($port)) return $port;
    }
    return (int) $start;
}

function os_wait_port($port, $seconds = 6)
{
    $deadline = microtime(true) + $seconds;
    while (microtime(true) < $deadline) {
        if (os_port_in_use($port)) return true;
        usleep(100000);
    }
    return false;
}

function os_manifest($dir)
{
    $file = rtrim($dir, '/') . '/ownscript.json';
    if (!is_file($file)) return null;
    $data = json_decode((string) file_get_contents($file), true);
    return is_array($data) ? $data : null;
}

function os_app_dir($project)
{
    $project = rtrim($project, '/');
    $candidate = $project . '/usr/share/' . basename($project) . '/app';
    return is_dir($candidate) ? $candidate : $project;
}

/**
 * URL token (?tokenParam=token) of "server" apps. ownscript.json is the source of truth:
 * a missing or default token is replaced by a random one and saved there, then the
 * values are copied into index.php, AppRun and launcher.ps1.
 * Returns "param=token", or null when ownscript.json is invalid.
 */
function os_sync_url_token($project)
{
    $project = rtrim($project, '/');
    $manifest = os_manifest($project);
    if ($manifest === null) {
        if (!is_file($project . '/ownscript.json')) return OWNSCRIPT_TOKEN_PARAM . '=' . OWNSCRIPT_TOKEN_VALUE;
        os_error('ownscript.json is not valid JSON: ' . json_last_error_msg());
        return null;
    }
    $server = is_array($manifest['server'] ?? null) ? $manifest['server'] : [];
    $param = (string) ($server['tokenParam'] ?? '');
    if ($param === '') $param = OWNSCRIPT_TOKEN_PARAM;
    $token = (string) ($server['token'] ?? '');
    $generate = $token === '' || $token === OWNSCRIPT_TOKEN_VALUE;
    if ($generate) $token = bin2hex(random_bytes(16));

    // These values are written into PHP, shell and PowerShell code.
    if (!preg_match('/^[A-Za-z0-9_-]+$/D', $param) || !preg_match('/^[A-Za-z0-9_-]+$/D', $token)) {
        os_error('ownscript.json: server.tokenParam and server.token accept only letters, numbers, "-" and "_".');
        return null;
    }

    $index = $project . '/usr/share/' . os_project_name($project) . '/app/index.php';
    $code = is_file($index) ? (string) file_get_contents($index) : '';
    // Check with the token typed inside index.php, made by earlier versions.
    $oldGuard = '~\$token = \$_GET\[\'[^\'\r\n]*\'\] \?\? \'\';\s*if \(\$token !== \'[^\'\r\n]*\'\) \{\s*http_response_code\(404\);\s*exit\(\'404 Not Found\'\);\s*\}~';
    $hasOldGuard = preg_match($oldGuard, $code) === 1;
    if (!$hasOldGuard && strpos($code, "dirname(__DIR__, 4) . '/ownscript.json'") === false) {
        os_warn('index.php has no standard OwnScript token check; token was not applied.');
        return $param . '=' . ($generate ? OWNSCRIPT_TOKEN_VALUE : $token);
    }

    // index.php reads both values from ownscript.json, so both must be there.
    if ($generate || (string) ($server['tokenParam'] ?? '') === '') {
        $manifest['server'] = array_merge($server, ['tokenParam' => $param, 'token' => $token]);
        os_manifest_write($project, $manifest);
        os_ok('URL token saved in ownscript.json');
    }

    $replace = function ($file, $pattern, $build, $mode = null) {
        if (!is_file($file)) return;
        $old = (string) file_get_contents($file);
        $new = preg_replace_callback($pattern, $build, $old);
        if ($new !== null && $new !== $old) os_put($file, $new, $mode);
    };
    $body = trim(preg_replace('~^<\?php|\?>\s*$~', '', $GLOBALS['OS_INDEX_GUARD']));
    $replace($index, $oldGuard, fn($m) => $body);
    $replace($project . '/AppRun', '~(APP_URL="http://127\.0\.0\.1:\$PORT/\?)[^"\r\n]*(")~',
        fn($m) => $m[1] . $param . '=' . $token . $m[2], 0755);
    $replace($project . '/launcher.ps1', '~^(\$TokenParam = \')[^\'\r\n]*(\')~m', fn($m) => $m[1] . $param . $m[2]);
    $replace($project . '/launcher.ps1', '~^(\$TokenValue = \')[^\'\r\n]*(\')~m', fn($m) => $m[1] . $token . $m[2]);

    return $param . '=' . $token;
}

function os_project_name($dir)
{
    $manifest = os_manifest($dir);
    if (is_array($manifest) && !empty($manifest['name'])) return $manifest['name'];
    return basename(rtrim($dir, '/'));
}
/* =====================================================================
 * FINDER (arrows + Enter + Backspace)
 * ===================================================================== */

function os_terminal_size()
{
    $cols = (int) trim((string) @shell_exec('tput cols 2>/dev/null'));
    $lines = (int) trim((string) @shell_exec('tput lines 2>/dev/null'));
    if ($cols < 20) $cols = (int) (getenv('COLUMNS') ?: 80);
    if ($lines < 10) $lines = (int) (getenv('LINES') ?: 24);
    return [max(40, $cols), max(12, $lines)];
}

function os_raw_on()
{
    if (!function_exists('shell_exec')) return false;
    if (!function_exists('stream_isatty') || !@stream_isatty(STDIN)) return false;
    $saved = @shell_exec('stty -g 2>/dev/null');
    if (!is_string($saved) || trim($saved) === '') return false;
    $GLOBALS['OS_STTY'] = trim($saved);
    @shell_exec('stty -icanon -echo min 1 time 0 2>/dev/null');
    if (empty($GLOBALS['OS_STTY_REGISTERED'])) {
        $GLOBALS['OS_STTY_REGISTERED'] = true;
        register_shutdown_function('os_raw_off');
    }
    echo "\033[?25l";
    return true;
}

function os_raw_off()
{
    if (!empty($GLOBALS['OS_STTY'])) {
        @shell_exec('stty ' . escapeshellarg($GLOBALS['OS_STTY']) . ' 2>/dev/null');
        $GLOBALS['OS_STTY'] = null;
    }
    echo "\033[?25h";
}

function os_read_key()
{
    $first = fread(STDIN, 1);
    if ($first === false || $first === '') return '';
    if ($first !== "\033") return $first;

    stream_set_blocking(STDIN, false);
    $sequence = '';
    $deadline = microtime(true) + 0.03;
    while (microtime(true) < $deadline && strlen($sequence) < 2) {
        $byte = fread(STDIN, 1);
        if ($byte !== false && $byte !== '') {
            $sequence .= $byte;
            $deadline = microtime(true) + 0.03;
        } else {
            usleep(1000);
        }
    }
    stream_set_blocking(STDIN, true);
    return "\033" . $sequence;
}

function os_list_dirs($dir)
{
    $entries = [
        ['label' => '[ Use this folder ]', 'path' => $dir, 'select' => true],
    ];
    $items = @scandir($dir);
    if (!is_array($items)) return $entries;
    sort($items, SORT_NATURAL | SORT_FLAG_CASE);
    foreach ($items as $item) {
        if ($item === '.' || $item === '..') continue;
        $path = rtrim($dir, '/') . '/' . $item;
        if (!is_dir($path)) continue;
        $entries[] = ['label' => $item . '/', 'path' => $path, 'select' => false];
    }
    return $entries;
}

function os_shorten($text, $width)
{
    $home = os_home();
    if ($home !== '' && strpos($text, $home) === 0) {
        $text = '~' . substr($text, strlen($home));
    }
    if (function_exists('mb_strimwidth')) {
        return mb_strimwidth($text, 0, max(8, $width), '...', 'UTF-8');
    }
    if (strlen($text) <= $width) return $text;
    return substr($text, 0, max(8, $width - 3)) . '...';
}

function os_finder_draw($title, $dir, array $entries, $index, &$offset)
{
    [$cols, $lines] = os_terminal_size();
    $height = max(4, $lines - 6);
    if ($index < $offset) $offset = $index;
    if ($index >= $offset + $height) $offset = $index - $height + 1;
    if ($offset < 0) $offset = 0;

    echo "\033[H\033[2J";
    echo os_cyan('OWNSCRIPT - FINDER') . '  ' . os_gray($title) . PHP_EOL;
    echo os_bold(os_shorten($dir, $cols)) . PHP_EOL;
    echo os_gray(str_repeat('-', min($cols, 80))) . PHP_EOL;

    $end = min(count($entries), $offset + $height);
    for ($i = $offset; $i < $end; $i++) {
        $entry = $entries[$i];
        $text = $entry['label'];
        if (!$entry['select']) $text = '  ' . $text;
        $text = os_shorten($text, $cols - 1);
        if ($i === $index) {
            echo "\033[7m" . str_pad($text, $cols - 1) . "\033[0m" . PHP_EOL;
        } else {
            echo $text . PHP_EOL;
        }
    }
    echo PHP_EOL . os_gray('up/down move   Enter open/select   Backspace up   q cancel') . PHP_EOL;
}

function os_finder_fallback($start, $title)
{
    $path = os_read($title . ' (path)', $start);
    $path = os_expand_home($path);
    if (!is_dir($path)) {
        os_error('Directory does not exist: ' . $path);
        return null;
    }
    return realpath($path) ?: $path;
}

function os_expand_home($path)
{
    if ($path === '~') return os_home();
    if (strpos($path, '~/') === 0) return os_home() . substr($path, 1);
    return $path;
}

function os_finder($start, $title = 'Select folder')
{
    $dir = realpath(os_expand_home($start));
    if ($dir === false || !is_dir($dir)) $dir = os_home();

    if (!os_raw_on()) return os_finder_fallback($dir, $title);

    $index = 0;
    $offset = 0;
    try {
        while (true) {
            $entries = os_list_dirs($dir);
            $total = count($entries);
            if ($index >= $total) $index = max(0, $total - 1);

            os_finder_draw($title, $dir, $entries, $index, $offset);
            $key = os_read_key();

            if ($key === "\033[A") {
                $index = max(0, $index - 1);
            } elseif ($key === "\033[B") {
                $index = min($total - 1, $index + 1);
            } elseif ($key === "\n" || $key === "\r" || $key === "\033[C") {
                $entry = $entries[$index];
                if (!empty($entry['select'])) return $entry['path'];
                if (is_dir($entry['path'])) {
                    $dir = $entry['path'];
                    $index = 0;
                    $offset = 0;
                }
            } elseif ($key === "\177" || $key === "\010" || $key === "\033[D") {
                $parent = dirname($dir);
                if ($parent !== $dir && is_dir($parent)) {
                    $dir = $parent;
                    $index = 0;
                    $offset = 0;
                }
            } elseif ($key === 'q' || $key === 'Q' || $key === "\033") {
                return null;
            }
        }
    } finally {
        os_raw_off();
    }
}

/* =====================================================================
 * STATE AND PROCESSES
 * ===================================================================== */

function os_state_load()
{
    $file = os_config_dir() . '/state.json';
    if (!is_file($file)) return ['servers' => [], 'last_play' => null];
    $data = json_decode((string) file_get_contents($file), true);
    if (!is_array($data)) return ['servers' => [], 'last_play' => null];
    if (!isset($data['servers']) || !is_array($data['servers'])) $data['servers'] = [];
    return $data;
}

function os_state_save(array $state)
{
    os_mkdir(os_config_dir());
    $file = os_config_dir() . '/state.json';
    $tmp = $file . '.tmp.' . getmypid();
    @file_put_contents($tmp, json_encode($state, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
    @rename($tmp, $file);
}

function os_pid_alive($pid)
{
    $pid = (int) $pid;
    if ($pid <= 0) return false;
    if (function_exists('posix_kill')) return @posix_kill($pid, 0);
    return is_dir('/proc/' . $pid);
}

function os_pid_cmdline($pid)
{
    $content = @file_get_contents('/proc/' . (int) $pid . '/cmdline');
    return is_string($content) ? $content : '';
}

function os_pid_is_server($pid, $port)
{
    $cmdline = os_pid_cmdline($pid);
    if ($cmdline === '') return false;
    return strpos($cmdline, '-S') !== false && strpos($cmdline, (string) $port) !== false;
}

function os_stop_pid($pid, $port = null)
{
    $pid = (int) $pid;
    if (!os_pid_alive($pid)) return true;
    if ($port !== null && !os_pid_is_server($pid, $port)) return false;

    if (function_exists('posix_kill')) {
        @posix_kill($pid, 15);
    } else {
        @exec('kill -TERM ' . $pid . ' 2>/dev/null');
    }
    for ($i = 0; $i < 30; $i++) {
        if (!os_pid_alive($pid)) return true;
        usleep(100000);
    }
    if (function_exists('posix_kill')) {
        @posix_kill($pid, 9);
    } else {
        @exec('kill -KILL ' . $pid . ' 2>/dev/null');
    }
    usleep(200000);
    return !os_pid_alive($pid);
}

function os_start_server($appDir, $name, $port, $php = null)
{
    if (os_port_in_use($port)) {
        os_warn('Port ' . $port . ' is already responding.');
        return null;
    }
    $php = $php ?: PHP_BINARY;
    $logs = os_config_dir() . '/logs';
    os_mkdir($logs);
    $log = $logs . '/' . $name . '-' . $port . '.log';
    $token = '';
    $tokenFile = $appDir . '/.token';
    if (is_file($tokenFile)) $token = trim((string) file_get_contents($tokenFile));

    $env = 'OWNSCRIPT_PORT=' . escapeshellarg((string) $port)
        . ' OWNSCRIPT_WINDOW_TITLE=' . escapeshellarg($name) . ' ';
    if ($token !== '') {
        $env .= 'OWNSCRIPT_TOKEN=' . escapeshellarg($token) . ' ';
    }
    $command = $env . 'nohup ' . escapeshellarg($php)
        . ' -S ' . escapeshellarg('127.0.0.1:' . $port)
        . ' -t ' . escapeshellarg($appDir)
        . ' > ' . escapeshellarg($log) . ' 2>&1 & echo $!';
    $output = @shell_exec($command);
    $pid = (int) trim((string) $output);
    if ($pid <= 0 || !os_wait_port($port)) {
        if ($pid > 0) os_stop_pid($pid, $port);
        os_error('The PHP server did not start. See log: ' . $log);
        return null;
    }
    return $pid;
}

function os_copy_clipboard($text)
{
    $attempts = [
        ['wl-copy', []],
        ['xclip', ['-selection', 'clipboard']],
        ['xsel', ['--clipboard', '--input']],
    ];
    foreach ($attempts as $attempt) {
        $bin = $attempt[0];
        if (!os_have($bin)) continue;
        $command = array_merge([$bin], $attempt[1]);
        $process = @proc_open($command, [
            0 => ['pipe', 'r'],
            1 => ['file', '/dev/null', 'w'],
            2 => ['file', '/dev/null', 'w'],
        ], $pipes);
        if (!is_resource($process)) continue;
        fwrite($pipes[0], $text);
        fclose($pipes[0]);
        if (proc_close($process) === 0) return true;
    }
    return false;
}

/* =====================================================================
 * TOOL BUNDLE (wmctrl / xdotool)
 * ===================================================================== */

function os_tool_bundle_cache_dir()
{
    return os_apps_dir() . '/bundles/linux-x86_64-glibc2.31';
}

function os_tool_bundle_ready($dir)
{
    $dir = rtrim((string) $dir, '/');
    return is_file($dir . '/usr/bin/wmctrl')
        && is_file($dir . '/usr/bin/xdotool')
        && is_file($dir . '/usr/lib/libxdo.so.3');
}

function os_extract_deb($deb, $dest)
{
    os_mkdir($dest);
    if (os_have('dpkg-deb')) {
        $code = 0;
        @exec('dpkg-deb -x ' . escapeshellarg($deb) . ' ' . escapeshellarg($dest) . ' 2>/dev/null', $out, $code);
        if ($code === 0) return true;
    }
    if (!os_have('ar') || !os_have('tar')) return false;
    $tmp = $dest . '/.data.tar';
    $list = [];
    $code = 0;
    @exec('ar t ' . escapeshellarg($deb) . ' 2>/dev/null', $list, $code);
    if ($code !== 0) return false;
    $data = null;
    foreach ($list as $entry) {
        $entry = trim($entry);
        if (strpos($entry, 'data.tar') === 0) { $data = $entry; break; }
    }
    if ($data === null) return false;
    $code = 0;
    @exec('ar p ' . escapeshellarg($deb) . ' ' . escapeshellarg($data) . ' > ' . escapeshellarg($tmp), $out, $code);
    if ($code !== 0 || !is_file($tmp)) { @unlink($tmp); return false; }
    $code = 0;
    @exec('tar -xf ' . escapeshellarg($tmp) . ' -C ' . escapeshellarg($dest) . ' 2>/dev/null', $out, $code);
    @unlink($tmp);
    return $code === 0;
}

function os_ensure_tool_bundle()
{
    $cache = os_tool_bundle_cache_dir();
    if (os_tool_bundle_ready($cache)) return $cache;

    // Local bundle is only acceptable when it is compatible enough.
    // Prefer the cached/downloaded Debian bundle for distro compatibility.
    if (!os_have('curl')) return null;
    if (!os_have('ar') && !os_have('dpkg-deb')) return null;
    if (!os_have('tar')) return null;

    $base = 'https://deb.debian.org/debian/';
    $packages = [
        'pool/main/w/wmctrl/wmctrl_1.07-7+b1_amd64.deb',
        'pool/main/x/xdotool/xdotool_3.20160805.1-4_amd64.deb',
        'pool/main/x/xdotool/libxdo3_3.20160805.1-4_amd64.deb',
        'pool/main/libx/libxmu/libxmu6_1.1.2-2+b3_amd64.deb',
        'pool/main/libx/libxpm/libxpm4_3.5.12-1.1+deb11u1_amd64.deb',
        'pool/main/libx/libxt/libxt6_1.2.0-1_amd64.deb',
        'pool/main/libx/libxtst/libxtst6_1.2.3-1_amd64.deb',
        'pool/main/libx/libxinerama/libxinerama1_1.1.4-2_amd64.deb',
        'pool/main/libx/libxext/libxext6_1.3.3-1.1_amd64.deb',
        'pool/main/libi/libice/libice6_1.0.10-1_amd64.deb',
        'pool/main/libs/libsm/libsm6_1.2.3-1_amd64.deb',
    ];

    echo os_gray('Preparing compatible wmctrl/xdotool bundle (Debian bullseye, glibc 2.31+)...') . PHP_EOL;
    $tmp = rtrim(sys_get_temp_dir(), '/') . '/ownscript-bundle-' . getmypid();
    $extract = $tmp . '/extract';
    $out = $tmp . '/out';
    os_rrm($tmp);
    os_mkdir($extract);
    os_mkdir($out . '/usr/bin');
    os_mkdir($out . '/usr/lib');

    $ok = true;
    foreach ($packages as $pkg) {
        $name = basename($pkg);
        $deb = $tmp . '/' . $name;
        $code = 0;
        passthru('curl -L --fail --silent --show-error --retry 2 -o ' . escapeshellarg($deb) . ' ' . escapeshellarg($base . $pkg), $code);
        if ($code !== 0 || !is_file($deb)) { $ok = false; break; }
        $dest = $extract . '/' . $name;
        if (!os_extract_deb($deb, $dest)) { $ok = false; break; }
    }

    if ($ok) {
        // Copy binaries.
        foreach (['usr/bin/wmctrl', 'usr/bin/xdotool'] as $bin) {
            $found = glob($extract . '/*/' . $bin) ?: [];
            if (!$found) { $ok = false; break; }
            @copy($found[0], $out . '/' . $bin);
            @chmod($out . '/' . $bin, 0755);
        }
        // Copy libs.
        $libs = glob($extract . '/*/usr/lib/x86_64-linux-gnu/*.so*') ?: [];
        foreach ($libs as $lib) {
            $baseName = basename($lib);
            @copy($lib, $out . '/usr/lib/' . $baseName);
        }
    }

    if (!$ok || !os_tool_bundle_ready($out)) {
        os_rrm($tmp);
        return null;
    }

    os_mkdir(dirname($cache));
    os_rrm($cache);
    if (!@rename($out, $cache)) {
        @exec('cp -a ' . escapeshellarg($out) . ' ' . escapeshellarg($cache));
    }
    os_rrm($tmp);
    if (!os_tool_bundle_ready($cache)) return null;
    os_ok('Compatible tool bundle ready: ' . $cache);
    return $cache;
}

function os_tool_bundle_find()
{
    $cache = os_tool_bundle_cache_dir();
    if (os_tool_bundle_ready($cache)) return $cache;

    $candidates = [
        OWNSCRIPT_ROOT . '/bundle/linux',
        OWNSCRIPT_ROOT,
    ];
    foreach ($candidates as $base) {
        if (is_file($base . '/usr/bin/wmctrl') && is_file($base . '/usr/bin/xdotool')) {
            return $base;
        }
    }
    return null;
}

function os_tool_bundle_dir()
{
    $found = os_tool_bundle_find();
    // Prefer the compatible cached bundle; if only the local repo bundle exists,
    // still allow it as fallback but try to download the compatible one first.
    $cache = os_tool_bundle_cache_dir();
    if ($found === $cache) return $cache;

    $downloaded = os_ensure_tool_bundle();
    if ($downloaded !== null) return $downloaded;

    return $found;
}

function os_copy_tool_bundle($project)
{
    $bundle = os_tool_bundle_dir();
    if ($bundle === null) return false;

    os_mkdir($project . '/usr/bin');
    foreach (['wmctrl', 'xdotool'] as $bin) {
        $src = $bundle . '/usr/bin/' . $bin;
        if (is_file($src)) {
            @copy($src, $project . '/usr/bin/' . $bin);
            @chmod($project . '/usr/bin/' . $bin, 0755);
        }
    }

    if (is_dir($bundle . '/usr/lib')) {
        os_mkdir($project . '/usr/lib');
        $items = glob($bundle . '/usr/lib/*') ?: [];
        foreach ($items as $item) {
            $dest = $project . '/usr/lib/' . basename($item);
            @exec('cp -a ' . escapeshellarg($item) . ' ' . escapeshellarg($dest));
        }
    }
    return is_file($project . '/usr/bin/wmctrl') && is_file($project . '/usr/bin/xdotool');
}

/* =====================================================================
 * PROJECT TEMPLATES
 * ===================================================================== */

function os_tpl_apprun()
{
    return <<<'APPRUN'
#!/usr/bin/env bash
set -uo pipefail

HERE="$(cd -- "$(dirname -- "$(readlink -f -- "$0")")" && pwd)"
NAME="{{NAME}}"
APP="$HERE/usr/share/$NAME"
DOCROOT="$APP/app"
PROFILE_SRC="$APP/profile"
CONFIG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/$NAME"
PROFILE="$CONFIG_DIR/profile"
PORT="{{PORT}}"
TOKEN_FILE="$CONFIG_DIR/token"
LOG="$CONFIG_DIR/server.log"
FIREFOX="$APP/bin/firefox/firefox"
LIBDIR="$HERE/usr/lib"

mkdir -p "$CONFIG_DIR"

# FUSE hint: AppImages need FUSE2 to mount on many distros (common on Fedora).
if [ -n "${APPIMAGE:-}" ] && [ ! -e /dev/fuse ] && ! command -v fusermount3 >/dev/null 2>&1 && ! command -v fusermount >/dev/null 2>&1; then
  if [ -r /etc/os-release ] && grep -qi '^ID=fedora' /etc/os-release; then
    echo "OwnScript/FUSE: libfuse2 is missing. On Fedora run: sudo dnf install fuse-libs" >&2
    echo "Or run this AppImage with: --appimage-extract-and-run" >&2
  else
    echo "OwnScript/FUSE: FUSE is missing. Install libfuse2/fuse-libs, or run with --appimage-extract-and-run" >&2
  fi
fi
if [ -d "$PROFILE_SRC" ] && [ ! -d "$PROFILE" ]; then
  cp -a "$PROFILE_SRC" "$PROFILE"
fi
# Keep the managed profile files in sync with the project on every launch.
if [ -d "$PROFILE_SRC" ]; then
  mkdir -p "$PROFILE/chrome"
  if [ -f "$PROFILE_SRC/user.js" ]; then
    cp -f "$PROFILE_SRC/user.js" "$PROFILE/user.js"
  fi
  if [ -f "$PROFILE_SRC/chrome/userChrome.css" ]; then
    cp -f "$PROFILE_SRC/chrome/userChrome.css" "$PROFILE/chrome/userChrome.css"
  fi
fi

if [ "{{MODALITY}}" != "static" ]; then
  if [ "$PORT" = "0" ] || [ "$PORT" = "auto" ] || [ -z "$PORT" ]; then
    PHP_BIN_PICK="$(command -v php 2>/dev/null || true)"
    if [ -z "$PHP_BIN_PICK" ] && [ -x "$APP/php/php" ]; then PHP_BIN_PICK="$APP/php/php"; fi
    if [ -z "$PHP_BIN_PICK" ] && [ -x "$HERE/usr/bin/php" ]; then PHP_BIN_PICK="$HERE/usr/bin/php"; fi
    if [ -n "$PHP_BIN_PICK" ]; then
      PORT="$("$PHP_BIN_PICK" -r '$s=@stream_socket_server("tcp://127.0.0.1:0",$e,$m); if(!$s){exit(1);} $n=stream_socket_get_name($s,false); fclose($s); echo substr(strrchr($n,":"),1);' 2>/dev/null || echo 8283)"
    else
      PORT="8283"
    fi
  fi
  if [ ! -s "$TOKEN_FILE" ]; then
    head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$TOKEN_FILE"
    chmod 600 "$TOKEN_FILE" 2>/dev/null || true
  fi
  export OWNSCRIPT_TOKEN="$(cat "$TOKEN_FILE" 2>/dev/null || true)"
fi
export OWNSCRIPT_PORT="$PORT" 
export OWNSCRIPT_WINDOW_TITLE="$NAME"
export OWNSCRIPT_PROJECT="$NAME"

if [ ! -x "$FIREFOX" ]; then
  FIREFOX="$(command -v firefox 2>/dev/null || true)"
fi

rename_window() {
  local wm="$HERE/usr/bin/wmctrl"
  [ -x "$wm" ] || wm="$(command -v wmctrl 2>/dev/null || true)"
  [ -n "$wm" ] || return 0
  local attempt
  for attempt in $(seq 1 300); do
    env LD_LIBRARY_PATH="$LIBDIR${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" \
      "$wm" -r "Mozilla Firefox" -N "$NAME" >/dev/null 2>&1 || true
    env LD_LIBRARY_PATH="$LIBDIR${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" \
      "$wm" -x -r "$NAME" -N "$NAME" >/dev/null 2>&1 || true
    # keep trying; Firefox may reset title after load
    sleep 0.5
  done
}

open_url() {
  local url="$1"
  if [ -n "${FIREFOX:-}" ] && [ -x "$FIREFOX" ]; then
    env -u LD_LIBRARY_PATH GDK_BACKEND=x11 MOZ_ENABLE_WAYLAND=0 \
      "$FIREFOX" --class "$NAME" --name "$NAME" \
      --no-remote --profile "$PROFILE" "$url" &
    local firefox_pid=$!
    rename_window &
    wait "$firefox_pid"
  else
    echo "Firefox not found. Open manually: $url" >&2
    xdg-open "$url" >/dev/null 2>&1 || true
  fi
}

port_open() {
  (echo >"/dev/tcp/127.0.0.1/$PORT") >/dev/null 2>&1
}

if [ "{{MODALITY}}" = "static" ]; then
  if [ -f "$DOCROOT/index.php" ]; then
    APP_URL="http://127.0.0.1:$PORT/"
  else
    open_url "file://$DOCROOT/index.html"
    exit 0
  fi
else
  APP_URL="http://127.0.0.1:$PORT/"
  if [ "{{MODALITY}}" = "server" ]; then
    APP_URL="http://127.0.0.1:$PORT/?{{TOKEN_PARAM}}={{TOKEN_VALUE}}"
  fi
fi

# If the server is already running, reuse it instead of starting a second one.
if port_open; then
  open_url "$APP_URL"
  exit 0
fi

PHP_BIN="$APP/php"
if [ ! -x "$PHP_BIN" ]; then
  PHP_BIN="$(command -v php 2>/dev/null || true)"
fi
if [ -z "$PHP_BIN" ]; then
  echo "PHP not found. Expected $APP/php or php in PATH." >&2
  exit 127
fi

"$PHP_BIN" -S "127.0.0.1:$PORT" -t "$DOCROOT" >"$LOG" 2>&1 &
PHP_PID=$!
trap 'kill "$PHP_PID" 2>/dev/null || true' EXIT INT TERM

for _ in $(seq 1 60); do
  (echo >"/dev/tcp/127.0.0.1/$PORT") >/dev/null 2>&1 && break
  sleep 0.1
done

open_url "$APP_URL"
APPRUN;
}

function os_tpl_desktop($name, $version = '0.1.0')
{
    return "[Desktop Entry]\n"
        . "Type=Application\n"
        . "Name=" . $name . "\n"
        . "GenericName=OwnScript application\n"
        . "Comment=Created with OwnScript\n"
        . "Exec=AppRun\n"
        . "Icon=" . $name . "\n"
        . "Terminal=false\n"
        . "StartupNotify=false\n"
        . "StartupWMClass=" . $name . "\n"
        . "Categories=Development;\n"
        . "X-AppImage-Name=" . $name . "\n"
        . "X-AppImage-Version=" . $version . "\n"
        . "X-AppImage-Arch=x86_64\n";
}

function os_tpl_windows_cmd()
{
    return <<<'CMD'
@echo off
setlocal
set "HERE=%~dp0"
powershell -ExecutionPolicy Bypass -NoProfile -File "%HERE%launcher.ps1" %*
if errorlevel 1 (
  echo.
  echo OwnScript launcher exited with an error.
  pause
)
CMD;
}

function os_tpl_windows_ps1()
{
    return <<<'PS1'
$ErrorActionPreference = 'Stop'
try {
$Here = Split-Path -Parent $MyInvocation.MyCommand.Path
$Name = '{{NAME}}'
$Modality = '{{MODALITY}}'
$Port = {{PORT}}
if ($Modality -ne 'static' -and ($Port -eq 0 -or $Port -eq '0' -or $Port -eq 'auto')) {
  $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
  $listener.Start()
  $Port = $listener.LocalEndpoint.Port
  $listener.Stop()
}
$TokenParam = '{{TOKEN_PARAM}}'
$TokenValue = '{{TOKEN_VALUE}}'
$AppDir = Join-Path $Here "usr\share\$Name\app"
$ProfileSrc = Join-Path $Here "usr\share\$Name\profile"
$ConfigDir = Join-Path $env:LOCALAPPDATA $Name
$Profile = Join-Path $ConfigDir 'profile'
$TokenFile = Join-Path $ConfigDir 'token'
$LogFile = Join-Path $ConfigDir 'server.log'
$ErrFile = Join-Path $ConfigDir 'server.err.log'
$Firefox = Join-Path $Here "firefox\firefox.exe"
$Php = Join-Path $Here "php\php.exe"

New-Item -ItemType Directory -Force -Path $ConfigDir | Out-Null
if ((Test-Path $ProfileSrc) -and !(Test-Path $Profile)) {
  Copy-Item -Recurse -Force $ProfileSrc $Profile
}
if (Test-Path $ProfileSrc) {
  New-Item -ItemType Directory -Force -Path (Join-Path $Profile 'chrome') | Out-Null
  if (Test-Path (Join-Path $ProfileSrc 'user.js')) { Copy-Item -Force (Join-Path $ProfileSrc 'user.js') (Join-Path $Profile 'user.js') }
  if (Test-Path (Join-Path $ProfileSrc 'chrome\userChrome.css')) { Copy-Item -Force (Join-Path $ProfileSrc 'chrome\userChrome.css') (Join-Path $Profile 'chrome\userChrome.css') }
}

if (!(Test-Path $Firefox)) {
  $cmd = Get-Command firefox.exe -ErrorAction SilentlyContinue
  if ($cmd) { $Firefox = $cmd.Source }
}

function Test-PortOpen([int]$p) {
  try {
    $client = New-Object System.Net.Sockets.TcpClient
    $iar = $client.BeginConnect('127.0.0.1', $p, $null, $null)
    $ok = $iar.AsyncWaitHandle.WaitOne(200)
    if ($ok) { $client.EndConnect($iar) | Out-Null }
    $client.Close()
    return $ok
  } catch { return $false }
}

function Set-WindowTitle([int]$procId, [string]$title) {
  try {
    Add-Type @"
using System;
using System.Runtime.InteropServices;
public class OwnScriptWin {
  [DllImport("user32.dll", SetLastError=true)] public static extern bool SetWindowText(IntPtr hWnd, string text);
  [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr hWnd);
}
"@ -ErrorAction SilentlyContinue | Out-Null
    for ($i = 0; $i -lt 100; $i++) {
      $p = Get-Process -Id $procId -ErrorAction SilentlyContinue
      if (!$p) { return }
      if ($p.MainWindowHandle -ne 0) { [OwnScriptWin]::SetWindowText($p.MainWindowHandle, $title) | Out-Null; return }
      Start-Sleep -Milliseconds 200
    }
  } catch {}
}

$serverProc = $null
$appUrl = "file:///$($AppDir.Replace('\','/'))/index.html"
if ($Modality -ne 'static') {
  if (!(Test-Path $TokenFile) -or ((Get-Item $TokenFile).Length -lt 10)) {
    $bytes = New-Object byte[] 32
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    ($bytes | ForEach-Object { $_.ToString('x2') }) -join '' | Set-Content -NoNewline -Path $TokenFile
  }
  $env:OWNSCRIPT_TOKEN = (Get-Content -Raw $TokenFile).Trim()
  $env:OWNSCRIPT_PORT = "$Port"
  $appUrl = "http://127.0.0.1:$Port/?$TokenParam=$TokenValue"
  if (!(Test-PortOpen $Port)) {
    if (!(Test-Path $Php)) {
      $cmd = Get-Command php.exe -ErrorAction SilentlyContinue
      if ($cmd) { $Php = $cmd.Source }
    }
    if (!(Test-Path $Php)) { Write-Error "PHP not found. Expected $Php"; exit 127 }
    $serverProc = Start-Process -FilePath $Php -ArgumentList @('-S', "127.0.0.1:$Port", '-t', $AppDir) -WorkingDirectory $AppDir -RedirectStandardOutput $LogFile -RedirectStandardError $ErrFile -PassThru -WindowStyle Hidden
    for ($i = 0; $i -lt 60; $i++) { if (Test-PortOpen $Port) { break }; Start-Sleep -Milliseconds 200 }
  }
}

if (!(Test-Path $Firefox)) {
  Write-Error "Firefox not found. Expected $Firefox"
  exit 127
}

$ffArgs = @('-profile', $Profile, '-no-remote', $appUrl)
$ffProc = Start-Process -FilePath $Firefox -ArgumentList $ffArgs -PassThru
Set-WindowTitle -procId $ffProc.Id -title $Name
$ffProc.WaitForExit()
if ($serverProc -and !$serverProc.HasExited) { Stop-Process -Id $serverProc.Id -Force -ErrorAction SilentlyContinue }
} catch {
  Write-Host ""
  Write-Host "OwnScript launcher error:" -ForegroundColor Red
  Write-Host $_
  if ($_.ScriptStackTrace) { Write-Host $_.ScriptStackTrace }
  if ($LogFile -and (Test-Path $LogFile)) {
    Write-Host ""
    Write-Host "--- server.log ---"
    Get-Content -Tail 40 $LogFile
  }
  if ($ErrFile -and (Test-Path $ErrFile)) {
    Write-Host ""
    Write-Host "--- server.err.log ---"
    Get-Content -Tail 40 $ErrFile
  }
  Read-Host "Press Enter to close"
  exit 1
}
PS1;
}

function os_manifest_normalize(array $manifest)
{
    $name = (string) ($manifest['name'] ?? 'app');
    $modality = (string) ($manifest['modality'] ?? 'server');
    $platform = (string) ($manifest['platform'] ?? 'linux');
    $buttons = (string) ($manifest['buttons'] ?? 'native');
    $version = (string) ($manifest['version'] ?? '0.1.0');
    $port = (int) ($manifest['server']['port'] ?? 8283);

    $manifest['schemaVersion'] = max(2, (int) ($manifest['schemaVersion'] ?? 1));
    $manifest['name'] = $name;
    $manifest['displayName'] = (string) ($manifest['displayName'] ?? $name);
    $manifest['version'] = $version;
    $manifest['description'] = (string) ($manifest['description'] ?? ($manifest['displayName'] . ' desktop app'));
    $manifest['icon'] = (string) ($manifest['icon'] ?? ($name . '.png'));
    $manifest['platform'] = $platform;
    $manifest['modality'] = $modality;
    $manifest['entry'] = (string) ($manifest['entry'] ?? ('usr/share/' . $name . '/app/' . ($modality === 'static' ? 'index.html' : 'index.php')));
    $manifest['buttons'] = $buttons;
    $manifest['window'] = is_array($manifest['window'] ?? null) ? $manifest['window'] : [];
    $manifest['window']['title'] = (string) ($manifest['window']['title'] ?? $manifest['displayName']);
    $manifest['window']['buttons'] = (string) ($manifest['window']['buttons'] ?? $buttons);

    if ($modality === 'static') {
        $manifest['server'] = null;
    } else {
        $manifest['server'] = is_array($manifest['server'] ?? null) ? $manifest['server'] : [];
        $manifest['server']['host'] = (string) ($manifest['server']['host'] ?? '127.0.0.1');
        $rawPort = $manifest['server']['port'] ?? $port;
        $manifest['server']['port'] = os_port_is_auto($rawPort) ? 0 : (int) $rawPort;
        $manifest['server']['docroot'] = (string) ($manifest['server']['docroot'] ?? ('usr/share/' . $name . '/app'));
        $manifest['server']['tokenParam'] = (string) ($manifest['server']['tokenParam'] ?? OWNSCRIPT_TOKEN_PARAM);
        $manifest['server']['token'] = (string) ($manifest['server']['token'] ?? OWNSCRIPT_TOKEN_VALUE);
    }

    $manifest['browser'] = is_array($manifest['browser'] ?? null) ? $manifest['browser'] : [];
    $manifest['browser']['engine'] = (string) ($manifest['browser']['engine'] ?? 'firefox');
    $manifest['browser']['profile'] = (string) ($manifest['browser']['profile'] ?? ('usr/share/' . $name . '/profile'));

    $author = is_array($manifest['author'] ?? null) ? $manifest['author'] : [];
    $author['name'] = (string) ($author['name'] ?? 'Pedro Henriques Soares da Silva');
    $author['url'] = (string) ($author['url'] ?? 'https://github.com/Peedr0u');
    $manifest['author'] = $author;

    if (empty($manifest['targets']) || !is_array($manifest['targets'])) {
        $manifest['targets'] = $platform === 'windows'
            ? ['windows-x86_64-setup']
            : ['linux-x86_64-appimage'];
    }
    return $manifest;
}

function os_port_is_auto($value): bool
{
    if ($value === 0 || $value === '0') return true;
    if (is_string($value) && strtolower(trim($value)) === 'auto') return true;
    return false;
}

function os_tpl_manifest($name, $modality, $port, $buttons, $platform = 'linux')
{
    $appDir = 'usr/share/' . $name . '/app';
    $data = os_manifest_normalize([
        'schemaVersion' => 2,
        'name' => $name,
        'displayName' => $name,
        'version' => '0.1.0',
        'description' => $name . ' desktop app',
        'icon' => $name . '.png',
        'author' => [
            'name' => 'Pedro Henriques Soares da Silva',
            'url' => 'https://github.com/Peedr0u',
        ],
        'platform' => $platform,
        'modality' => $modality,
        'entry' => $appDir . ($modality === 'static' ? '/index.html' : '/index.php'),
        'buttons' => $buttons,
        'window' => [
            'title' => $name,
            'buttons' => $buttons,
        ],
        'server' => $modality === 'static' ? null : [
            'host' => '127.0.0.1',
            'port' => os_port_is_auto($port) ? 0 : (int) $port,
            'docroot' => $appDir,
        ],
        'browser' => [
            'engine' => ($platform === 'windows') ? 'webview2' : 'firefox',
            'profile' => 'usr/share/' . $name . '/profile',
        ],
        'targets' => $platform === 'windows'
            ? ['windows-x86_64-setup', 'windows-x86_64-zip']
            : ['linux-x86_64-appimage', 'linux-x86_64-deb', 'linux-x86_64-rpm', 'linux-x86_64-tar.gz'],
    ]);
    return json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) . "\n";
}

$GLOBALS['OS_INDEX_GUARD'] = <<<'GUARD'
<?php
// Lê o token definido no ownscript.json (na raiz do app)
$json = @file_get_contents(dirname(__DIR__, 4) . '/ownscript.json');
$config = is_string($json) ? json_decode($json, true) : null;
$param = (string) ($config['server']['tokenParam'] ?? '');
$token = (string) ($config['server']['token'] ?? '');

// 1. O JSON não informou o nome do parâmetro? Bloqueia.
if ($param === '') {
    http_response_code(404);
    exit('404 Not Found');
}

// 2. O JSON não informou o token? Bloqueia.
if ($token === '') {
    http_response_code(404);
    exit('404 Not Found');
}

// 3. Pega o que foi escrito no endereço.
if (isset($_GET[$param])) {
    $tokenDoEndereco = $_GET[$param];
} else {
    $tokenDoEndereco = '';
}

// 4. É diferente do token do ownscript.json? Bloqueia.
if ($tokenDoEndereco !== $token) {
    http_response_code(404);
    exit('404 Not Found');
}

// Se chegou até aqui, o token está certo e a página continua.
?>

GUARD;

function os_tpl_index_php()
{
    return <<<'INDEX'
{{GUARD}}<?php
$apiToken = getenv('OWNSCRIPT_TOKEN');
if ($apiToken === false || $apiToken === '') {
    $apiToken = '';
    $tokenFile = __DIR__ . '/.token';
    if (is_file($tokenFile)) $apiToken = trim((string) file_get_contents($tokenFile));
}
$appInfo = [
    'ok' => true,
    'app' => '{{NAME}}',
    'modality' => '{{LABEL}}',
    'php' => PHP_VERSION,
    'time' => gmdate('c'),
];
?><!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{NAME}}</title>
<link rel="stylesheet" href="./css/style.css">
<style>
  html,body{margin:0;min-height:100%;background:#000}
  canvas{position:fixed;inset:0;width:100%;height:100%}
  main{position:relative;box-sizing:border-box;min-height:100vh;padding:16px;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:16px}
  #json,p{margin:0;max-width:100%;box-sizing:border-box;background:rgba(0,0,0,.85);color:#33ff66;font:15px/1.5 "Courier New",monospace}
  #json{cursor:auto;text-shadow:none;font-weight:normal;overflow-x:auto;border:1px solid #0a5c1c}
  p{padding:1em;text-align:center}
  pre{margin:0;padding:1em;background:rgba(0,0,0,.85);color:#33ff66;
      font:bold clamp(7px,2.4vw,22px)/1.15 "Courier New",monospace;
      text-shadow:0 0 8px #00ff41;cursor:pointer;border:0;border-radius:0}
  .controls{position:fixed;top:10px;right:10px;z-index:5}
</style>
</head>
<body>
<canvas></canvas>
<div class="controls">{{CONTROLS}}</div>
<main><pre id="arte" title="Click to replay" aria-label="OwnScript"></pre>
<pre id="json"><?php echo htmlspecialchars(json_encode($appInfo, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES), ENT_QUOTES, 'UTF-8'); ?></pre>
<p lang="en">The entire contents of this "index" file can be freely deleted, modified, and customized as you see fit.</p>
</main>
<script>
const ARTE = String.raw`   ____                                _       __ 
  / __ \_      ______  _______________(_)___  / /_
 / / / / | /| / / __ \/ ___/ ___/ ___/ / __ \/ __/
/ /_/ /| |/ |/ / / / (__  ) /__/ /  / / /_/ / /_  
\____/ |__/|__/_/ /_/____/\___/_/  /_/ .___/\__/  
                                    /_/           `;
const LETRAS = "01<>[]{}#$%&*+=/\\|;:";
const sorteia = () => LETRAS[Math.random() * LETRAS.length | 0];
const calmo = matchMedia("(prefers-reduced-motion: reduce)").matches;
const el = document.getElementById("arte");
const largura = Math.max(...ARTE.split("\n").map(l => l.length));
let inicio;
function decodifica(t) {
  inicio ??= t;
  const p = calmo ? 1 : (t - inicio) / 3000;
  el.textContent = ARTE.split("\n").map(linha =>
    [...linha].map((c, x) => c === " " || x / largura < p - Math.random() * .15 ? c : sorteia()).join("")
  ).join("\n");
  if (p < 1.2) requestAnimationFrame(decodifica);
  else el.textContent = ARTE;
}
el.onclick = () => { inicio = undefined; requestAnimationFrame(decodifica); };
requestAnimationFrame(decodifica);
const tela = document.querySelector("canvas");
const ctx = tela.getContext("2d");
let gotas = [];
function ajusta() {
  tela.width = innerWidth;
  tela.height = innerHeight;
  gotas = Array.from({length: Math.ceil(innerWidth / 16)}, () => Math.random() * -50);
}
function chove() {
  ctx.fillStyle = "rgba(0,0,0,.08)";
  ctx.fillRect(0, 0, tela.width, tela.height);
  ctx.fillStyle = "#00b32d";
  ctx.font = "16px monospace";
  gotas.forEach((y, i) => {
    ctx.fillText(sorteia(), i * 16, y * 16);
    gotas[i] = y * 16 > tela.height && Math.random() > .975 ? 0 : y + 1;
  });
}
addEventListener("resize", ajusta);
ajusta();
if (!calmo) setInterval(chove, 50);
</script>
{{STATUS}}
</body>
</html>
INDEX;
}

function os_tpl_index_html()
{
    return <<<'HTML'
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{NAME}}</title>
<link rel="stylesheet" href="./css/style.css">
<style>
  html,body{margin:0;min-height:100%;background:#000}
  canvas{position:fixed;inset:0;width:100%;height:100%}
  main{position:relative;box-sizing:border-box;min-height:100vh;padding:16px;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:16px}
  #json,p{margin:0;max-width:100%;box-sizing:border-box;background:rgba(0,0,0,.85);color:#33ff66;font:15px/1.5 "Courier New",monospace}
  #json{cursor:auto;text-shadow:none;font-weight:normal;overflow-x:auto;border:1px solid #0a5c1c}
  p{padding:1em;text-align:center}
  pre{margin:0;padding:1em;background:rgba(0,0,0,.85);color:#33ff66;
      font:bold clamp(7px,2.4vw,22px)/1.15 "Courier New",monospace;
      text-shadow:0 0 8px #00ff41;cursor:pointer;border:0;border-radius:0}
</style>
</head>
<body>
<canvas></canvas>
<main><pre id="arte" title="Click to replay" aria-label="OwnScript"></pre>
<pre id="json">{
  "ok": true,
  "app": "{{NAME}}",
  "modality": "static",
  "version": "{{VERSION}}"
}</pre>
<p lang="en">The entire contents of this "index" file can be freely deleted, modified, and customized as you see fit.</p>
</main>
<script>
const ARTE = String.raw`   ____                                _       __ 
  / __ \_      ______  _______________(_)___  / /_
 / / / / | /| / / __ \/ ___/ ___/ ___/ / __ \/ __/
/ /_/ /| |/ |/ / / / (__  ) /__/ /  / / /_/ / /_  
\____/ |__/|__/_/ /_/____/\___/_/  /_/ .___/\__/  
                                    /_/           `;
const LETRAS = "01<>[]{}#$%&*+=/\\|;:";
const sorteia = () => LETRAS[Math.random() * LETRAS.length | 0];
const calmo = matchMedia("(prefers-reduced-motion: reduce)").matches;
const el = document.getElementById("arte");
const largura = Math.max(...ARTE.split("\n").map(l => l.length));
let inicio;
function decodifica(t) {
  inicio ??= t;
  const p = calmo ? 1 : (t - inicio) / 3000;
  el.textContent = ARTE.split("\n").map(linha =>
    [...linha].map((c, x) => c === " " || x / largura < p - Math.random() * .15 ? c : sorteia()).join("")
  ).join("\n");
  if (p < 1.2) requestAnimationFrame(decodifica);
  else el.textContent = ARTE;
}
el.onclick = () => { inicio = undefined; requestAnimationFrame(decodifica); };
requestAnimationFrame(decodifica);
const tela = document.querySelector("canvas");
const ctx = tela.getContext("2d");
let gotas = [];
function ajusta() {
  tela.width = innerWidth;
  tela.height = innerHeight;
  gotas = Array.from({length: Math.ceil(innerWidth / 16)}, () => Math.random() * -50);
}
function chove() {
  ctx.fillStyle = "rgba(0,0,0,.08)";
  ctx.fillRect(0, 0, tela.width, tela.height);
  ctx.fillStyle = "#00b32d";
  ctx.font = "16px monospace";
  gotas.forEach((y, i) => {
    ctx.fillText(sorteia(), i * 16, y * 16);
    gotas[i] = y * 16 > tela.height && Math.random() > .975 ? 0 : y + 1;
  });
}
addEventListener("resize", ajusta);
ajusta();
if (!calmo) setInterval(chove, 50);
</script>
</body>
</html>
HTML;
}

function os_tpl_css()
{
    return <<<'CSS'
:root {
  --desktop: #000000;
  --window: #0b0b0b;
  --header-top: #1e1e1e;
  --header-bottom: #121212;
  --border: #272727;
  --text: #f4f4f4;
  --muted: #9b9b9b;
  --accent: #3584e4;
  --card: #111111;
  --header-height: 48px;
}
* { box-sizing: border-box; }
html, body { min-height: 100%; }
body {
  margin: 0;
  background: var(--desktop);
  color: var(--text);
  font-family: system-ui, "Cantarell", "Ubuntu", "Segoe UI", sans-serif;
  user-select: none;
}
.window {
  min-height: 100vh;
  display: flex;
  flex-direction: column;
  background: var(--window);
}
/* Window controls stay fixed at the top and span the full width. */
.titlebar {
  position: fixed;
  inset: 0 0 auto 0;
  z-index: 10;
  width: 100%;
  height: var(--header-height);
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 0 8px 0 18px;
  background: linear-gradient(to bottom, var(--header-top), var(--header-bottom));
  border-bottom: 1px solid var(--border);
  box-shadow: 0 1px 6px rgba(0, 0, 0, .6);
}
.title { font-size: 14px; font-weight: 600; color: var(--text); }
.controls {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  flex: 1;
  margin-left: auto;
}
.content {
  flex: 1;
  overflow: auto;
  padding: calc(var(--header-height) + 28px) 28px 28px;
}
.card {
  background: var(--card);
  border: 1px solid var(--border);
  border-radius: 12px;
  padding: 24px;
}
h1 { margin: 0 0 4px; font-size: 22px; font-weight: 700; }
.subtitle { margin: 0 0 20px; color: var(--muted); font-size: 13px; }
.status { margin: 0 0 16px; font-size: 13px; color: var(--muted); }
.status.ok { color: #57c97a; }
.status.error { color: #ff6b6b; }
pre {
  margin: 0;
  padding: 12px;
  max-height: 220px;
  overflow: auto;
  background: #050505;
  border: 1px solid var(--border);
  border-radius: 8px;
  color: #c9c9c9;
  font: 12px ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  user-select: text;
}
.footerbar {
  display: flex;
  align-items: center;
  height: 38px;
  padding: 0 18px;
  background: #0d0d0d;
  border-top: 1px solid var(--border);
  color: var(--muted);
  font-size: 11px;
}
window-controls { display: inline-flex; }
CSS;
}

function os_tpl_health($name, $modality)
{
    return "<?php\n"
        . "require __DIR__ . '/_common.php';\n"
        . "header('Cache-Control: no-store');\n"
        . "echo json_encode([\n"
        . "    'ok' => true,\n"
        . "    'app' => " . var_export($name, true) . ",\n"
        . "    'modality' => " . var_export($modality, true) . ",\n"
        . "    'php' => PHP_VERSION,\n"
        . "    'time' => gmdate('c'),\n"
        . "], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);\n";
}

function os_tpl_readme($name, $modality, $port, $buttons, $platform = 'linux')
{
    $labels = [
        'server' => 'App under local server (PHP + API)',
        'app' => 'PHP application (no API)',
        'static' => 'Static app (HTML/CSS/JS)',
    ];
    $text = "# " . $name . "\n\n";
    $text .= "Project generated by OwnScript " . OWNSCRIPT_VERSION . ".\n\n";
    $text .= "- Platform: " . $platform . "\n";
    $text .= "- Modality: " . ($labels[$modality] ?? $modality) . "\n";
    $text .= "- Buttons: " . ($buttons === 'custom' ? 'OwnScript custom' : 'Native') . "\n";
    if ($modality !== 'static') $text .= "- Port: " . $port . "\n";
    $text .= "\n## Structure\n\n```\n";
    $text .= $name . "/\n";
    if ($platform === 'windows') {
        $text .= "|-- " . $name . ".cmd\n";
        $text .= "|-- launcher.ps1\n";
    }
    $text .= "|-- AppRun\n";
    $text .= "|-- " . $name . ".desktop\n";
    $text .= "|-- ownscript.json\n";
    $text .= "`-- usr/share/" . $name . "/\n";
    $text .= "    |-- app/\n";
    $text .= "    |   |-- " . ($modality === 'static' ? 'index.html' : 'index.php') . "\n";
    $text .= "    |   `-- css/style.css\n";
    $text .= "    `-- profile/\n";
    $text .= "```\n\n";
    if ($modality !== 'static') {
        $text .= "`build` downloads a static PHP binary and places it in the project,\n";
        $text .= "so the application does not depend on the system PHP.\n\n";
    }
    $text .= "The package includes the license texts in `LICENSES/` and the wmctrl source when applicable.\n\n";
    $text .= "## Compatibility\n\n";
    if ($platform === 'windows') {
        $text .= "- Windows x86_64 (Windows 10/11).\n";
        $text .= "- Firefox runs as a normal Windows app (native window buttons).\n";
        $text .= "- Build target: NSIS installer (`*-windows-x86_64-setup.exe`).\n\n";
    } else {
        $text .= "- Linux x86_64 (glibc 2.31+): Ubuntu 20.04+/24.04, Linux Mint 20+/22, Debian 11/12, Fedora 39+.\n";
        $text .= "- Firefox runs with X11/XWayland (`GDK_BACKEND=x11`).\n";
        $text .= "- On Fedora, if the AppImage does not start, install FUSE2: `sudo dnf install fuse-libs`.\n";
        $text .= "- On Ubuntu 22.04/Mint 21: `sudo apt install libfuse2`. On Ubuntu 24.04/Mint 22: `sudo apt install libfuse2t64`.\n";
        $text .= "- Fallback (no FUSE): `./{{NAME}}-<version>-linux-x86_64.AppImage --appimage-extract-and-run`.\n\n";
    }
    if ($modality === 'server') {
        $text .= "## Security\n\n";
        $text .= "`index.php` only answers requests that carry the query token set in\n";
        $text .= "`ownscript.json` (`server.tokenParam` and `server.token`). Requests without it receive a 404.\n\n";
        $text .= "The API requires the `X-Ownscript-Token` header and an allowed origin\n";
        $text .= "(`http://127.0.0.1:" . $port . "` or `http://localhost:" . $port . "`),\n";
        $text .= "enforced by `app/api/_common.php`.\n\n";
    }
    $text .= "## Run\n\n";
    if ($platform === 'windows') {
        $text .= "Double-click `" . $name . ".cmd` (or run `launcher.ps1`).\n\n";
    } else {
        $text .= "```bash\n./AppRun\n```\n\n";
    }
    $text .= "From OwnScript: run `play` and pick this folder.\n\n";
    $text .= "To build: run `build`.\n";
    return $text;
}

function os_tpl_gitignore()
{
    return "build/\ndist/\n**/.token\n*.log\n";
}

/* =====================================================================
 * new app
 * ===================================================================== */

function os_controls_html($buttons)
{
    if ($buttons !== 'custom') return '';
    return '<window-controls api="./api" token="<?= htmlspecialchars($apiToken, ENT_QUOTES) ?>"></window-controls>'
        . "\n      " . '<script type="module" src="./js/window-controls.js"></script>';
}

function os_status_script($modality)
{
    if ($modality === 'server') {
        return <<<'STATUS'
  <script>
    (function(){
      const status = document.getElementById('status');
      const info = document.getElementById('info');
      const jsonBox = document.getElementById('json');
      fetch('./api/health.php', {
        cache: 'no-store',
        headers: { 'X-Ownscript-Token': '<?= htmlspecialchars($apiToken, ENT_QUOTES) ?>' }
      })
        .then((response) => response.json())
        .then((data) => {
          if (status) { status.textContent = data.ok ? 'Local server responding' : 'Server error'; status.className = 'status ' + (data.ok ? 'ok' : 'error'); }
          if (info) info.textContent = JSON.stringify(data, null, 2);
          if (jsonBox && data && data.ok) jsonBox.textContent = JSON.stringify(data, null, 2);
        })
        .catch(() => {
          if (status) { status.textContent = 'No response from the server'; status.className = 'status error'; }
        });
    })();
  </script>
STATUS;
    }
    if ($modality === 'app') {
        return "  <script>\n"
            . "    (function(){ const status = document.getElementById('status'); if(status){ status.textContent='PHP is serving the application'; status.className='status ok'; } })();\n"
            . "  </script>\n";
    }
    return '';
}

function os_create_project($name, $parent, $modality, $buttons, $port, $platform = 'linux')
{
    $project = rtrim($parent, '/') . '/' . $name;
    if (file_exists($project)) {
        throw new RuntimeException('Directory already exists: ' . $project);
    }

    $share = $project . '/usr/share/' . $name;
    $app = $share . '/app';
    $token = bin2hex(random_bytes(32));
    $labels = [
        'server' => 'App under local server',
        'app' => 'PHP application',
        'static' => 'Static app',
    ];
    $label = $labels[$modality] ?? $modality;

    try {
        os_put($project . '/ownscript.json', os_tpl_manifest($name, $modality, $port, $buttons, $platform));
        if ($platform !== 'windows') {
            os_put($project . '/AppRun', os_render(os_tpl_apprun(), [
                'NAME' => $name,
                'PORT' => $port,
                'MODALITY' => $modality,
                'TOKEN_PARAM' => OWNSCRIPT_TOKEN_PARAM,
                'TOKEN_VALUE' => OWNSCRIPT_TOKEN_VALUE,
            ]), 0755);
        }
        os_put($project . '/' . $name . '.desktop', os_tpl_desktop($name));
        os_put($project . '/' . $name . '.png', base64_decode($GLOBALS['OS_ICON_B64']));
        os_put($project . '/README.md', os_tpl_readme($name, $modality, $port, $buttons, $platform));
        os_put($project . '/.gitignore', os_tpl_gitignore());

        if ($platform === 'windows') {
            os_put($project . '/' . $name . '.cmd', os_tpl_windows_cmd());
            os_put($project . '/launcher.ps1', os_render(os_tpl_windows_ps1(), [
                'NAME' => $name,
                'PORT' => $port,
                'MODALITY' => $modality,
                'TOKEN_PARAM' => OWNSCRIPT_TOKEN_PARAM,
                'TOKEN_VALUE' => OWNSCRIPT_TOKEN_VALUE,
            ]));
            os_ensure_windows_launcher($project);
            os_ensure_webview2_loader($project);
            if ($modality !== 'static' || is_file($project . '/usr/share/' . $name . '/app/index.php')) {
                os_bundle_php_windows($project);
            }
        }

        os_put($share . '/profile/user.js', $GLOBALS['OS_PROFILE_JS']);
        os_put($share . '/profile/chrome/userChrome.css', os_profile_css($buttons));

        os_put($app . '/css/style.css', os_tpl_css());

        if ($modality === 'static') {
            os_put($app . '/index.html', os_render(os_tpl_index_html(), [
                'NAME' => $name,
                'VERSION' => OWNSCRIPT_VERSION,
            ]));
            if ($platform === 'linux' && $buttons === 'custom') {
                // Serve static app through PHP so custom window buttons can call the local API.
                os_put($app . '/index.php', os_render(os_tpl_index_php(), [
                    'GUARD' => '',
                    'NAME' => $name,
                    'LABEL' => 'Static app',
                    'CONTROLS' => os_controls_html($buttons),
                    'STATUS' => "  <script>document.getElementById('status').textContent='Static app ready';document.getElementById('status').className='status ok';</script>\n",
                    'VERSION' => OWNSCRIPT_VERSION,
                ]));
                os_put($app . '/.token', $token . "\n", 0600);
            }
        } else {
            os_put($app . '/index.php', os_render(os_tpl_index_php(), [
                'GUARD' => $modality === 'server' ? os_render($GLOBALS['OS_INDEX_GUARD'], [
                    'TOKEN_PARAM' => OWNSCRIPT_TOKEN_PARAM,
                    'TOKEN_VALUE' => OWNSCRIPT_TOKEN_VALUE,
                ]) : '',
                'NAME' => $name,
                'LABEL' => $label,
                'CONTROLS' => os_controls_html($buttons),
                'STATUS' => os_status_script($modality),
                'VERSION' => OWNSCRIPT_VERSION,
            ]));
            os_put($app . '/.token', $token . "\n", 0600);
        }

        if ($modality === 'server' || $buttons === 'custom') {
            os_put($app . '/api/_common.php', os_render($GLOBALS['OS_COMMON_PHP'], ['PORT' => $port]));
        }

        if ($modality === 'server') {
            os_put($app . '/api/health.php', os_tpl_health($name, $modality));
        }

        if ($buttons === 'custom') {
            os_put($app . '/api/window-action.php', $GLOBALS['OS_WINDOW_API']);
            os_put($app . '/js/window-controls.js', $GLOBALS['OS_WINDOW_JS']);
            os_put($app . '/backend/control.sh', $GLOBALS['OS_CONTROL_SH'], 0755);
        }

        if ($platform !== 'windows') {
            os_copy_tool_bundle($project);
        }
        if ($modality === 'server') os_sync_url_token($project);
    } catch (Throwable $error) {
        if (is_dir($project)) os_rrm($project);
        throw $error;
    }

    return $project;
}

function os_new_app()
{
    echo PHP_EOL . os_cyan('NEW APP') . PHP_EOL;

    $optOs = strtolower(trim((string) os_opt('os', '')));
    $optName = strtolower(trim((string) os_opt('name', '')));
    $optType = strtolower(trim((string) os_opt('type', '')));
    $optBtn = strtolower(trim((string) os_opt('btn', '')));
    $optPort = os_opt('port', null);
    $optDir = os_opt('dir', os_opt('path', null));

    if ($optOs !== '') {
        $platform = in_array($optOs, ['windows', 'win'], true) ? 'windows' : (in_array($optOs, ['linux'], true) ? 'linux' : '');
        if ($platform === '') { os_error('Invalid --os value. Use linux or windows.'); return; }
    } else {
        $platformChoice = os_choose('Platform:', [
            'Linux',
            'Windows',
        ], 1);
        $platform = $platformChoice === 2 ? 'windows' : 'linux';
    }

    $name = '';
    if ($optName !== '') {
        $name = $optName;
        $error = os_valid_name($name);
        if ($error !== null) { os_error($error); return; }
    } else {
        while (true) {
            $name = strtolower(os_read('Project name'));
            $error = os_valid_name($name);
            if ($error === null) break;
            os_error($error);
        }
    }

    if ($optType !== '') {
        $map = ['server' => 'server', 'app' => 'app', 'application' => 'app', 'static' => 'static', 'html' => 'static', 'appuns' => 'app'];
        $modality = $map[$optType] ?? '';
        if ($modality === '') { os_error('Invalid --type value. Use static, server or app.'); return; }
    } else {
        $modalityChoice = os_choose('Modality:', [
            'App under local server (index.php + api/ + php -S)',
            'Application (PHP frontend, no api)',
            'Static app (HTML/CSS/JS, no backend)',
        ], 1);
        $modalities = [1 => 'server', 2 => 'app', 3 => 'static'];
        $modality = $modalities[$modalityChoice];
    }

    $buttons = 'native';
    if ($optBtn !== '') {
        $buttons = in_array($optBtn, ['custom', 'native'], true) ? $optBtn : '';
        if ($buttons === '') { os_error('Invalid --btn value. Use native or custom.'); return; }
    } else {
        if ($platform === 'linux') {
            if ($modality === 'static') {
                $buttons = 'native';
                echo os_gray('Linux static: native Firefox window bar (tabs/extra UI hidden).') . PHP_EOL;
            } else {
                $choice = os_choose('Window buttons:', [
                    'OwnScript custom buttons',
                    'Native Firefox window bar',
                ], 1);
                $buttons = ($choice === 2) ? 'native' : 'custom';
            }
        } elseif ($platform === 'windows') {
            echo os_gray('Windows MVP: native window buttons are used.') . PHP_EOL;
        } else {
            echo os_gray('Static app: native buttons are used.') . PHP_EOL;
        }
    }

    $port = 0;
    if ($modality !== 'static') {
        if ($optPort !== null && $optPort !== '') {
            if (os_port_is_auto($optPort)) {
                $port = 0; // auto (kernel picks free port at runtime)
                os_ok('Port: auto (free port at runtime)');
            } else {
                $port = (int) $optPort;
                if ($port < 1024 || $port > 65535) { os_error('Port must be between 1024 and 65535.'); return; }
                if (os_port_in_use($port)) { os_error('Port ' . $port . ' is busy.'); return; }
            }
        } else {
            $portMode = os_choose('Server port:', ['Automatic (picks a free port at runtime)', 'Fixed port'], 1);
            if ($portMode === 1) {
                $port = 0;
                os_ok('Port: auto (free port at runtime)');
            } else {
                while (true) {
                    $value = os_read('Local server port');
                    $port = (int) $value;
                    if ($port < 1024 || $port > 65535) {
                        os_error('Port must be between 1024 and 65535.');
                        continue;
                    }
                    if (os_port_in_use($port)) {
                        os_error('Port ' . $port . ' is busy. Try: ' . os_suggest_port($port + 1));
                        continue;
                    }
                    break;
                }
            }
        }
    }

    $current = getcwd() ?: os_home();
    if (is_string($optDir) && $optDir !== '') {
        $parent = $optDir;
        if ($parent[0] !== '/') $parent = $current . '/' . $parent;
    } else {
        echo PHP_EOL . os_gray('Current folder: ' . $current) . PHP_EOL;
        $here = os_confirm('Create the project in this folder?', true);
        $parent = $current;
        if (!$here) {
            $parent = os_finder($current, 'Select destination folder');
            if ($parent === null) {
                os_warn('Cancelled.');
                return;
            }
        }
    }

    try {
        $project = os_create_project($name, $parent, $modality, $buttons, $port, $platform);
    } catch (Throwable $error) {
        os_error($error->getMessage());
        return;
    }

    if ($platform !== 'windows') {
        if (is_file($project . '/usr/bin/wmctrl')) {
            os_ok('wmctrl and xdotool bundled.');
        } else {
            os_warn('wmctrl/xdotool bundle not found; system tools will be used.');
        }
    }

    echo PHP_EOL;
    os_ok('Project "' . $name . '" created successfully!');
    echo os_green('📁 Structure created:') . PHP_EOL;
    echo '   ├── ' . $name . '/' . PHP_EOL;
    if ($platform === 'windows') {
        if (is_file($project . '/' . $name . '.exe')) {
            echo '   │   ├── ' . $name . '.exe' . PHP_EOL;
        }
        echo '   │   ├── ' . $name . '.cmd' . PHP_EOL;
        echo '   │   ├── launcher.ps1' . PHP_EOL;
    } else {
        echo '   │   ├── AppRun' . PHP_EOL;
    }
    echo '   │   ├── ' . $name . '.desktop' . PHP_EOL;
    echo '   │   ├── ownscript.json' . PHP_EOL;
    echo '   │   └── usr/share/' . $name . '/' . PHP_EOL;
    echo '   │       ├── app/' . PHP_EOL;
    echo '   │       └── profile/' . PHP_EOL;
    if ($modality !== 'static') {
        $query = $modality === 'server' ? os_sync_url_token($project) : '';
        if ((int)$port === 0) {
            $local = 'http://127.0.0.1:<auto-port>/' . ($modality === 'server' ? ('?' . $query) : '');
        } else {
            $local = 'http://127.0.0.1:' . $port . '/';
            if ($modality === 'server') {
                $local .= '?' . $query;
            }
        }
        echo PHP_EOL . os_cyan('🌐 Local URL: ') . $local . PHP_EOL;
    }
    echo PHP_EOL . os_yellow('👉 Next: ') . 'play  |  build' . PHP_EOL;
}
/* =====================================================================
 * play
 * ===================================================================== */

function os_project_profile($project, $name)
{
    $base = realpath($project) ?: $project;
    $key = $name . '-' . substr(sha1(rtrim($base, '/')), 0, 8);
    $dest = os_profiles_dir() . '/' . $key;
    os_mkdir($dest);

    $source = rtrim($project, '/') . '/usr/share/' . $name . '/profile';
    if (count(scandir($dest)) <= 2 && is_dir($source)) {
        @exec('cp -a ' . escapeshellarg($source) . '/. ' . escapeshellarg($dest . '/'));
    }

    // Managed files are refreshed on every play so profile fixes reach existing projects.
    if (is_dir($source)) {
        os_mkdir($dest . '/chrome');
        $manifest = os_manifest_normalize(os_manifest($project) ?: []);
        $buttons = (string) ($manifest['window']['buttons'] ?? $manifest['buttons'] ?? 'native');
        // Refresh user.js from source; refresh CSS based on manifest button mode.
        if (is_file($source . '/user.js')) {
            @exec('cp -f ' . escapeshellarg($source . '/user.js') . ' ' . escapeshellarg($dest . '/user.js'));
        }
        $cssSource = $source . '/chrome/userChrome.css';
        if (is_file($cssSource)) {
            // If project source is an older single-profile file, pick the right template.
            $css = file_get_contents($cssSource);
            $isManaged = is_string($css) && (strpos($css, 'OwnScript -') !== false);
            if ($isManaged) {
                $css = os_profile_css($buttons);
            }
            os_put($dest . '/chrome/userChrome.css', $css);
            // Also keep project source in sync for the selected mode.
            os_put($cssSource, $css);
        } else {
            os_put($dest . '/chrome/userChrome.css', os_profile_css($buttons));
        }
    }
    return $dest;
}

function os_php_binary($project = null)
{
    $candidates = [];
    if ($project !== null) {
        $name = os_project_name($project);
        $candidates[] = rtrim($project, '/') . '/usr/share/' . $name . '/php';
        $candidates[] = rtrim($project, '/') . '/usr/share/' . $name . '/bin/php/php';
    }
    $candidates[] = os_apps_dir() . '/php/php';

    foreach ($candidates as $candidate) {
        if (is_file($candidate) && is_executable($candidate)) return $candidate;
    }
    return PHP_BINARY;
}

function os_firefox_binary($project = null)
{
    $candidates = [];
    if ($project !== null) {
        $name = os_project_name($project);
        $candidates[] = rtrim($project, '/') . '/usr/share/' . $name . '/bin/firefox/firefox';
    }
    $candidates[] = os_apps_dir() . '/firefox/firefox';

    foreach ($candidates as $candidate) {
        if (is_file($candidate) && is_executable($candidate)) return $candidate;
    }
    $system = trim((string) @shell_exec('command -v firefox 2>/dev/null'));
    return $system !== '' ? $system : null;
}

function os_wmctrl_binary($project)
{
    $candidates = [
        rtrim($project, '/') . '/usr/bin/wmctrl',
        OWNSCRIPT_ROOT . '/usr/bin/wmctrl',
        OWNSCRIPT_ROOT . '/bundle/linux/usr/bin/wmctrl',
    ];
    foreach ($candidates as $candidate) {
        if (is_file($candidate) && is_executable($candidate)) return $candidate;
    }
    $system = trim((string) @shell_exec('command -v wmctrl 2>/dev/null'));
    return $system !== '' ? $system : null;
}

function os_rename_window_async($project, $name, $pid)
{
    $wmctrl = os_wmctrl_binary($project);
    if ($wmctrl === null) return;

    $lib = rtrim($project, '/') . '/usr/lib';
    $script = 'LD_LIBRARY_PATH=' . escapeshellarg($lib) . '; export LD_LIBRARY_PATH; '
        . 'for i in $(seq 1 100); do '
        . 'kill -0 ' . (int) $pid . ' 2>/dev/null || exit 0; '
        . escapeshellarg($wmctrl) . ' -x -r ' . escapeshellarg($name) . ' -N ' . escapeshellarg($name) . ' >/dev/null 2>&1 || true; '
        . escapeshellarg($wmctrl) . ' -x -r ' . escapeshellarg('Mozilla Firefox') . ' -N ' . escapeshellarg($name) . ' >/dev/null 2>&1 || true; '
        . 'sleep 0.2; '
        . 'done';
    @exec('nohup bash -c ' . escapeshellarg($script) . ' >/dev/null 2>&1 &');
}

function os_launch_firefox($url, $project, $name, $port = null)
{
    $binary = os_firefox_binary($project);
    if ($binary === null) {
        os_warn('Firefox not found. Open it manually: ' . $url);
        return false;
    }
    $profile = os_project_profile($project, $name);
    os_seed_policies($binary, $project);
    $env = 'GDK_BACKEND=x11 MOZ_ENABLE_WAYLAND=0 '
        . 'OWNSCRIPT_WINDOW_TITLE=' . escapeshellarg($name) . ' '
        . 'OWNSCRIPT_PROJECT=' . escapeshellarg($name) . ' ';
    if ($port !== null) {
        $env .= 'OWNSCRIPT_PORT=' . escapeshellarg((string) $port) . ' ';
    }
    $tokenFile = os_app_dir($project) . '/.token';
    if (is_file($tokenFile)) {
        $env .= 'OWNSCRIPT_TOKEN=' . escapeshellarg(trim((string) file_get_contents($tokenFile))) . ' ';
    }

    $command = $env . 'nohup ' . escapeshellarg($binary)
        . ' --class ' . escapeshellarg($name)
        . ' --name ' . escapeshellarg($name)
        . ' --no-remote --profile ' . escapeshellarg($profile)
        . ' ' . escapeshellarg($url)
        . ' >/dev/null 2>&1 & echo $!';
    $pid = (int) trim((string) @shell_exec($command));
    if ($pid > 0) os_rename_window_async($project, $name, $pid);

    os_ok('Firefox launched with profile ' . $profile);
    return true;
}

function os_play()
{
    echo PHP_EOL . os_cyan('▶️  PLAY') . PHP_EOL;
    $cwd = getcwd() ?: os_home();
    echo os_yellow('📁 Execute project in this current folder? (y/n): ');
    $line = fgets(STDIN);
    if ($line === false) { echo PHP_EOL; exit(0); }
    $ans = strtolower(trim($line));
    $inCurrent = in_array($ans, ['y', 'yes', 's', 'sim'], true);

    if ($inCurrent) {
        $name = os_read('Project name');
        $candidate = rtrim($cwd, '/\\') . DIRECTORY_SEPARATOR . $name;
        $project = is_dir($candidate) ? $candidate : (is_dir($name) ? $name : $candidate);
    } else {
        $base = os_read('Project folder path');
        $base = os_expand_home(trim($base));
        $name = os_read('Project name');
        $candidate = rtrim($base, '/\\') . DIRECTORY_SEPARATOR . $name;
        $project = is_dir($candidate) ? $candidate : (is_dir($name) ? $name : $candidate);
    }

    if ($project === null || $project === '' || !is_dir($project)) {
        os_error('Project not found: ' . (string)$project);
        return;
    }
    $project = rtrim($project, '/');
    $name = os_project_name($project);
    $manifest = os_manifest($project);
    $modality = $manifest['modality'] ?? null;
    $appDir = os_app_dir($project);

    $query = '';
    if (($modality ?? (is_file($appDir . '/index.php') ? 'server' : 'static')) === 'server') {
        $query = os_sync_url_token($project);
        if ($query === null) return;
    }

    if (PHP_OS_FAMILY === 'Windows' || DIRECTORY_SEPARATOR === '\\') {
        $exe = $project . '/' . $name . '.exe';
        $cmd = $project . '/' . $name . '.cmd';
        if (is_file($exe)) {
            @pclose(@popen('start "" ' . escapeshellarg($exe), 'r'));
            os_ok('Launched: ' . $exe);
            return;
        }
        if (is_file($cmd)) {
            @pclose(@popen('start "" ' . escapeshellarg($cmd), 'r'));
            os_ok('Launched: ' . $cmd);
            return;
        }
        os_error('No Windows launcher found (.exe/.cmd).');
        return;
    }

    if ($modality === null) {
        $modality = is_file($appDir . '/index.php') ? 'server' : 'static';
    }

    $port = null;
    if ($modality === 'static') {
        $entry = $appDir . '/index.html';
        if (!is_file($entry)) {
            os_error('index.html not found in ' . $appDir);
            return;
        }
        $url = 'file://' . $entry;
    } else {
        $port = (int) ($manifest['server']['port'] ?? 8283);
        if ($port === 0) { $port = os_pick_free_port(); os_ok('Auto port selected: ' . $port); }
        $url = 'http://127.0.0.1:' . $port . '/';
        if ($modality === 'server') {
            $url .= '?' . $query;
        }
        if (!os_port_in_use($port)) {
            $pid = os_start_server($appDir, $name, $port, os_php_binary($project));
            if ($pid === null) return;
            $state = os_state_load();
            $state['servers'][sha1($project)] = [
                'pid' => $pid,
                'port' => $port,
                'dir' => $project,
                'appdir' => $appDir,
                'name' => $name,
                'url' => $url,
                'started' => date('c'),
            ];
            os_state_save($state);
            os_ok('PHP server started (PID ' . $pid . ', port ' . $port . ')');
        } else {
            echo os_gray('Port ' . $port . ' is already responding; reusing it.') . PHP_EOL;
        }
    }

    $state = os_state_load();
    $state['last_play'] = ['path' => $project, 'url' => $url, 'at' => date('c')];
    os_state_save($state);

    $copied = os_copy_clipboard($project);

    echo PHP_EOL;
    echo '   Folder:    ' . os_bold($project) . PHP_EOL;
    echo '   URL:       ' . os_cyan($url) . PHP_EOL;
    echo '   Clipboard: ' . ($copied ? os_green('path copied') : os_gray('unavailable (install wl-copy or xclip)')) . PHP_EOL;

    if (getenv('OWNSCRIPT_NO_BROWSER') === '1') {
        echo os_gray('OWNSCRIPT_NO_BROWSER=1: browser not launched.') . PHP_EOL;
        return;
    }
    os_launch_firefox($url, $project, $name, $port);
}

/* =====================================================================
 * build (AppImage + Firefox)
 * ===================================================================== */

function os_find_project_root($start)
{
    $dir = realpath($start) ?: $start;
    while ($dir !== '' && $dir !== '/' && $dir !== '.') {
        if (is_file(rtrim($dir, '/') . '/ownscript.json')) return rtrim($dir, '/');
        $parent = dirname($dir);
        if ($parent === $dir) break;
        $dir = $parent;
    }
    return null;
}

function os_resolve_project($title)
{
    $found = os_find_project_root(getcwd() ?: os_home());
    if ($found !== null) return $found;
    $base = is_dir(os_apps_dir()) ? os_apps_dir() : (getcwd() ?: os_home());
    return os_finder($base, $title);
}

function os_archive_kind($file)
{
    $handle = @fopen($file, 'rb');
    if (!is_resource($handle)) return null;
    $magic = (string) fread($handle, 512);
    fclose($handle);

    if (strncmp($magic, 'BZh', 3) === 0) return 'bzip2';
    if (strncmp($magic, "\xFD7zXZ\x00", 6) === 0) return 'xz';
    if (strncmp($magic, "\x1F\x8B", 2) === 0) return 'gzip';
    if (strncmp($magic, "PK\x03\x04", 4) === 0) return 'zip';
    if (substr($magic, 257, 5) === 'ustar') return 'tar';
    return null;
}

function os_write_policies($firefoxRoot)
{
    $root = rtrim((string) $firefoxRoot, '/');
    if ($root === '' || !is_dir($root)) return false;
    try {
        os_put($root . '/distribution/policies.json', rtrim($GLOBALS['OS_FIREFOX_POLICIES']) . PHP_EOL, 0644);
    } catch (RuntimeException $e) {
        return false;
    }
    return true;
}

function os_seed_policies($binary, $project = null)
{
    if (!is_string($binary) || $binary === '') return false;
    $root = rtrim(dirname($binary), '/');
    $ours = [os_apps_dir()];
    if ($project !== null) $ours[] = rtrim((string) $project, '/');
    foreach ($ours as $base) {
        if ($root === $base || strpos($root . '/', $base . '/') === 0) {
            return os_write_policies($root);
        }
    }
    return false;
}

function os_license_cache()
{
    return os_apps_dir() . '/licenses';
}

function os_license_embedded()
{
    return [
        'BSD-3-Clause.txt' => <<<'TXT'
Copyright (c) 2007-2014 Jordan Sissel and contributors.
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:
    * Redistributions of source code must retain the above copyright
      notice, this list of conditions and the following disclaimer.
    * Redistributions in binary form must reproduce the above copyright
      notice, this list of conditions and the following disclaimer in the
      documentation and/or other materials provided with the distribution.
    * Neither the name of the copyright holder nor the names of its
      contributors may be used to endorse or promote products derived from
      this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE
LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
POSSIBILITY OF SUCH DAMAGE.
TXT,
        'MIT.txt' => <<<'TXT'
Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.
TXT,
        'bzip2.txt' => <<<'TXT'
This program, "bzip2", the associated library "libbzip2", and all
documentation, are copyright (C) 1996-2019 Julian R Seward.  All
rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions
are met:

1. Redistributions of source code must retain the above copyright
   notice, this list of conditions and the following disclaimer.

2. The origin of this software must not be misrepresented; you must
   not claim that you wrote the original software.  If you use this
   software in a product, an acknowledgment in the product
   documentation would be appreciated but is not required.

3. Altered source versions must be plainly marked as such, and must
   not be misrepresented as being the original software.

4. The name of the author may not be used to endorse or promote
   products derived from this software without specific prior written
   permission.

THIS SOFTWARE IS PROVIDED BY THE AUTHOR "AS IS" AND ANY EXPRESS
OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE
GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY,
WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

Julian Seward, jseward@acm.org
bzip2/libbzip2 version 1.0.8 of 13 July 2019
TXT,
    ];
}

function os_license_urls()
{
    return [
        'MPL-2.0.txt' => 'https://www.mozilla.org/media/MPL/2.0/index.txt',
        'PHP-3.01.txt' => 'https://www.php.net/license/3_01.txt',
        'GPL-2.0.txt' => [
            'https://raw.githubusercontent.com/spdx/license-list-data/main/text/GPL-2.0-only.txt',
            'https://www.gnu.org/licenses/old-licenses/gpl-2.0.txt',
        ],
        'LGPL-2.1.txt' => [
            'https://raw.githubusercontent.com/spdx/license-list-data/main/text/LGPL-2.1-only.txt',
            'https://www.gnu.org/licenses/old-licenses/lgpl-2.1.txt',
        ],
        'GPL-3.0.txt' => [
            'https://raw.githubusercontent.com/spdx/license-list-data/main/text/GPL-3.0-only.txt',
            'https://www.gnu.org/licenses/gpl-3.0.txt',
        ],
        'LGPL-3.0.txt' => [
            'https://raw.githubusercontent.com/spdx/license-list-data/main/text/LGPL-3.0-only.txt',
            'https://www.gnu.org/licenses/lgpl-3.0.txt',
        ],
        'GCC-Runtime-Library-Exception-3.1.txt' => 'https://raw.githubusercontent.com/gcc-mirror/gcc/master/COPYING.RUNTIME',
        'AppImage-runtime-MIT.txt' => 'https://raw.githubusercontent.com/AppImage/AppImageKit/master/LICENSE',
        'Apache-2.0.txt' => 'https://www.apache.org/licenses/LICENSE-2.0.txt',
        'curl.txt' => 'https://raw.githubusercontent.com/curl/curl/master/COPYING',
        'libxml2.txt' => 'https://raw.githubusercontent.com/GNOME/libxml2/master/Copyright',
        'zlib.txt' => 'https://raw.githubusercontent.com/madler/zlib/master/LICENSE',
        'oniguruma.txt' => 'https://raw.githubusercontent.com/kkos/oniguruma/master/COPYING',
        'libgd.txt' => 'https://raw.githubusercontent.com/libgd/libgd/master/COPYING',
        'libpng.txt' => 'https://raw.githubusercontent.com/pnggroup/libpng/libpng16/LICENSE',
        'libjpeg-turbo.txt' => 'https://raw.githubusercontent.com/libjpeg-turbo/libjpeg-turbo/main/LICENSE.md',
        'freetype.txt' => 'https://raw.githubusercontent.com/freetype/freetype/master/docs/FTL.TXT',
        'libzip.txt' => 'https://raw.githubusercontent.com/nih-at/libzip/main/LICENSE',
        'pcre2.txt' => 'https://raw.githubusercontent.com/PCRE2Project/pcre2/main/LICENCE.md',
        'X11.txt' => 'https://gitlab.freedesktop.org/xorg/lib/libx11/-/raw/master/COPYING',
        'libxkbcommon.txt' => 'https://raw.githubusercontent.com/xkbcommon/libxkbcommon/master/LICENSE',
        'nFPM-MIT.txt' => 'https://raw.githubusercontent.com/goreleaser/nfpm/main/LICENSE.md',
        'NSIS-COPYING.txt' => 'https://raw.githubusercontent.com/kichik/nsis/master/COPYING',
    ];
}

function os_license_fetch($name, $urls)
{
    $dir = os_license_cache();
    os_mkdir($dir);
    $file = $dir . '/' . $name;
    if (is_file($file) && filesize($file) > 100) return $file;
    if (!os_have('curl')) return null;

    $tmp = $file . '.tmp.' . getmypid();
    foreach ((array) $urls as $url) {
        if (is_file($tmp)) @unlink($tmp);
        $code = 0;
        @exec('curl -L --fail --silent --show-error --retry 2 --max-time 30 -o '
            . escapeshellarg($tmp) . ' ' . escapeshellarg($url) . ' 2>/dev/null', $output, $code);
        if ($code === 0 && is_file($tmp) && filesize($tmp) > 100) {
            @rename($tmp, $file);
            return $file;
        }
    }
    @unlink($tmp);
    return null;
}

function os_firefox_version($firefoxRoot)
{
    $ini = @file_get_contents(rtrim((string) $firefoxRoot, '/') . '/application.ini');
    if (is_string($ini) && preg_match('/^Version=(.+)$/m', $ini, $match)) {
        return trim($match[1]);
    }
    return 'bundled';
}

function os_php_modules($phpBinary)
{
    if (!is_string($phpBinary) || $phpBinary === '' || !is_executable($phpBinary)) {
        return [];
    }
    $out = [];
    $code = 0;
    @exec(escapeshellarg($phpBinary) . ' -m 2>/dev/null', $out, $code);
    if ($code !== 0) return [];

    $modules = [];
    foreach ($out as $line) {
        $line = trim($line);
        if ($line === '' || $line[0] === '[') continue;
        $modules[strtolower($line)] = true;
    }
    return $modules;
}

function os_php_dependencies($modules)
{
    $map = [
        ['OpenSSL', 'Apache-2.0', 'Apache-2.0.txt', 'https://github.com/openssl/openssl',
            ['openssl']],
        ['libxml2', 'MIT', 'libxml2.txt', 'https://gitlab.gnome.org/GNOME/libxml2',
            ['libxml', 'dom', 'xml', 'simplexml', 'xmlreader', 'xmlwriter', 'soap']],
        ['curl', 'curl', 'curl.txt', 'https://github.com/curl/curl', ['curl']],
        ['SQLite', 'Public Domain', null, 'https://www.sqlite.org/',
            ['sqlite3', 'pdo_sqlite']],
        ['zlib', 'zlib', 'zlib.txt', 'https://github.com/madler/zlib', ['zlib']],
        ['bzip2', 'bzip2', 'bzip2.txt', 'https://gitlab.com/bzip2/bzip2', ['bz2']],
        ['Oniguruma', 'BSD-2-Clause', 'oniguruma.txt', 'https://github.com/kkos/oniguruma',
            ['mbstring']],
        ['libgd', 'libgd', 'libgd.txt', 'https://github.com/libgd/libgd', ['gd']],
        ['libpng', 'libpng', 'libpng.txt', 'https://github.com/pnggroup/libpng', ['gd']],
        ['libjpeg-turbo', 'BSD-3-Clause', 'libjpeg-turbo.txt',
            'https://github.com/libjpeg-turbo/libjpeg-turbo', ['gd']],
        ['FreeType', 'FTL', 'freetype.txt', 'https://github.com/freetype/freetype', ['gd']],
        ['GMP', 'LGPL-3.0-or-later or GPL-2.0-or-later', 'LGPL-3.0.txt', 'https://gmplib.org/',
            ['gmp']],
        ['libzip', 'BSD-3-Clause', 'libzip.txt', 'https://github.com/nih-at/libzip', ['zip']],
    ];

    $rows = [];
    foreach ($map as [$component, $license, $licenseFile, $source, $triggers]) {
        foreach ($triggers as $trigger) {
            if (isset($modules[$trigger])) {
                $rows[] = [$component, $license, $licenseFile, $source];
                break;
            }
        }
    }
    return $rows;
}

function os_wmctrl_source_info($appDir = null)
{
    $binary = null;
    if (is_string($appDir) && $appDir !== '') {
        $candidate = rtrim($appDir, '/') . '/usr/bin/wmctrl';
        if (is_file($candidate)) $binary = $candidate;
    }
    $version = OWNSCRIPT_WMCTRL_VERSION;
    $debianRevision = OWNSCRIPT_WMCTRL_DEBIAN_REVISION;
    $orig = 'wmctrl_' . $version . '.orig.tar.gz';
    $debian = 'wmctrl_' . $version . '-' . $debianRevision . '.debian.tar.gz';
    $dsc = 'wmctrl_' . $version . '-' . $debianRevision . '.dsc';

    // If we detect the newer git snapshot build, switch to its matching source.
    if ($binary) {
        $out = [];
        @exec(escapeshellarg($binary) . ' --version 2>&1', $out, $code);
        $text = implode("\n", $out);
        if (strpos($text, '1.07') !== false && is_file(OWNSCRIPT_ROOT . '/usr/share/wroude/tools/wmctrl_1.07+git20240228.1105759-1_amd64.deb')) {
            // Local repo binary is the git snapshot; keep matching source when that binary is shipped.
            $real = @realpath($binary);
            $local = @realpath(OWNSCRIPT_ROOT . '/usr/bin/wmctrl');
            if ($real && $local && $real === $local) {
                $version = '1.07+git20240228.1105759';
                $debianRevision = '1';
                $orig = 'wmctrl_' . $version . '.orig.tar.xz';
                $debian = 'wmctrl_' . $version . '-1.debian.tar.xz';
                $dsc = 'wmctrl_' . $version . '-1.dsc';
            }
        }
    }

    $base = 'http://deb.debian.org/debian/pool/main/w/wmctrl/';
    return [
        'version' => $version,
        'debian_revision' => $debianRevision,
        'files' => [
            $orig => $base . $orig,
            $debian => $base . $debian,
            $dsc => $base . $dsc,
        ],
    ];
}

function os_wmctrl_source()
{
    $info = os_wmctrl_source_info();
    return $info['files'];
}

function os_source_cache()
{
    return os_apps_dir() . '/licenses/source';
}

function os_source_fetch($name, $url)
{
    $dir = os_source_cache();
    os_mkdir($dir);
    $file = $dir . '/' . $name;
    if (is_file($file) && filesize($file) > 1000) return $file;
    if (!os_have('curl')) return null;

    $tmp = $file . '.tmp.' . getmypid();
    $code = 0;
    @exec('curl -L --fail --silent --show-error --retry 3 --max-time 120 -o '
        . escapeshellarg($tmp) . ' ' . escapeshellarg($url) . ' 2>/dev/null', $output, $code);
    if ($code !== 0 || !is_file($tmp) || filesize($tmp) <= 1000) {
        @unlink($tmp);
        return null;
    }
    @rename($tmp, $file);
    return $file;
}

function os_write_wmctrl_source($licenseDir, $appDir = null)
{
    $target = rtrim($licenseDir, '/') . '/SOURCE/wmctrl';
    os_mkdir($target);

    $info = os_wmctrl_source_info($appDir);
    $files = $info['files'];
    $version = $info['version'];
    $rev = $info['debian_revision'];

    $missing = [];
    foreach ($files as $name => $url) {
        $cached = os_source_fetch($name, $url);
        if ($cached === null) {
            $missing[] = $name;
            continue;
        }
        @copy($cached, $target . '/' . $name);
    }

    $text = "# wmctrl source\n\n";
    $text .= "This directory contains the complete corresponding source code of the\n";
    $text .= "wmctrl binary shipped in this AppImage, as required by the GNU General\n";
    $text .= "Public License version 2, section 3(a).\n\n";
    $text .= "The binary corresponds to the Debian package:\n\n";
    $text .= "    wmctrl " . $version . "-" . $rev . " (amd64)\n\n";
    $text .= "Contents:\n\n";
    foreach (array_keys($files) as $name) {
        $text .= '- ' . $name . "\n";
    }
    $text .= "\nTo rebuild the binary:\n\n";
    $text .= "    dpkg-source -x wmctrl_" . $version . "-" . $rev . ".dsc\n";
    $text .= "    cd wmctrl-" . $version . "\n";
    $text .= "    dpkg-buildpackage -b -uc -us\n\n";
    if ($missing) {
        $text .= "Some files could not be downloaded into this build. Obtain them from:\n\n";
        $text .= "    http://deb.debian.org/debian/pool/main/w/wmctrl/\n\n";
    }
    os_put($target . '/README.md', $text);

    return ['missing' => $missing, 'version' => $version, 'revision' => $rev];
}

function os_write_licenses($appDir, $firefoxRoot, $phpBinary = null)
{
    $dir = rtrim($appDir, '/') . '/LICENSES';
    os_mkdir($dir);

    os_put($dir . '/OwnScript-MIT.txt', rtrim($GLOBALS['OS_OWN_LICENSE']) . PHP_EOL);

    foreach (os_license_embedded() as $file => $text) {
        os_put($dir . '/' . $file, rtrim($text) . PHP_EOL);
    }

    $modules = os_php_modules($phpBinary);
    $dependencies = os_php_dependencies($modules);

    $needed = [
        'MPL-2.0.txt' => true,
        'PHP-3.01.txt' => true,
        'GPL-2.0.txt' => true,
        'LGPL-2.1.txt' => true,
        'GPL-3.0.txt' => true,
        'GCC-Runtime-Library-Exception-3.1.txt' => true,
        'AppImage-runtime-MIT.txt' => true,
        'nFPM-MIT.txt' => true,
        'NSIS-COPYING.txt' => true,
    ];
    foreach ($dependencies as $dependency) {
        if (is_string($dependency[2]) && $dependency[2] !== '') {
            $needed[$dependency[2]] = true;
        }
    }
    if (is_dir($appDir . '/usr/lib')) {
        $needed['pcre2.txt'] = true;
        $needed['X11.txt'] = true;
        $needed['libxkbcommon.txt'] = true;
    }

    $missing = [];
    foreach (os_license_urls() as $file => $urls) {
        if (!isset($needed[$file])) continue;
        $source = os_license_fetch($file, $urls);
        if ($source !== null) {
            @copy($source, $dir . '/' . $file);
        } else {
            $missing[] = $file;
            $first = is_array($urls) ? $urls[0] : $urls;
            os_put($dir . '/NOTICE-' . $file . '.md', 'Full license text: ' . $first . PHP_EOL);
        }
    }

    $firefoxVersion = is_string($firefoxRoot) && $firefoxRoot !== '' ? os_firefox_version($firefoxRoot) : 'bundled';
    $phpVersion = '';
    if (is_string($phpBinary) && $phpBinary !== '' && is_executable($phpBinary)) {
        $phpVersion = trim((string) @shell_exec(
            escapeshellarg($phpBinary) . ' -r ' . escapeshellarg('echo PHP_VERSION;') . ' 2>/dev/null'
        ));
    }

    $firefoxSource = $firefoxVersion === 'bundled'
        ? 'https://archive.mozilla.org/pub/firefox/releases/'
        : 'https://archive.mozilla.org/pub/firefox/releases/' . rawurlencode($firefoxVersion) . '/source/';

    $hasWmctrl = is_file($appDir . '/usr/bin/wmctrl');
    $wmctrlSource = $hasWmctrl ? os_write_wmctrl_source($dir, $appDir) : ['missing' => [], 'version' => OWNSCRIPT_WMCTRL_VERSION, 'revision' => OWNSCRIPT_WMCTRL_DEBIAN_REVISION];
    $wmctrlMissing = $wmctrlSource['missing'];

    $rows = [
        ['Mozilla Firefox ESR ' . $firefoxVersion, 'MPL-2.0', $firefoxSource],
    ];
    if ($phpVersion !== '') {
        $rows[] = ['PHP ' . $phpVersion, 'PHP-3.01',
            'https://www.php.net/distributions/php-' . rawurlencode($phpVersion) . '.tar.gz'];
        $rows[] = ['Static PHP build', 'PHP-3.01',
            'https://github.com/Peedr0u/PHP-STATIC-FOR-OWNSCRIPT-FRAMEWORK'];
    }
    foreach ($dependencies as [$component, $license, $licenseFile, $source]) {
        $rows[] = [$component, $license, $source];
    }
    if ($hasWmctrl) {
        $wmctrlLabel = $wmctrlSource['version'] . '-' . $wmctrlSource['revision'];
        $rows[] = ['wmctrl ' . $wmctrlLabel, 'GPL-2.0-or-later',
            $wmctrlMissing ? 'https://salsa.debian.org/debian/wmctrl' : 'bundled in SOURCE/wmctrl/'];
    }
    if (is_file($appDir . '/usr/bin/xdotool')) {
        $rows[] = ['xdotool', 'BSD-3-Clause', 'https://github.com/jordansissel/xdotool'];
        $rows[] = ['libxdo', 'BSD-3-Clause', 'https://github.com/jordansissel/xdotool'];
    }
    if (is_dir($appDir . '/usr/lib')) {
        $rows[] = ['GLib', 'LGPL-2.1-or-later', 'https://gitlab.gnome.org/GNOME/glib'];
        $rows[] = ['X11 client libraries (ICE, SM, Xext, Xinerama, Xmu, Xpm, Xt, Xtst)', 'MIT',
            'https://gitlab.freedesktop.org/xorg/lib'];
        $rows[] = ['libxkbcommon', 'MIT', 'https://github.com/xkbcommon/libxkbcommon'];
        $rows[] = ['PCRE2', 'BSD-3-Clause', 'https://github.com/PCRE2Project/pcre2'];
        $rows[] = ['libatomic (GCC runtime)', 'GPL-3.0-or-later with GCC Runtime Library Exception',
            'https://gcc.gnu.org/'];
    }
    $rows[] = ['AppImage runtime', 'MIT', 'https://github.com/AppImage/AppImageKit'];
    $rows[] = ['nFPM (build tool, not bundled)', 'MIT', 'https://github.com/goreleaser/nfpm'];
    $rows[] = ['NSIS (build tool, not bundled)', 'zlib/libpng', 'https://nsis.sourceforge.io/License'];

    $text = "# Licenses\n\n";
    $text .= "This folder contains the license texts for the components bundled in this\n";
    $text .= "AppImage and for the code generated by OwnScript.\n\n";
    $text .= "| Component | License | Source |\n";
    $text .= "|---|---|---|\n";
    foreach ($rows as [$component, $license, $source]) {
        $text .= '| ' . $component . ' | ' . $license . ' | ' . $source . " |\n";
    }

    $text .= "\n## Source code\n\n";
    if ($hasWmctrl) {
        $text .= "wmctrl is licensed under GPL-2.0-or-later. Its complete corresponding\n";
        $text .= "source code, including the Debian patch set, is bundled in\n";
        $text .= "SOURCE/wmctrl/, so the binary is distributed together with its source\n";
        $text .= "as required by section 3(a) of that license. SOURCE/wmctrl/README.md\n";
        $text .= "explains how to rebuild it.\n\n";
    }
    $text .= "For every other component whose license requires source, the upstream\n";
    $text .= "source for the exact version is available at the URL in the table above.\n";
    $text .= "A written offer for the complete corresponding source is also made by:\n\n";
    $text .= "    " . OWNSCRIPT_DISTRIBUTOR_NAME . "\n";
    $text .= "    " . OWNSCRIPT_DISTRIBUTOR_CONTACT . "\n\n";
    $text .= "This offer is valid for three years from the date this AppImage was\n";
    $text .= "distributed and covers every GPL and LGPL component bundled here.\n\n";
    if (is_dir($appDir . '/usr/lib')) {
        $text .= "GLib is linked dynamically and can be replaced by the user, as the LGPL\n";
        $text .= "requires.\n\n";
    }

    $text .= "## OwnScript\n\n";
    $text .= "The generated launcher (AppRun), the Firefox profile templates and the\n";
    $text .= "window-controls code are part of OwnScript, Copyright (c) 2026\n";
    $text .= "Pedro Henriques Soares da Silva, released under the MIT License.\n";
    $text .= "The full text is in OwnScript-MIT.txt.\n\n";
    $text .= "Firefox and the Firefox logo are trademarks of the Mozilla Foundation.\n";
    $text .= "This application is not affiliated with or endorsed by Mozilla.\n";
    os_put($dir . '/THIRD-PARTY.md', $text);

    if ($missing) {
        os_warn('Some license texts could not be downloaded: ' . implode(', ', $missing));
        os_warn('They were replaced with notices pointing to the official URLs.');
    }
    if ($wmctrlMissing) {
        os_warn('wmctrl source could not be downloaded: ' . implode(', ', $wmctrlMissing));
        os_warn('The written source offer in THIRD-PARTY.md still covers it.');
    }
    if (!$missing && !$wmctrlMissing) {
        os_ok('License texts written to ' . $dir);
    }
    return true;
}

function os_ensure_firefox()
{
    $dest = os_apps_dir() . '/firefox';
    $binary = $dest . '/firefox';
    if (is_file($binary) && is_executable($binary)) {
        os_write_policies($dest);
        return $dest;
    }

    if (!os_confirm('Firefox ESR was not found in ~/apps/firefox. Download it now (~85 MB)?', true)) {
        return null;
    }
    if (!os_have('curl') || !os_have('tar')) {
        os_error('curl and tar are required to download Firefox.');
        return null;
    }

    os_mkdir(os_apps_dir());
    $tmp = rtrim(sys_get_temp_dir(), '/') . '/ownscript-firefox-' . getmypid() . '.tar';
    $url = 'https://download.mozilla.org/?product=firefox-esr-latest&os=linux64&lang=en-US';

    echo os_gray('Downloading Firefox ESR...') . PHP_EOL;
    $code = 0;
    passthru('curl -L --fail --retry 3 --progress-bar -o ' . escapeshellarg($tmp) . ' ' . escapeshellarg($url), $code);
    if ($code !== 0) {
        @unlink($tmp);
        os_error('Firefox download failed.');
        return null;
    }

    $kind = os_archive_kind($tmp);
    if ($kind === null) {
        @unlink($tmp);
        os_error('The downloaded file is not a supported archive.');
        return null;
    }

    echo os_gray('Extracting Firefox (' . $kind . ')...') . PHP_EOL;
    $code = 0;
    if ($kind === 'zip') {
        if (!os_have('unzip')) {
            @unlink($tmp);
            os_error('unzip is required to extract the Firefox archive.');
            return null;
        }
        passthru('unzip -q -o ' . escapeshellarg($tmp) . ' -d ' . escapeshellarg(os_apps_dir()), $code);
    } else {
        passthru('tar -xf ' . escapeshellarg($tmp) . ' -C ' . escapeshellarg(os_apps_dir()), $code);
    }
    @unlink($tmp);

    if ($code !== 0 || !is_file($binary)) {
        os_error('Firefox extraction failed.');
        return null;
    }
    @chmod($binary, 0755);
    os_write_policies($dest);
    os_ok('Firefox installed in ' . $dest);
    return $dest;
}

function os_ensure_php()
{
    $dest = os_apps_dir() . '/php';
    $binary = $dest . '/php';
    if (is_file($binary) && is_executable($binary)) return $dest;

    if (!os_confirm('Static PHP 8.3.0 was not found in ~/apps/php. Download it now (~8 MB)?', true)) {
        return null;
    }
    if (!os_have('curl') || !os_have('tar')) {
        os_error('curl and tar are required to download PHP.');
        return null;
    }

    os_mkdir(os_apps_dir());
    os_mkdir($dest);
    $tmp = rtrim(sys_get_temp_dir(), '/') . '/ownscript-php-' . getmypid() . '.tar.gz';

    echo os_gray('Downloading static PHP 8.3.0...') . PHP_EOL;
    $code = 0;
    passthru('curl -L --fail --retry 3 --progress-bar -o ' . escapeshellarg($tmp) . ' ' . escapeshellarg(OWNSCRIPT_PHP_URL), $code);
    if ($code !== 0) {
        @unlink($tmp);
        os_error('PHP download failed.');
        return null;
    }

    $kind = os_archive_kind($tmp);
    if ($kind === null) {
        @unlink($tmp);
        os_error('The downloaded PHP file is not a supported archive.');
        return null;
    }

    echo os_gray('Extracting PHP (' . $kind . ')...') . PHP_EOL;
    $code = 0;
    passthru('tar -xf ' . escapeshellarg($tmp) . ' -C ' . escapeshellarg($dest), $code);
    @unlink($tmp);

    if (!is_file($binary)) {
        $nested = glob($dest . '/*/php') ?: [];
        if ($nested) @rename($nested[0], $binary);
    }

    if ($code !== 0 || !is_file($binary)) {
        os_error('PHP extraction failed.');
        return null;
    }
    @chmod($binary, 0755);

    $version = trim((string) @shell_exec(escapeshellarg($binary) . ' -r ' . escapeshellarg('echo PHP_VERSION;') . ' 2>/dev/null'));
    if ($version === '') {
        os_error('The downloaded PHP binary is not executable.');
        return null;
    }
    os_ok('Static PHP ' . $version . ' installed in ' . $dest);
    return $dest;
}

function os_bundle_php($project)
{
    $source = os_ensure_php();
    if ($source === null) return null;

    $from = $source . '/php';
    $name = os_project_name($project);
    $target = rtrim($project, '/') . '/usr/share/' . $name . '/php';

    $same = is_file($target) && filesize($target) === filesize($from);
    if (!$same) {
        os_mkdir(dirname($target));
        @exec('cp -a ' . escapeshellarg($from) . ' ' . escapeshellarg($target));
        @chmod($target, 0755);
    }

    if (!is_file($target) || !is_executable($target)) return null;
    return $target;
}

function os_ensure_firefox_windows()
{
    $dest = os_apps_dir() . '/firefox-win64';
    $binary = $dest . '/firefox.exe';
    if (is_file($binary)) return $dest;

    if (!os_confirm('Windows Firefox (ESR) was not found in ~/apps/firefox-win64. Download it now?', true)) {
        return null;
    }
    if (!os_have('curl')) { os_error('curl is required to download Firefox.'); return null; }
    if (!os_have('7z') && !os_have('7za')) { os_error('7z is required to extract the Windows Firefox installer.'); return null; }
    $seven = os_have('7z') ? '7z' : '7za';

    os_mkdir(os_apps_dir());
    $verJson = trim((string) @shell_exec('curl -fsSL https://product-details.mozilla.org/1.0/firefox_versions.json 2>/dev/null'));
    $ver = '153.0esr';
    if ($verJson !== '' && preg_match('/"FIREFOX_ESR"\s*:\s*"([^"]+)"/', $verJson, $m)) $ver = $m[1];
    $url = 'https://archive.mozilla.org/pub/firefox/releases/' . $ver . '/win64/en-US/Firefox%20Setup%20' . $ver . '.exe';
    $tmp = rtrim(sys_get_temp_dir(), '/') . '/ownscript-firefox-win-' . getmypid() . '.exe';

    echo os_gray('Downloading Windows Firefox ESR ' . $ver . '...') . PHP_EOL;
    $code = 0;
    passthru('curl -L --fail --retry 3 --progress-bar -o ' . escapeshellarg($tmp) . ' ' . escapeshellarg($url), $code);
    if ($code !== 0 || !is_file($tmp)) { @unlink($tmp); os_error('Windows Firefox download failed.'); return null; }

    $extract = rtrim(sys_get_temp_dir(), '/') . '/ownscript-firefox-win-extract-' . getmypid();
    os_rrm($extract);
    os_mkdir($extract);
    echo os_gray('Extracting Windows Firefox...') . PHP_EOL;
    $code = 0;
    passthru(escapeshellarg($seven) . ' x -y ' . escapeshellarg($tmp) . ' -o' . escapeshellarg($extract) . ' >/dev/null', $code);
    @unlink($tmp);
    $src = $extract . '/core';
    if (!is_file($src . '/firefox.exe')) $src = $extract;
    if (!is_file($src . '/firefox.exe')) {
        // try to locate
        $found = trim((string) @shell_exec('find ' . escapeshellarg($extract) . ' -name firefox.exe -type f 2>/dev/null | head -1'));
        if ($found !== '') $src = dirname($found);
    }
    if (!is_file($src . '/firefox.exe')) {
        os_rrm($extract);
        os_error('Windows Firefox extraction failed (firefox.exe not found).');
        return null;
    }
    os_rrm($dest);
    os_mkdir(dirname($dest));
    @exec('cp -a ' . escapeshellarg($src) . ' ' . escapeshellarg($dest));
    os_rrm($extract);
    if (!is_file($binary)) { os_error('Windows Firefox install failed.'); return null; }
    os_write_policies($dest);
    os_ok('Windows Firefox installed in ' . $dest);
    return $dest;
}

function os_ensure_vcruntime_windows($phpDir)
{
    $dll = rtrim($phpDir, '/') . '/vcruntime140.dll';
    if (is_file($dll)) return true;
    if (!os_have('curl')) return false;
    $seven = os_have('7z') ? '7z' : (os_have('7za') ? '7za' : '');
    if ($seven === '') { os_warn('7z not found; cannot extract VC runtime DLLs automatically.'); return false; }
    $tmp = rtrim(sys_get_temp_dir(), '/') . '/ownscript-vc-' . getmypid();
    os_mkdir($tmp);
    $redist = $tmp . '/vc_redist.x64.exe';
    echo os_gray('Downloading Microsoft VC++ runtime (for Windows PHP)...') . PHP_EOL;
    $code = 0;
    passthru('curl -L --fail --retry 3 --progress-bar -o ' . escapeshellarg($redist) . ' https://aka.ms/vs/17/release/vc_redist.x64.exe', $code);
    if ($code !== 0 || !is_file($redist)) { os_rrm($tmp); return false; }
    // extract burn container then inner cab payloads
    @exec('cd ' . escapeshellarg($tmp) . ' && ' . escapeshellarg($seven) . ' x -y -t# ' . escapeshellarg($redist) . ' >/dev/null 2>&1');
    $cab = $tmp . '/4.cab';
    if (!is_file($cab)) { os_rrm($tmp); return false; }
    @exec('cd ' . escapeshellarg($tmp) . ' && ' . escapeshellarg($seven) . ' x -y ' . escapeshellarg($cab) . ' -oinner >/dev/null 2>&1');
    // a12 = vcRuntimeMinimum_amd64 cab, a13 = vcRuntimeAdditional_amd64 cab
    foreach (['inner/a12', 'inner/a13'] as $p) {
        $p = $tmp . '/' . $p;
        if (is_file($p)) @exec(escapeshellarg($seven) . ' x -y ' . escapeshellarg($p) . ' -o' . escapeshellarg($tmp . '/dlls') . ' >/dev/null 2>&1');
    }
    $map = [
        'vcruntime140.dll_amd64' => 'vcruntime140.dll',
        'vcruntime140_1.dll_amd64' => 'vcruntime140_1.dll',
        'vcruntime140_threads.dll_amd64' => 'vcruntime140_threads.dll',
        'msvcp140.dll_amd64' => 'msvcp140.dll',
        'msvcp140_1.dll_amd64' => 'msvcp140_1.dll',
        'msvcp140_2.dll_amd64' => 'msvcp140_2.dll',
        'msvcp140_atomic_wait.dll_amd64' => 'msvcp140_atomic_wait.dll',
        'msvcp140_codecvt_ids.dll_amd64' => 'msvcp140_codecvt_ids.dll',
        'concrt140.dll_amd64' => 'concrt140.dll',
    ];
    foreach ($map as $src => $dst) {
        $s = $tmp . '/dlls/' . $src;
        if (is_file($s)) @copy($s, rtrim($phpDir, '/') . '/' . $dst);
    }
    os_rrm($tmp);
    return is_file($dll);
}

function os_ensure_php_windows()
{
    $dest = os_apps_dir() . '/php-win64';
    $binary = $dest . '/php.exe';
    if (is_file($binary)) { os_ensure_vcruntime_windows($dest); return $dest; }

    os_info('Windows PHP not found locally. Downloading...');
    if (!os_have('curl')) { os_error('curl is required to download PHP.'); return null; }
    $url = 'https://windows.php.net/downloads/releases/archives/php-8.3.0-nts-Win32-vs16-x64.zip';
    os_mkdir($dest);
    $tmp = rtrim(sys_get_temp_dir(), '/') . '/ownscript-php-win-' . getmypid() . '.zip';
    echo os_gray('Downloading Windows PHP 8.3.0...') . PHP_EOL;
    $code = 0;
    passthru('curl -L --fail --retry 3 --progress-bar -o ' . escapeshellarg($tmp) . ' ' . escapeshellarg($url), $code);
    if ($code !== 0 || !is_file($tmp)) { @unlink($tmp); os_error('Windows PHP download failed.'); return null; }
    echo os_gray('Extracting Windows PHP...') . PHP_EOL;
    $code = 0;
    if (os_have('unzip')) {
        passthru('unzip -q -o ' . escapeshellarg($tmp) . ' -d ' . escapeshellarg($dest), $code);
    } else {
        $seven = os_have('7z') ? '7z' : (os_have('7za') ? '7za' : '');
        if ($seven !== '') {
            passthru(escapeshellarg($seven) . ' x -y ' . escapeshellarg($tmp) . ' -o' . escapeshellarg($dest) . ' >' . os_null(), $code);
        } elseif (DIRECTORY_SEPARATOR === '\\' && os_have('powershell')) {
            $ps = "Expand-Archive -LiteralPath '" . str_replace("'", "''", $tmp) . "' -DestinationPath '" . str_replace("'", "''", $dest) . "' -Force";
            passthru('powershell -NoProfile -Command ' . escapeshellarg($ps), $code);
        } else {
            @unlink($tmp); os_error('unzip or 7z required.'); return null;
        }
    }
    @unlink($tmp);
    if (!is_file($binary)) { os_error('Windows PHP extraction failed.'); return null; }
    os_ensure_vcruntime_windows($dest);
    os_ok('Windows PHP installed in ' . $dest);
    return $dest;
}

function os_bundle_firefox_windows($project)
{
    $src = os_ensure_firefox_windows();
    if ($src === null) return null;
    $dest = rtrim($project, '/') . '/firefox';
    if (DIRECTORY_SEPARATOR === '\\') {
        os_copy_dir($src, $dest);
    } else {
        os_mkdir($dest);
        @exec('cp -a ' . escapeshellarg($src) . '/. ' . escapeshellarg($dest . '/'));
    }
    os_write_policies($dest);
    return is_file($dest . '/firefox.exe') ? $dest : null;
}

function os_bundle_php_windows($project)
{
    $src = os_ensure_php_windows();
    if ($src === null) return null;
    $dest = rtrim($project, '/') . '/php';
    if (DIRECTORY_SEPARATOR === '\\') {
        os_copy_dir($src, $dest);
    } else {
        os_mkdir($dest);
        @exec('cp -a ' . escapeshellarg($src) . '/. ' . escapeshellarg($dest . '/'));
    }
    return is_file($dest . '/php.exe') ? $dest : null;
}

function os_manifest_write($dir, array $manifest)
{
    os_put(
        rtrim($dir, '/') . '/ownscript.json',
        json_encode($manifest, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) . "\n"
    );
}

function os_project_icon($project, array $manifest)
{
    $name = (string) ($manifest['name'] ?? basename($project));
    $icon = (string) ($manifest['icon'] ?? ($name . '.png'));
    $candidates = [];
    if ($icon !== '') {
        $candidates[] = $icon;
        $candidates[] = ltrim($icon, '/');
    }
    $candidates[] = $name . '.png';
    foreach ($candidates as $c) {
        $p = $c;
        if ($p !== '' && $p[0] !== '/') $p = rtrim($project, '/') . '/' . $c;
        if (is_file($p)) return $p;
    }
    return rtrim($project, '/') . '/' . $name . '.png';
}

function os_appimage_runtime()
{
    $file = os_apps_dir() . '/bin/runtime-x86_64';
    if (is_file($file) && filesize($file) > 100000) return $file;
    if (!os_have('curl')) return null;

    os_mkdir(dirname($file));
    $tmp = $file . '.tmp.' . getmypid();
    $url = 'https://github.com/AppImage/type2-runtime/releases/download/continuous/runtime-x86_64';
    echo os_gray('Downloading AppImage runtime...') . PHP_EOL;
    $code = 0;
    passthru('curl -L --fail --progress-bar -o ' . escapeshellarg($tmp) . ' ' . escapeshellarg($url), $code);
    if ($code !== 0 || !is_file($tmp) || filesize($tmp) < 100000) {
        @unlink($tmp);
        return null;
    }
    @chmod($tmp, 0755);
    @rename($tmp, $file);
    return $file;
}

function os_appimagetool_works($path)
{
    if (!is_string($path) || $path === '' || !is_file($path) || !is_executable($path)) return false;
    $out = [];
    $code = 0;
    @exec(escapeshellarg($path) . ' --version 2>&1', $out, $code);
    $text = strtolower(implode("\n", $out));
    if (strpos($text, 'appimagetool') !== false) return true;
    // Some builds return usage on --help; accept that too.
    $out = [];
    $code = 0;
    @exec(escapeshellarg($path) . ' --help 2>&1', $out, $code);
    $text = strtolower(implode("\n", $out));
    return strpos($text, 'appimagetool') !== false && strpos($text, 'runtime-file') !== false;
}

function os_ensure_appimagetool()
{
    $local = os_apps_dir() . '/bin/appimagetool';
    if (os_appimagetool_works($local)) return $local;

    $system = trim((string) @shell_exec('command -v appimagetool 2>/dev/null'));
    if ($system !== '' && os_appimagetool_works($system)) return $system;

    if (!os_confirm('appimagetool was not found (or is not usable). Install it with curl into ~/apps/bin?', true)) {
        return null;
    }
    if (!os_have('curl')) {
        os_error('curl was not found.');
        return null;
    }

    os_mkdir(dirname($local));
    $urls = [
        'https://github.com/AppImage/appimagetool/releases/download/continuous/appimagetool-x86_64.AppImage',
        'https://github.com/AppImage/AppImageKit/releases/download/continuous/appimagetool-x86_64.AppImage',
    ];
    foreach ($urls as $url) {
        echo os_gray('Downloading appimagetool...') . PHP_EOL;
        $code = 0;
        passthru('curl -L --fail --progress-bar -o ' . escapeshellarg($local) . ' ' . escapeshellarg($url), $code);
        if ($code === 0 && is_file($local) && filesize($local) > 100000) {
            @chmod($local, 0755);
            if (os_appimagetool_works($local)) {
                os_ok('appimagetool installed in ' . $local);
                return $local;
            }
        }
        @unlink($local);
    }
    os_error('Could not install a working appimagetool.');
    return null;
}

function os_ensure_nfpm()
{
    $local = os_apps_dir() . '/bin/nfpm';
    if (is_file($local) && is_executable($local)) return $local;
    $system = trim((string) @shell_exec('command -v nfpm 2>/dev/null'));
    if ($system !== '') return $system;
    if (!os_have('curl') || !os_have('tar')) {
        os_error('curl and tar are required to install nFPM.');
        return null;
    }
    if (!os_confirm('nFPM was not found. Install it with curl into ~/apps/bin?', true)) return null;
    os_mkdir(dirname($local));
    $arch = php_uname('m') === 'aarch64' ? 'arm64' : 'x86_64';
    $api = @shell_exec("curl -sL --max-time 20 https://api.github.com/repos/goreleaser/nfpm/releases/latest 2>/dev/null");
    $url = null;
    if (is_string($api) && preg_match('#https://github\.com/goreleaser/nfpm/releases/download/[^\"\\s]+Linux_' . preg_quote($arch, '#') . '\\.tar\\.gz#', $api, $m)) {
        $url = $m[0];
    }
    if ($url === null) { os_error('Could not resolve nFPM download URL.'); return null; }
    $tmp = rtrim(sys_get_temp_dir(), '/') . '/ownscript-nfpm-' . getmypid() . '.tar.gz';
    $code = 0;
    passthru('curl -L --fail --progress-bar -o ' . escapeshellarg($tmp) . ' ' . escapeshellarg($url), $code);
    if ($code !== 0) { @unlink($tmp); os_error('Could not download nFPM.'); return null; }
    @exec('tar -xzf ' . escapeshellarg($tmp) . ' -C ' . escapeshellarg(dirname($local)) . ' nfpm 2>/dev/null', $out, $code);
    @unlink($tmp);
    if (is_file($local)) { @chmod($local, 0755); os_ok('nFPM installed in ' . $local); return $local; }
    os_error('Could not install nFPM.');
    return null;
}

function os_ensure_makensis()
{
    $system = trim((string) @shell_exec('command -v makensis 2>/dev/null'));
    if ($system !== '') return $system;
    $local = os_apps_dir() . '/bin/makensis';
    if (is_file($local) && is_executable($local)) return $local;

    if (!os_have('curl') || !os_have('ar') || !os_have('tar')) {
        os_error('NSIS (makensis) was not found. Install it (Fedora: sudo dnf install nsis) or ensure curl+ar+tar are available for automatic install.');
        return null;
    }
    if (!os_confirm('NSIS (makensis) was not found. Download a portable copy into ~/apps via curl?', true)) {
        return null;
    }

    $base = os_apps_dir() . '/nsis';
    os_rrm($base);
    os_mkdir($base);
    os_mkdir(os_apps_dir() . '/bin');

    $version = '3.11-1';
    $debMain = 'http://ftp.debian.org/debian/pool/main/n/nsis/nsis_' . $version . '_amd64.deb';
    $debCommon = 'http://ftp.debian.org/debian/pool/main/n/nsis/nsis-common_' . $version . '_all.deb';
    $tmp = rtrim(sys_get_temp_dir(), '/') . '/ownscript-nsis-' . getmypid();
    os_mkdir($tmp);

    foreach (['nsis' => $debMain, 'nsis-common' => $debCommon] as $label => $url) {
        $deb = $tmp . '/' . $label . '.deb';
        echo os_gray('Downloading ' . $label . ' (' . $version . ')...') . PHP_EOL;
        $code = 0;
        passthru('curl -L --fail --retry 3 --progress-bar -o ' . escapeshellarg($deb) . ' ' . escapeshellarg($url), $code);
        if ($code !== 0 || !is_file($deb)) {
            @exec('rm -rf -- ' . escapeshellarg($tmp) . ' ' . escapeshellarg($base));
            os_error('Failed to download ' . $label . '.');
            return null;
        }
        $code = 0;
        // extract data.tar.* from deb
        $cmd = 'cd ' . escapeshellarg($tmp) . ' && ar p ' . escapeshellarg($deb) . ' data.tar.xz | tar -xJ -C ' . escapeshellarg($base)
            . ' 2>/dev/null || ar p ' . escapeshellarg($deb) . ' data.tar.gz | tar -xz -C ' . escapeshellarg($base) . ' 2>/dev/null';
        @exec($cmd, $out, $code);
    }
    os_rrm($tmp);

    $real = $base . '/usr/bin/makensis';
    $nsisdir = $base . '/usr/share/nsis';
    if (!is_file($real)) { os_error('makensis binary not found after extraction.'); return null; }
    @chmod($real, 0755);

    $wrapper = "#!/bin/sh\nexport NSISDIR=" . escapeshellarg($nsisdir) . "\nexec " . escapeshellarg($real) . " \"$@\"\n";
    os_put($local, $wrapper, 0755);

    // quick sanity check
    $out = [];
    @exec(escapeshellarg($local) . ' -VERSION 2>&1', $out, $code);
    $ver = trim(implode("\n", $out));
    if ($code !== 0 || $ver === '') {
        os_error('makensis was downloaded but could not run on this system. Install NSIS via your package manager (Fedora: sudo dnf install nsis).');
        return null;
    }
    os_ok('NSIS makensis ' . $ver . ' installed in ' . $local);
    return $local;
}

function os_build_target_label($target)
{
    $labels = [
        'linux-x86_64-appimage' => 'Linux AppImage (.AppImage)',
        'linux-x86_64-deb' => 'Linux package (.deb, via nFPM)',
        'linux-x86_64-rpm' => 'Linux package (.rpm, via nFPM)',
        'linux-x86_64-tar.gz' => 'Linux archive (.tar.gz)',
        'windows-x86_64-setup' => 'Windows installer (.exe, via NSIS)',
        'windows-x86_64-zip' => 'Windows portable (.zip)',
    ];
    return $labels[$target] ?? $target;
}

function os_ensure_windows_launcher($project)
{
    $name = os_project_name($project);
    $dest = rtrim($project, '/') . '/' . $name . '.exe';
    $cached = os_apps_dir() . '/bin/ownscript-webview2-launcher.exe';
    $url = 'https://raw.githubusercontent.com/Peedr0u/PHP-STATIC-FOR-OWNSCRIPT-FRAMEWORK/main/ownscript-webview2-launcher.exe';
    if (!is_file($cached)) {
        os_info('Downloading Windows launcher (WebView2 host)...');
        @mkdir(dirname($cached), 0775, true);
        $code = 0;
        passthru('curl -L --fail --retry 3 --progress-bar -o ' . escapeshellarg($cached) . ' ' . escapeshellarg($url), $code);
        if ($code !== 0 || !is_file($cached)) {
            @unlink($cached);
            $cached = os_apps_dir() . '/bin/ownscript-win-launcher.exe'; // fallback
        } else {
            @chmod($cached, 0755);
        }
    }
    if (is_file($cached)) {
        @copy($cached, $dest);
        @chmod($dest, 0755);
        os_ok('Windows launcher exe added: ' . basename($dest));
        return $dest;
    }
    os_warn('Windows launcher exe not found (will use .cmd/.ps1 fallback).');
    return null;
}

function os_ensure_windows_icon($project)
{
    $name = os_project_name($project);
    $manifest = os_manifest_normalize(os_manifest($project) ?: []);
    $png = os_project_icon($project, $manifest);
    $ico = rtrim($project, '/') . '/' . $name . '.ico';
    if (is_file($ico)) return $ico;
    if (!is_file($png)) return null;
    // Try ImageMagick
    if (os_have('magick') || os_have('convert')) {
        $cmd = os_have('magick') ? 'magick' : 'convert';
        $code = 0;
        @exec(escapeshellarg($cmd) . ' ' . escapeshellarg($png) . ' -define icon:auto-resize=256,128,64,48,32,16 ' . escapeshellarg($ico) . ' 2>/dev/null', $o, $code);
        if ($code === 0 && is_file($ico)) return $ico;
    }
    // Fallback: wrap PNG as ICO (supported on modern Windows)
    $pngData = @file_get_contents($png);
    if ($pngData === false || strlen($pngData) < 8) return null;
    $header = pack('vvv', 0, 1, 1);
    $entry = pack('CCCCvvVV', 0, 0, 0, 0, 1, 32, strlen($pngData), 6 + 16);
    os_put($ico, $header . $entry . $pngData);
    return is_file($ico) ? $ico : null;
}

function os_ensure_go_winres()
{
    $local = os_apps_dir() . '/bin/go-winres';
    $win = os_apps_dir() . '/bin/go-winres.exe';
    if (PHP_OS_FAMILY === 'Windows') {
        if (is_file($win)) return $win;
    } else {
        if (is_file($local) && is_executable($local)) return $local;
    }

    if (!os_confirm('go-winres was not found. Download it via curl into ~/apps/bin?', true)) return null;
    if (!os_have('curl')) { os_error('curl is required to download go-winres.'); return null; }

    os_mkdir(os_apps_dir() . '/bin');
    $url = (PHP_OS_FAMILY === 'Windows')
        ? 'https://raw.githubusercontent.com/Peedr0u/PHP-STATIC-FOR-OWNSCRIPT-FRAMEWORK/main/go-winres-windows-amd64.exe'
        : 'https://raw.githubusercontent.com/Peedr0u/PHP-STATIC-FOR-OWNSCRIPT-FRAMEWORK/main/go-winres-linux-amd64';
    $dest = (PHP_OS_FAMILY === 'Windows') ? $win : $local;

    echo os_gray('Downloading go-winres...') . PHP_EOL;
    $code = 0;
    passthru('curl -L --fail --retry 3 --progress-bar -o ' . escapeshellarg($dest) . ' ' . escapeshellarg($url), $code);
    if ($code !== 0 || !is_file($dest) || filesize($dest) < 100000) {
        @unlink($dest);
        os_error('go-winres download failed.');
        return null;
    }
    @chmod($dest, 0755);
    os_ok('go-winres installed in ' . $dest);
    return $dest;
}

function os_apply_go_winres($exePath, $project)
{
    if (!is_file($exePath)) return false;
    $winres = os_ensure_go_winres();
    if ($winres === null) return false;

    $manifest = os_manifest_normalize(os_manifest($project) ?: []);
    $name = (string) ($manifest['displayName'] ?? $manifest['name'] ?? os_project_name($project));
    $nameId = (string) ($manifest['name'] ?? os_project_name($project));
    $version = (string) ($manifest['version'] ?? '0.1.0');
    $ver4 = preg_match('/^\d+\.\d+\.\d+$/', $version) ? ($version . '.0') : (preg_match('/^\d+\.\d+\.\d+\.\d+$/', $version) ? $version : '0.0.0.0');
    $desc = (string) ($manifest['description'] ?? ($name . ' desktop app'));
    $png = os_project_icon($project, $manifest);
    $ico = rtrim($project, '/') . '/' . $nameId . '.ico';
    if (!is_file($ico)) {
        $alt = rtrim($project, '/') . '/' . basename($project) . '.ico';
        if (is_file($alt)) $ico = $alt;
    }

    $work = rtrim($project, '/') . '/build/winres';
    os_mkdir($work);
    $iconFiles = [];
    // go-winres accepts png; prefer png for quality, also include ico if present
    if (is_file($png)) { @copy($png, $work . '/icon.png'); $iconFiles[] = 'icon.png'; }
    if (is_file($ico)) { @copy($ico, $work . '/icon.ico'); /* keep as extra source if needed */ }
    if (empty($iconFiles) && is_file($ico)) { @copy($ico, $work . '/icon.ico'); $iconFiles[] = 'icon.ico'; }

    $cfg = [
        'RT_GROUP_ICON' => [
            'APP' => [
                '0000' => !empty($iconFiles) ? $iconFiles : []
            ]
        ],
        'RT_MANIFEST' => [
            '#1' => [
                '0409' => [
                    'identity' => ['name' => $nameId, 'version' => $ver4],
                    'description' => $desc,
                    'minimum-os' => 'win7',
                    'execution-level' => 'as invoker',
                    'ui-access' => false,
                    'auto-elevate' => false,
                    'dpi-awareness' => 'system',
                    'disable-theming' => false,
                    'disable-window-filtering' => false,
                    'high-resolution-scrolling-aware' => false,
                    'ultra-high-resolution-scrolling-aware' => false,
                    'long-path-aware' => false,
                    'printer-driver-isolation' => false,
                    'gdi-scaling' => false,
                    'segment-heap' => false,
                    'use-common-controls-v6' => false
                ]
            ]
        ],
        'RT_VERSION' => [
            '#1' => [
                '0000' => [
                    'fixed' => [ 'file_version' => $ver4, 'product_version' => $ver4 ],
                    'info' => [
                        '0409' => [
                            'Comments' => '',
                            'CompanyName' => (string) (($manifest['author']['name'] ?? 'Pedro Henriques Soares da Silva')),
                            'FileDescription' => $name,
                            'FileVersion' => $version,
                            'InternalName' => $nameId,
                            'LegalCopyright' => (string) (($manifest['author']['name'] ?? 'Pedro Henriques Soares da Silva')),
                            'LegalTrademarks' => '',
                            'OriginalFilename' => $nameId . '.exe',
                            'PrivateBuild' => '',
                            'ProductName' => $name,
                            'ProductVersion' => $version,
                            'SpecialBuild' => ''
                        ]
                    ]
                ]
            ]
        ]
    ];
    $json = $work . '/winres.json';
    os_put($json, json_encode($cfg, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) . "\n");

    $cmd = escapeshellarg($winres) . ' patch --in ' . escapeshellarg($json) . ' --no-backup --authenticode remove --product-version ' . escapeshellarg($ver4) . ' --file-version ' . escapeshellarg($ver4) . ' ' . escapeshellarg($exePath);
    $code = 0;
    @exec($cmd . ' 2>&1', $out, $code);
    if ($code !== 0) {
        os_warn('go-winres patch failed for ' . basename($exePath) . '.');
        if (!empty($out)) os_warn(implode(' | ', array_slice($out, 0, 3)));
        return false;
    }
    os_ok('Applied go-winres (icon/name/version) to ' . basename($exePath));
    return true;
}

function os_ensure_webview2_loader($project)
{
    $dest = rtrim($project, '/') . '/WebView2Loader.dll';
    if (is_file($dest) && filesize($dest) > 10000) return $dest;
    if (is_file($dest)) @unlink($dest); // broken/empty
    $cached = os_apps_dir() . '/bin/WebView2Loader.dll';
    if (is_file($cached) && filesize($cached) > 10000) {
        @copy($cached, $dest);
        os_ok('WebView2Loader.dll added.');
        return $dest;
    }
    // Try direct download from OwnScript repo (simple/reliable)
    $directUrl = 'https://raw.githubusercontent.com/Peedr0u/PHP-STATIC-FOR-OWNSCRIPT-FRAMEWORK/main/WebView2Loader.dll';
    $code = 0;
    @exec('curl -L --fail --retry 3 -sS -o ' . escapeshellarg($dest) . ' ' . escapeshellarg($directUrl) . ' 2>' . os_null(), $o, $code);
    if ($code !== 0 || !is_file($dest) || filesize($dest) < 10000) {
        @unlink($dest);
        // Try to download from NuGet package
        $tmp = rtrim(sys_get_temp_dir(), '/\\') . DIRECTORY_SEPARATOR . 'ownscript-webview2loader-' . getmypid();
        @mkdir($tmp, 0775, true);
        $nupkg = $tmp . '/wv2.nupkg';
        $url = 'https://www.nuget.org/api/v2/package/Microsoft.Web.WebView2/1.0.2903.40';
        $code = 0;
        @exec('curl -L --fail --retry 3 -sS -o ' . escapeshellarg($nupkg) . ' ' . escapeshellarg($url) . ' 2>' . os_null(), $o, $code);
        if ($code === 0 && is_file($nupkg)) {
            // Try unzip (Linux/macOS/tools)
            @exec('unzip -p ' . escapeshellarg($nupkg) . ' build/native/x64/WebView2Loader.dll > ' . escapeshellarg($dest) . ' 2>' . os_null(), $o2, $code2);
            // Fallback: PowerShell/.NET (Windows)
            if (!is_file($dest) || filesize($dest) < 10000) {
                @unlink($dest);
                $ps = '$zip=[System.IO.Compression.ZipFile]::OpenRead(' . "'" . str_replace("'", "''", $nupkg) . "'" . ');'
                    . '$e=$zip.Entries|?{$_.FullName -eq "build/native/x64/WebView2Loader.dll"}|Select-Object -First 1;'
                    . 'if($e){[System.IO.Compression.ZipFileExtensions]::ExtractToFile($e,' . "'" . str_replace("'", "''", $dest) . "'" . ',$true)};$zip.Dispose()';
                $cmd = 'powershell -NoProfile -Command "Add-Type -AssemblyName System.IO.Compression.FileSystem; ' . $ps . '"';
                @exec($cmd . ' 2>' . os_null(), $o3, $code3);
            }
            // Fallback: php ZipArchive
            if ((!is_file($dest) || filesize($dest) < 10000) && class_exists('ZipArchive')) {
                @unlink($dest);
                $zip = new ZipArchive();
                if ($zip->open($nupkg) === true) {
                    $data = $zip->getFromName('build/native/x64/WebView2Loader.dll');
                    $zip->close();
                    if (is_string($data) && strlen($data) > 10000) @file_put_contents($dest, $data);
                }
            }
        }
        os_rrm($tmp);
    }
    if (is_file($dest) && filesize($dest) > 10000) {
        @mkdir(dirname($cached), 0775, true);
        @copy($dest, $cached);
        os_ok('WebView2Loader.dll downloaded.');
        return $dest;
    }
    @unlink($dest);
    os_warn('WebView2Loader.dll not found (WebView2 host may fail if runtime loader is missing).');
    return null;
}

function os_build_ensure_windows_tools($project)
{
    $manifest = os_manifest_normalize(os_manifest($project) ?: []);
    $modality = (string) ($manifest['modality'] ?? 'server');

    os_ensure_windows_launcher($project);
    os_ensure_windows_icon($project);
    $name = os_project_name($project);
    $exe = rtrim($project, '/') . '/' . $name . '.exe';
    if (is_file($exe)) {
        os_apply_go_winres($exe, $project);
    }

    // Windows uses WebView2 host (no bundled Firefox).
    os_ensure_webview2_loader($project);

    $needsPhp = $modality !== 'static' || is_file($project . '/usr/share/' . os_project_name($project) . '/app/index.php');
    $php = $project . '/php/php.exe';
    if ($needsPhp && !is_file($php)) {
        os_bundle_php_windows($project);
        $php = $project . '/php/php.exe';
    }
    if ($needsPhp && !is_file($php)) {
        os_warn('Windows PHP not found at ./php/php.exe (server/app package will not be functional).');
    }
}

function os_build_windows_zip($project, $name, $version)
{
    $dist = $project . '/dist';
    os_mkdir($dist);
    $out = $dist . '/' . $name . '-' . $version . '-windows-x86_64.zip';
    @unlink($out);
    $build = $project . '/build/windows';
    os_rrm($build);
    os_mkdir($build . '/' . $name);
    $stage = $build . '/' . $name;
    foreach ([$name . '.exe', $name . '.cmd', 'launcher.ps1', $name . '.desktop', $name . '.png', $name . '.ico', 'ownscript.json', 'README.md', 'WebView2Loader.dll'] as $f) {
        if (file_exists($project . '/' . $f)) @exec('cp -a ' . escapeshellarg($project . '/' . $f) . ' ' . escapeshellarg($stage . '/'));
    }
    $manifest = os_manifest_normalize(os_manifest($project) ?: []);
    $iconFile = os_project_icon($project, $manifest);
    if (is_file($iconFile)) @exec('cp -a ' . escapeshellarg($iconFile) . ' ' . escapeshellarg($stage . '/' . $name . '.png'));
    foreach (['usr', 'php'] as $d) {
        if (is_dir($project . '/' . $d)) @exec('cp -a ' . escapeshellarg($project . '/' . $d) . ' ' . escapeshellarg($stage . '/'));
    }
    os_write_licenses($stage, is_dir($stage . '/firefox') ? $stage . '/firefox' : '', is_file($stage . '/php/php.exe') ? $stage . '/php/php.exe' : (is_file($stage . '/php/php') ? $stage . '/php/php' : null));
    if (!os_have('zip')) { os_error('zip command not found.'); return null; }
    $cmd = 'cd ' . escapeshellarg($build) . ' && zip -qr ' . escapeshellarg($out) . ' ' . escapeshellarg($name);
    $code = 0; passthru($cmd, $code);
    if ($code !== 0 || !is_file($out)) { os_error('zip build failed.'); return null; }
    return $out;
}

function os_build_windows_nsis($project, $name, $version)
{
    $makensis = os_ensure_makensis();
    if ($makensis === null) return null;
    $dist = $project . '/dist';
    os_mkdir($dist);
    $outFile = $name . '-' . $version . '-windows-x86_64-setup.exe';
    $out = $dist . '/' . $outFile;
    @unlink($out);
    $stage = $project . '/build/windows-nsis/' . $name;
    os_rrm($project . '/build/windows-nsis');
    os_mkdir($stage);
    foreach ([$name . '.exe', $name . '.cmd', 'launcher.ps1', $name . '.desktop', $name . '.png', $name . '.ico', 'ownscript.json', 'README.md', 'WebView2Loader.dll'] as $f) {
        if (file_exists($project . '/' . $f)) @exec('cp -a ' . escapeshellarg($project . '/' . $f) . ' ' . escapeshellarg($stage . '/'));
    }
    $manifest = os_manifest_normalize(os_manifest($project) ?: []);
    $iconFile = os_project_icon($project, $manifest);
    if (is_file($iconFile)) @exec('cp -a ' . escapeshellarg($iconFile) . ' ' . escapeshellarg($stage . '/' . $name . '.png'));
    foreach (['usr', 'php'] as $d) {
        if (is_dir($project . '/' . $d)) @exec('cp -a ' . escapeshellarg($project . '/' . $d) . ' ' . escapeshellarg($stage . '/'));
    }
    os_write_licenses($stage, is_dir($stage . '/firefox') ? $stage . '/firefox' : '', is_file($stage . '/php/php.exe') ? $stage . '/php/php.exe' : (is_file($stage . '/php/php') ? $stage . '/php/php' : null));
    $icon = $project . '/' . $name . '.png'; // NSIS can use ico; png fallback is limited
    $nsi = $project . '/build/windows-nsis/installer.nsi';
    $iconIco = $stage . '/' . $name . '.ico';
    $iconLine = is_file($iconIco) ? ('Icon "' . str_replace('\\', '/', $iconIco) . "\"\nUninstallIcon \"" . str_replace('\\', '/', $iconIco) . "\"\n") : '';
    $shortcutIcon = is_file($iconIco) ? (' "$INSTDIR\\' . $name . '.ico" 0') : '';
    $script = "!define APPNAME \"" . $name . "\"\n"
        . "!define APPVERSION \"" . $version . "\"\n"
        . "!define OUTFILE \"" . str_replace('\\', '/', $out) . "\"\n"
        . "Name \"\${APPNAME}\"\n"
        . "OutFile \"\${OUTFILE}\"\n"
        . "InstallDir \"\$LOCALAPPDATA\\\${APPNAME}\"\n"
        . "RequestExecutionLevel user\n"
        . $iconLine
        . "Page directory\n"
        . "Page instfiles\n"
        . "Section \"Install\"\n"
        . "  SetOutPath \"\$INSTDIR\"\n"
        . "  File /r \"" . str_replace('\\', '/', $stage) . "\\*\"\n"
        . "  CreateShortCut \"\$DESKTOP\\\${APPNAME}.lnk\" \"\$INSTDIR\\" . $name . ".exe\" \"\"" . $shortcutIcon . "\n"
        . "  CreateDirectory \"\$SMPROGRAMS\\\${APPNAME}\"\n"
        . "  CreateShortCut \"\$SMPROGRAMS\\\${APPNAME}\\\${APPNAME}.lnk\" \"\$INSTDIR\\" . $name . ".exe\" \"\"" . $shortcutIcon . "\n"
        . "  WriteUninstaller \"\$INSTDIR\\uninstall.exe\"\n"
        . "SectionEnd\n"
        . "Section \"Uninstall\"\n"
        . "  Delete \"\$DESKTOP\\\${APPNAME}.lnk\"\n"
        . "  RMDir /r \"\$SMPROGRAMS\\\${APPNAME}\"\n"
        . "  RMDir /r \"\$INSTDIR\"\n"
        . "SectionEnd\n";
os_put($nsi, $script);
    $code = 0;
    passthru(escapeshellarg($makensis) . ' ' . escapeshellarg($nsi), $code);
    if ($code !== 0 || !is_file($out)) { os_error('NSIS build failed.'); return null; }
    return $out;
}

function os_build_nfpm($project, $name, $version, $format)
{
    $nfpm = os_ensure_nfpm();
    if ($nfpm === null) return null;
    $manifest = os_manifest_normalize(os_manifest($project) ?: []);
    $modality = $manifest['modality'] ?? 'server';
    $port = (int) ($manifest['server']['port'] ?? 8283);

    $dist = $project . '/dist';
    os_mkdir($dist);
    $arch = 'amd64';
    $ext = $format === 'tar.gz' ? 'tar.gz' : $format;
    $out = $dist . '/' . $name . '-' . $version . '-linux-x86_64.' . $ext;
    @unlink($out);
    $stage = $project . '/build/nfpm';
    os_rrm($stage);
    $root = $stage . '/root/opt/' . $name;
    os_mkdir($root);
    os_mkdir($stage . '/root/usr/share/applications');

    // Base project content
    foreach (['AppRun', $name . '.desktop', $name . '.png', 'ownscript.json', 'README.md'] as $f) {
        if (file_exists($project . '/' . $f)) @exec('cp -a ' . escapeshellarg($project . '/' . $f) . ' ' . escapeshellarg($root . '/'));
    }
    $iconFile = os_project_icon($project, $manifest);
    if (is_file($iconFile)) @exec('cp -a ' . escapeshellarg($iconFile) . ' ' . escapeshellarg($root . '/' . $name . '.png'));
    if (is_dir($project . '/usr')) @exec('cp -a ' . escapeshellarg($project . '/usr') . ' ' . escapeshellarg($root . '/'));

    // Refresh launcher/desktop
    os_put($root . '/AppRun', os_render(os_tpl_apprun(), [
        'NAME' => $name, 'PORT' => $port, 'MODALITY' => $modality,
        'TOKEN_PARAM' => $manifest['server']['tokenParam'] ?? OWNSCRIPT_TOKEN_PARAM,
        'TOKEN_VALUE' => $manifest['server']['token'] ?? OWNSCRIPT_TOKEN_VALUE,
    ]), 0755);
    os_put($root . '/' . $name . '.desktop', os_tpl_desktop($name, $version));

    // Bundle compatible window tools
    $bundle = os_tool_bundle_dir();
    if ($bundle !== null) {
        foreach (['bin', 'lib'] as $folder) {
            $source = $bundle . '/usr/' . $folder;
            if (is_dir($source)) { os_mkdir($root . '/usr/' . $folder); @exec('cp -a ' . escapeshellarg($source) . '/. ' . escapeshellarg($root . '/usr/' . $folder . '/')); }
        }
    }

    // Bundle Firefox
    $firefox = os_ensure_firefox();
    if ($firefox === null) { os_error('Firefox is required for a functional Linux package.'); return null; }
    $firefoxDest = $root . '/usr/share/' . $name . '/bin/firefox';
    os_mkdir($firefoxDest);
    @exec('cp -a ' . escapeshellarg($firefox) . '/. ' . escapeshellarg($firefoxDest . '/'));
    os_write_policies($firefoxDest);
    @chmod($firefoxDest . '/firefox', 0755);

    // Bundle PHP for server/app or static+custom (window controls API)
    $php = null;
    $needsPhp = $modality !== 'static' || is_file($root . '/usr/share/' . $name . '/app/index.php');
    if ($needsPhp) {
        $php = os_ensure_php();
        $phpSrc = $php ? ($php . '/php') : null;
        if ($phpSrc && is_file($phpSrc)) {
            $phpDest = $root . '/usr/share/' . $name . '/php';
            os_mkdir(dirname($phpDest));
            @exec('cp -a ' . escapeshellarg($phpSrc) . ' ' . escapeshellarg($phpDest));
            @chmod($phpDest, 0755);
            $php = $phpDest;
        } else {
            os_error('Static PHP is required for a functional package.'); return null;
        }
    }

    @unlink($root . '/usr/share/' . $name . '/app/.token');

    $desktopSystem = "[Desktop Entry]\n"
        . "Type=Application\n"
        . "Name=" . $name . "\n"
        . "GenericName=OwnScript application\n"
        . "Comment=Created with OwnScript\n"
        . "Exec=/opt/" . $name . "/AppRun\n"
        . "TryExec=/opt/" . $name . "/AppRun\n"
        . "Icon=/opt/" . $name . "/" . $name . ".png\n"
        . "Terminal=false\n"
        . "StartupNotify=false\n"
        . "StartupWMClass=" . $name . "\n"
        . "Categories=Utility;Development;\n"
        . "X-AppImage-Version=" . $version . "\n";
    os_put($stage . '/root/usr/share/applications/' . $name . '.desktop', $desktopSystem);
    os_write_licenses($root, $firefoxDest, $php);

    $config = "name: " . $name . "\n"
        . "arch: " . $arch . "\n"
        . "platform: linux\n"
        . "version: " . $version . "\n"
        . "section: utils\n"
        . "maintainer: " . OWNSCRIPT_DISTRIBUTOR_NAME . "\n"
        . "description: " . $name . " desktop app packaged by OwnScript\n"
        . "license: MIT\n"
        . "contents:\n"
        . "  - src: " . str_replace('\\', '/', $root) . "\n"
        . "    dst: /opt/" . $name . "\n"
        . "  - src: " . str_replace('\\', '/', $stage . '/root/usr/share/applications/' . $name . '.desktop') . "\n"
        . "    dst: /usr/share/applications/" . $name . ".desktop\n";
    $cfg = $stage . '/nfpm.yaml';
    os_put($cfg, $config);
    $code = 0;
    passthru(escapeshellarg($nfpm) . ' package -f ' . escapeshellarg($cfg) . ' -p ' . escapeshellarg($format) . ' -t ' . escapeshellarg($out), $code);
    if ($code !== 0 || !is_file($out)) { os_error('nFPM build failed for ' . $format . '.'); return null; }
    return $out;
}

function os_build()
{
    echo PHP_EOL . os_cyan('BUILD') . PHP_EOL;
    $optProject = os_opt('project', os_opt('dir', os_opt('path', null)));
    if (is_string($optProject) && $optProject !== '') {
        $project = realpath($optProject) ?: $optProject;
        if (!is_dir($project)) { os_error('Project not found: ' . $optProject); return; }
    } else {
        $cwd = getcwd() ?: os_home();
        if (os_cli_mode() && is_file($cwd . '/ownscript.json')) {
            $project = $cwd;
        } else {
            $project = os_resolve_project('Select the project folder to build');
        }
    }
    if ($project === null) {
        os_warn('Cancelled.');
        return;
    }
    $manifest = os_manifest($project);
    if ($manifest === null) {
        os_error('ownscript.json not found in ' . $project);
        return;
    }
    if (($manifest['modality'] ?? (is_file(os_app_dir($project) . '/index.php') ? 'server' : 'static')) === 'server') {
        if (os_sync_url_token($project) === null) return;
        $manifest = os_manifest($project);
    }

    $manifest = os_manifest_normalize($manifest);
    $name = $manifest['name'] ?? basename($project);
    $version = (string) ($manifest['version'] ?? '0.1.0');

    // Always clean previous build artifacts to avoid RAM/disk bloat
    $buildDir = rtrim($project, '/\\') . DIRECTORY_SEPARATOR . 'build';
    $distDir = rtrim($project, '/\\') . DIRECTORY_SEPARATOR . 'dist';
    os_info('Cleaning previous build folders...');
    os_rrm($buildDir);
    os_rrm($distDir);
    os_ok('Build folders cleaned.');
    $optVersion = os_opt('version', null);
    if ($optVersion !== null) {
        $version = trim((string) $optVersion);
    } elseif (os_cli_mode()) {
        $version = trim((string) ($manifest['version'] ?? $version));
        echo os_gray('Version: ' . $version) . PHP_EOL;
    } else {
        $version = trim((string) os_read('Version', $version));
    }
    if ($version === '' || !preg_match('/^[A-Za-z0-9][A-Za-z0-9._+\\-]*$/', $version)) {
        os_error('Invalid version. Use letters, numbers, dot, underscore, + or hyphen.');
        return;
    }
    if ($version !== (string) ($manifest['version'] ?? '')) {
        $manifest['version'] = $version;
        os_manifest_write($project, $manifest);
        os_ok('Version updated in ownscript.json: ' . $version);
    }

    $targets = $manifest['targets'] ?? [];
    if (!is_array($targets) || empty($targets)) $targets = [($manifest['platform'] ?? 'linux') === 'windows' ? 'windows-x86_64-setup' : 'linux-x86_64-appimage'];
    $target = $targets[0];
    $optTarget = os_opt('target', null);
    if (is_string($optTarget) && $optTarget !== '') {
        $map = [
            'appimage' => 'linux-x86_64-appimage',
            'deb' => 'linux-x86_64-deb',
            'rpm' => 'linux-x86_64-rpm',
            'tar.gz' => 'linux-x86_64-tar.gz',
            'targz' => 'linux-x86_64-tar.gz',
            'zip' => 'windows-x86_64-zip',
            'exe' => 'windows-x86_64-setup',
            'setup' => 'windows-x86_64-setup',
            'nsis' => 'windows-x86_64-setup',
        ];
        $target = $map[strtolower($optTarget)] ?? $optTarget;
    } elseif (count($targets) > 1) {
        if (os_cli_mode()) {
            $target = $targets[0];
            echo os_gray('Target: ' . os_build_target_label($target)) . PHP_EOL;
        } else {
            $labels = array_map('os_build_target_label', $targets);
            $choice = os_choose('Build target:', $labels, 1);
            $target = $targets[$choice - 1] ?? $targets[0];
        }
    } else {
        echo os_gray('Target: ' . os_build_target_label($target)) . PHP_EOL;
    }

    $modality = $manifest['modality'] ?? (is_file($project . '/usr/share/' . $name . '/app/index.php') ? 'server' : 'static');
    $port = (int) ($manifest['server']['port'] ?? 8283);
    $platform = (string) ($manifest['platform'] ?? 'linux');

    // Windows targets
    if (strpos($target, 'windows-') === 0) {
        os_build_ensure_windows_tools($project);
        if ($target === 'windows-x86_64-zip') {
            $out = os_build_windows_zip($project, $name, $version);
        } else {
            $out = os_build_windows_nsis($project, $name, $version);
            if ($out === null) {
                os_warn('Falling back to Windows zip.');
                $out = os_build_windows_zip($project, $name, $version);
            }
        }
        if ($out) { os_ok('Package created: ' . $out); echo '   Size: ' . number_format(filesize($out) / 1048576, 1, '.', ',') . ' MB' . PHP_EOL; }
        return;
    }

    // Linux nFPM targets
    if (in_array($target, ['linux-x86_64-deb', 'linux-x86_64-rpm', 'linux-x86_64-tar.gz'], true)) {
        $format = str_replace('linux-x86_64-', '', $target);
        if ($format === 'tar.gz') $format = 'tar.gz';
        $out = os_build_nfpm($project, $name, $version, $format === 'deb' ? 'deb' : ($format === 'rpm' ? 'rpm' : 'tar.gz'));
        if ($out) { os_ok('Package created: ' . $out); echo '   Size: ' . number_format(filesize($out) / 1048576, 1, '.', ',') . ' MB' . PHP_EOL; }
        return;
    }

    // Linux AppImage (default)
    $required = [
        $project . '/AppRun',
        $project . '/' . $name . '.desktop',
        $project . '/' . $name . '.png',
        $project . '/usr/share/' . $name . '/app',
        $project . '/usr/share/' . $name . '/profile',
    ];
    foreach ($required as $path) {
        if (!file_exists($path)) { os_error('Missing required file: ' . $path); return; }
    }
    if (!os_confirm('Build an AppImage with ' . ($modality === 'static' ? 'Firefox' : 'Firefox and PHP') . ' bundled?', true)) { os_warn('Cancelled.'); return; }
    $tool = os_ensure_appimagetool();
    if ($tool === null) return;
    $firefox = os_ensure_firefox();
    if ($firefox === null) return;
    $php = null;
    $needsPhp = $modality !== 'static' || is_file($project . '/usr/share/' . $name . '/app/index.php');
    if ($needsPhp) {
        $php = os_bundle_php($project);
        if ($php === null) { os_warn('Build cancelled: the bundled PHP was not prepared.'); return; }
    }
    $build = $project . '/build';
    $appDir = $build . '/' . $name . '.AppDir';
    $dist = $project . '/dist';
    $firefoxDest = $appDir . '/usr/share/' . $name . '/bin/firefox';
    os_rrm($appDir);
    os_mkdir($firefoxDest);
    os_mkdir($dist);
    $iconFile = os_project_icon($project, $manifest);
    $copies = [
        [$iconFile, $appDir . '/' . $name . '.png'],
        [$iconFile, $appDir . '/.DirIcon'],
        [$project . '/usr/share/' . $name . '/app', $appDir . '/usr/share/' . $name . '/app'],
        [$project . '/usr/share/' . $name . '/profile', $appDir . '/usr/share/' . $name . '/profile'],
        [$project . '/ownscript.json', $appDir . '/ownscript.json'],
    ];
    foreach ($copies as [$source, $target]) { @exec('cp -a ' . escapeshellarg($source) . ' ' . escapeshellarg($target)); }
    if ($php !== null) {
        $phpDest = $appDir . '/usr/share/' . $name . '/php';
        @exec('cp -a ' . escapeshellarg($php) . ' ' . escapeshellarg($phpDest));
        @chmod($phpDest, 0755);
    }
    os_put($appDir . '/AppRun', os_render(os_tpl_apprun(), [
        'NAME' => $name, 'PORT' => $port, 'MODALITY' => $modality,
        'TOKEN_PARAM' => $manifest['server']['tokenParam'] ?? OWNSCRIPT_TOKEN_PARAM,
        'TOKEN_VALUE' => $manifest['server']['token'] ?? OWNSCRIPT_TOKEN_VALUE,
    ]), 0755);
    os_put($appDir . '/' . $name . '.desktop', os_tpl_desktop($name, $version));
    $bundle = os_tool_bundle_dir();
    if ($bundle !== null) {
        foreach (['bin', 'lib'] as $folder) {
            $source = $bundle . '/usr/' . $folder;
            if (is_dir($source)) { os_mkdir($appDir . '/usr/' . $folder); @exec('cp -a ' . escapeshellarg($source) . '/. ' . escapeshellarg($appDir . '/usr/' . $folder . '/')); }
        }
    } else {
        foreach (['bin', 'lib'] as $folder) {
            $source = $project . '/usr/' . $folder;
            if (is_dir($source)) { os_mkdir($appDir . '/usr/' . $folder); @exec('cp -a ' . escapeshellarg($source) . '/. ' . escapeshellarg($appDir . '/usr/' . $folder . '/')); }
        }
        os_warn('Compatible tool bundle unavailable; using project/system tools as fallback.');
    }
    @exec('cp -a ' . escapeshellarg($firefox) . '/. ' . escapeshellarg($firefoxDest . '/'));
    os_write_policies($firefoxDest);
    os_write_licenses($appDir, $firefoxDest, $php);
    @chmod($appDir . '/AppRun', 0755);
    @chmod($firefoxDest . '/firefox', 0755);
    @unlink($appDir . '/usr/share/' . $name . '/app/.token');
    $arch = 'linux-x86_64';
    $output = $dist . '/' . $name . '-' . $version . '-' . $arch . '.AppImage';
    @unlink($output);
    $runtime = os_appimage_runtime();
    $runtimeArg = $runtime ? (' --runtime-file ' . escapeshellarg($runtime)) : '';
    $command = 'cd ' . escapeshellarg($build)
        . ' && ARCH=x86_64 VERSION=' . escapeshellarg($version)
        . ' APPIMAGE_EXTRACT_AND_RUN=1 '
        . escapeshellarg($tool)
        . $runtimeArg
        . ' ' . escapeshellarg($appDir)
        . ' ' . escapeshellarg($output);
    echo os_gray('Building AppImage...') . PHP_EOL;
    $code = 0; passthru($command, $code);
    if ($code !== 0 || !is_file($output)) {
        os_error('appimagetool failed (code ' . $code . ').');
        os_warn('If FUSE is missing, the runtime was downloaded but appimagetool may still need it.');
        return;
    }
    @chmod($output, 0755);
    os_ok('AppImage created: ' . $output);
    echo '   Size: ' . number_format(filesize($output) / 1048576, 1, '.', ',') . ' MB' . PHP_EOL;
    echo os_gray('   Tag: v' . $version . ' (' . $arch . ')') . PHP_EOL;
    if (!os_has_fuse_runtime()) {
        $distro = os_linux_id();
        os_warn('FUSE is not available on this system; the AppImage may fail to mount on double-click.');
        if ($distro === 'fedora') { os_warn('Fedora: sudo dnf install fuse-libs'); }
        else { os_warn('Ubuntu/Debian: sudo apt install libfuse2t64 (or libfuse2). Fallback: --appimage-extract-and-run'); }
    }
}

/* =====================================================================
 * SUPPORT COMMANDS
 * ===================================================================== */

function os_null() { return DIRECTORY_SEPARATOR == chr(92) ? 'nul' : '/dev/null'; }

function os_copy_dir($src, $dst)
{
    if (is_dir($src)) {
        os_mkdir($dst);
        $items = @scandir($src);
        if (is_array($items)) {
            foreach ($items as $item) {
                if ($item === '.' || $item === '..') continue;
                os_copy_dir($src . DIRECTORY_SEPARATOR . $item, $dst . DIRECTORY_SEPARATOR . $item);
            }
        }
        return;
    }
    if (is_file($src)) {
        os_mkdir(dirname($dst));
        @copy($src, $dst);
    }
}

function os_rrm($path)
{
    if ($path === '' || $path === '/' || $path === '\\') return;
    if (!file_exists($path) && !is_link($path)) return;
    if (DIRECTORY_SEPARATOR === '\\') {
        $p = str_replace('/', '\\', $path);
        if (is_dir($path) && !is_link($path)) {
            @exec('cmd /c rmdir /s /q ' . escapeshellarg($p) . ' >nul 2>nul');
        } else {
            @unlink($path);
        }
        return;
    }
    // Linux/macOS: unlink files and links (never follow a link's target)
    if (is_link($path) || !is_dir($path)) {
        @unlink($path);
        return;
    }
    $items = @scandir($path);
    if ($items === false) return;
    foreach ($items as $item) {
        if ($item === '.' || $item === '..') continue;
        os_rrm($path . DIRECTORY_SEPARATOR . $item);
    }
    @rmdir($path);
}

function os_uninstall()
{
    echo PHP_EOL . os_cyan('UNINSTALL') . PHP_EOL;
    if (PHP_OS_FAMILY === 'Windows' || DIRECTORY_SEPARATOR === '\\') {
        $installDir = getenv('LOCALAPPDATA') ? getenv('LOCALAPPDATA') . '\\OwnScript' : '';
        $binDir = $installDir !== '' ? $installDir . '\\bin' : '';
        if ($binDir !== '') {
            $ps = "$p=[Environment]::GetEnvironmentVariable('Path','User');"
                . "$parts=$p.Split(';') | Where-Object { \$_ -and \$_ -ne " . "'" . $binDir . "'" . " };"
                . "$n=($parts -join ';'); if($n -ne $p){[Environment]::SetEnvironmentVariable('Path',$n,'User')}";
            @exec('powershell -NoProfile -Command ' . escapeshellarg($ps));
        }
        if ($installDir !== '' && is_dir($installDir)) {
            @exec('cmd /c rmdir /s /q ' . escapeshellarg($installDir) . ' >nul 2>nul');
        }
        os_ok('OwnScript removed (Windows install).');
        return;
    }

    $home = os_home();
    $launcher = $home . '/.local/bin/ownscript';
    $share = $home . '/.local/share/ownscript';
    if (is_file($launcher)) @unlink($launcher);
    if (is_dir($share)) os_rrm($share);
    os_ok('OwnScript removed.');
    echo os_gray('Removed: ' . $launcher) . PHP_EOL;
    echo os_gray('Removed: ' . $share) . PHP_EOL;
}

function os_server_down()
{
    $state = os_state_load();
    if (empty($state['servers'])) {
        os_warn('No OwnScript server is registered.');
        return;
    }
    foreach ($state['servers'] as $key => $server) {
        $pid = (int) ($server['pid'] ?? 0);
        $port = (int) ($server['port'] ?? 0);
        if (os_stop_pid($pid, $port ?: null)) {
            os_ok('Server stopped (PID ' . $pid . ', port ' . $port . ').');
        } else {
            os_warn('PID ' . $pid . ' is no longer the expected server.');
        }
        unset($state['servers'][$key]);
    }
    os_state_save($state);
}

function os_status()
{
    $state = os_state_load();
    if (empty($state['servers'])) {
        echo os_gray('No active servers.') . PHP_EOL;
        return;
    }
    echo PHP_EOL . os_bold('OwnScript servers') . PHP_EOL;
    foreach ($state['servers'] as $server) {
        $pid = (int) ($server['pid'] ?? 0);
        $port = (int) ($server['port'] ?? 0);
        $alive = os_pid_alive($pid) && os_pid_is_server($pid, $port);
        $flag = $alive ? os_green('[running]') : os_red('[dead]');
        echo '  ' . $flag . '  port ' . $port . '  PID ' . $pid . '  ' . ($server['name'] ?? '') . PHP_EOL;
    }
    if (!empty($state['last_play'])) {
        echo PHP_EOL . os_gray('Last play: ' . $state['last_play']['path'] . '  (' . $state['last_play']['url'] . ')') . PHP_EOL;
    }
}

function os_linux_id()
{
    $data = @file_get_contents('/etc/os-release');
    if (!is_string($data) || $data === '') return '';
    if (preg_match('/^ID=(.+)$/m', $data, $m)) return trim(trim($m[1]), "\"'");
    return '';
}

function os_has_fuse_runtime()
{
    if (is_file('/dev/fuse')) return true;
    foreach (['fusermount3', 'fusermount'] as $bin) {
        if (os_have($bin)) return true;
    }
    return false;
}

function os_doctor()
{
    echo PHP_EOL . os_cyan('DOCTOR') . PHP_EOL;

    $phpOk = version_compare(PHP_VERSION, '8.1', '>=');
    echo ($phpOk ? os_green('✅') : os_red('❌')) . ' PHP ' . PHP_VERSION . PHP_EOL;

    $extensions = ['json', 'mbstring', 'curl', 'openssl', 'sqlite3', 'zip', 'sockets'];
    foreach ($extensions as $extension) {
        $ok = extension_loaded($extension);
        echo ($ok ? os_green('✅') : os_yellow('⚠️ ')) . ' extension ' . $extension . PHP_EOL;
    }

    $tools = [
        'curl' => 'downloads',
        'tar' => 'Firefox / archive extraction',
        'ar' => 'tool bundle extraction (.deb)',
        'stty' => 'arrow-key finder',
        'unzip' => 'zip archives (optional)',
        'firefox' => 'browser',
    ];
    foreach ($tools as $tool => $use) {
        $ok = os_have($tool);
        echo ($ok ? os_green('✅') : os_yellow('⚠️ ')) . ' ' . $tool . ' - ' . $use . PHP_EOL;
    }

    $bundle = os_tool_bundle_find();
    echo ($bundle !== null ? os_green('✅') : os_yellow('⚠️ ')) . ' tool bundle: '
        . ($bundle !== null ? $bundle : 'not ready (build downloads a compatible one)') . PHP_EOL;
    echo (os_have('wmctrl') ? os_green('✅') : os_yellow('⚠️ ')) . ' wmctrl (system)' . PHP_EOL;
    echo (os_have('xdotool') ? os_green('✅') : os_yellow('⚠️ ')) . ' xdotool (system)' . PHP_EOL;

    $firefox = os_firefox_binary();
    echo ($firefox ? os_green('✅') : os_yellow('⚠️ ')) . ' Firefox: '
        . ($firefox ?: 'not found (build downloads it)') . PHP_EOL;

    if ($firefox) {
        $policyFile = dirname($firefox) . '/distribution/policies.json';
        $hasPolicy = is_file($policyFile);
        echo ($hasPolicy ? os_green('✅') : os_yellow('⚠️ ')) . ' Firefox policies: '
            . ($hasPolicy ? $policyFile : 'not written yet (play and build create it)') . PHP_EOL;
    }

    $staticPhp = os_apps_dir() . '/php/php';
    $hasStaticPhp = is_file($staticPhp) && is_executable($staticPhp);
    echo ($hasStaticPhp ? os_green('✅') : os_yellow('⚠️ ')) . ' static PHP: '
        . ($hasStaticPhp ? $staticPhp : 'not found (build downloads it)') . PHP_EOL;

    $tool = os_apps_dir() . '/bin/appimagetool';
    $systemTool = trim((string) @shell_exec('command -v appimagetool 2>/dev/null'));
    $toolPath = os_appimagetool_works($tool) ? $tool : (os_appimagetool_works($systemTool) ? $systemTool : '');
    echo ($toolPath !== '' ? os_green('✅') : os_yellow('⚠️ ')) . ' appimagetool: '
        . ($toolPath !== '' ? $toolPath : 'not found (build installs it with curl)') . PHP_EOL;
    $nfpm = is_file(os_apps_dir().'/bin/nfpm') ? os_apps_dir().'/bin/nfpm' : trim((string)@shell_exec('command -v nfpm 2>/dev/null'));
    echo ($nfpm !== '' ? os_green('✅') : os_yellow('⚠️ ')) . ' nFPM: ' . ($nfpm !== '' ? $nfpm : 'not found (build can install it with curl)') . PHP_EOL;
    $makensis = trim((string)@shell_exec('command -v makensis 2>/dev/null'));
    echo ($makensis !== '' ? os_green('✅') : os_yellow('⚠️ ')) . ' NSIS (makensis): ' . ($makensis !== '' ? $makensis : 'not found (needed for Windows .exe setup)') . PHP_EOL;

    $fuse = os_has_fuse_runtime();
    $distro = os_linux_id();
    echo ($fuse ? os_green('✅') : os_yellow('⚠️ ')) . ' FUSE runtime: ' . ($fuse ? 'present' : 'missing (AppImage double-click may fail)') . PHP_EOL;
    if (!$fuse) {
        if ($distro === 'fedora') {
            echo '   ' . os_gray('Fedora fix: sudo dnf install fuse-libs') . PHP_EOL;
        } elseif (in_array($distro, ['ubuntu', 'linuxmint', 'pop', 'zorin', 'debian'], true)) {
            echo '   ' . os_gray('Ubuntu/Debian fix: sudo apt install libfuse2t64   (or libfuse2 on older releases)') . PHP_EOL;
        } else {
            echo '   ' . os_gray('Install FUSE2 (fuse-libs / libfuse2). Or run: ./app.AppImage --appimage-extract-and-run') . PHP_EOL;
        }
    }

    echo ($GLOBALS['OS_COLOR'] ? os_green('✅') : os_yellow('⚠️ ')) . ' ANSI colors: '
        . ($GLOBALS['OS_COLOR'] ? 'enabled' : 'disabled (no TTY or NO_COLOR)') . PHP_EOL;
    echo PHP_EOL . os_gray('Apps:   ' . os_apps_dir()) . PHP_EOL;
    echo os_gray('Config: ' . os_config_dir()) . PHP_EOL;
}

function os_version()
{
    echo os_cyan('📦 OwnScript Framework version: ' . OWNSCRIPT_VERSION) . PHP_EOL;
    echo os_cyan('📅 Release: 2026') . PHP_EOL;
}

function os_info($message = null)
{
    if ($message !== null) {
        echo os_cyan('🔷 ' . $message) . PHP_EOL;
        return;
    }
    echo PHP_EOL . os_cyan('📋 OWNSCRIPT FRAMEWORK INFO') . PHP_EOL;
    echo '   🔖 Version:   ' . OWNSCRIPT_VERSION . PHP_EOL;
    echo '   👨‍💻 Developer: ' . OWNSCRIPT_DISTRIBUTOR_NAME . PHP_EOL;
    echo '   🔗 GitHub:    ' . OWNSCRIPT_DISTRIBUTOR_CONTACT . PHP_EOL;
    echo '   📁 Apps:      ' . os_apps_dir() . PHP_EOL;
    echo '   ⚙️  Config:    ' . os_config_dir() . PHP_EOL;
    echo '   🧩 Profiles:  ' . os_profiles_dir() . PHP_EOL;
    echo '   🦊 Firefox:   ' . (os_firefox_binary() ?: 'not installed') . PHP_EOL;
}

function os_help()
{
    echo PHP_EOL . os_cyan('📖 OWNSCRIPT FRAMEWORK - COMMANDS') . PHP_EOL;
    echo os_yellow('  new app       ') . '- Create a new project' . PHP_EOL;
    echo os_yellow('  play          ') . '- Pick a project and run it' . PHP_EOL;
    echo os_yellow('  build         ') . '- Build package (AppImage/deb/rpm/tar.gz/exe)' . PHP_EOL;
    echo os_yellow('  server down   ') . '- Stop servers started by OwnScript' . PHP_EOL;
    echo os_yellow('  status        ') . '- Show active servers' . PHP_EOL;
    echo os_yellow('  doctor        ') . '- Check the environment' . PHP_EOL;
    echo os_yellow('  version       ') . '- Show framework version' . PHP_EOL;
    echo os_yellow('  info          ') . '- Show paths and state' . PHP_EOL;
    echo os_yellow('  help          ') . '- Show this help menu' . PHP_EOL;
    echo os_yellow('  stop          ') . '- Exit OwnScript' . PHP_EOL;
    echo PHP_EOL . os_gray('💡 Tip: you can also run: php ownscript.php help') . PHP_EOL;
}

function os_stop()
{
    echo os_green('👋 Goodbye! Thanks for using OwnScript Framework.') . PHP_EOL;
    exit(0);
}

function os_dispatch($command)
{
    switch ($command) {
        case 'new app':
        case 'new':
            os_new_app();
            break;
        case 'play':
            os_play();
            break;
        case 'build':
            os_build();
            break;
        case 'server down':
            os_server_down();
            break;
        case 'uninstall':
            os_uninstall();
            break;
        case 'status':
            os_status();
            break;
        case 'doctor':
            os_doctor();
            break;
        case 'version':
            os_version();
            break;
        case 'info':
            os_info();
            break;
        case 'help':
            os_help();
            break;
        case 'stop':
        case 'exit':
        case 'quit':
            os_stop();
            break;
        default:
            os_error('Unknown command: ' . $command);
            echo os_gray("  Type 'help' to see the available commands.") . PHP_EOL;
    }
}

function os_repl()
{
    while (true) {
        echo os_green('🔷 Enter command: ');
        $line = fgets(STDIN);
        if ($line === false) {
            echo PHP_EOL;
            os_stop();
        }
        $command = strtolower(trim((string) preg_replace('/\s+/', ' ', $line)));
        if ($command === '') continue;
        os_dispatch($command);
    }
}

function os_argv_parse($argv)
{
    $args = array_values(array_slice((array) $argv, 1));
    $opts = [];
    $pos = [];
    for ($i = 0; $i < count($args); $i++) {
        $a = (string) $args[$i];
        if (strpos($a, '--') === 0) {
            $eq = strpos($a, '=');
            $colon = strpos($a, ':');
            $sep = false;
            if ($eq !== false && ($colon === false || $eq < $colon)) $sep = $eq;
            elseif ($colon !== false) $sep = $colon;
            if ($sep !== false) {
                $key = strtolower(substr($a, 2, $sep - 2));
                $val = substr($a, $sep + 1);
                $opts[$key] = $val;
            } else {
                $key = strtolower(substr($a, 2));
                // flags that take a value
                $takesValue = in_array($key, ['name','os','type','btn','port','project','dir','path','version','target'], true);
                if ($takesValue && isset($args[$i + 1]) && strpos((string)$args[$i + 1], '--') !== 0) {
                    $opts[$key] = (string) $args[$i + 1];
                    $i++;
                } else {
                    $opts[$key] = true;
                }
            }
        } else {
            $pos[] = $a;
        }
    }
    $command = strtolower(trim((string) preg_replace('/\s+/', ' ', implode(' ', $pos))));
    // allow --new-app/--play/--build style
    if ($command === '') {
        if (!empty($opts['new-app']) || !empty($opts['newapp'])) $command = 'new app';
        elseif (!empty($opts['play'])) $command = 'play';
        elseif (!empty($opts['build'])) $command = 'build';
        elseif (!empty($opts['doctor'])) $command = 'doctor';
        elseif (!empty($opts['status'])) $command = 'status';
        elseif (!empty($opts['help'])) $command = 'help';
        elseif (!empty($opts['version'])) $command = 'version';
        elseif (!empty($opts['info'])) $command = 'info';
    }
    return ['command' => $command, 'opts' => $opts];
}

function os_opt($key, $default = null)
{
    $opts = $GLOBALS['OS_OPTS'] ?? [];
    if (!array_key_exists($key, $opts)) return $default;
    $v = $opts[$key];
    return $v === true ? $default : $v;
}

function os_has_opt($key)
{
    $opts = $GLOBALS['OS_OPTS'] ?? [];
    return array_key_exists($key, $opts);
}

function os_cli_mode()
{
    return !empty($GLOBALS['OS_OPTS']) || !empty($GLOBALS['OS_CLI_MODE']);
}

/* =====================================================================
 * ENTRY POINT
 * ===================================================================== */

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit('OwnScript is a CLI tool.');
}

echo os_cyan(<<<'BANNER'

   ____                                _       __ 
  / __ \_      ______  _______________(_)___  / /_
 / / / / | /| / / __ \/ ___/ ___/ ___/ / __ \/ __/
/ /_/ /| |/ |/ / / / (__  ) /__/ /  / / /_/ / /_  
\____/ |__/|__/_/ /_/____/\___/_/  /_/ .___/\__/  
                                    /_/           

BANNER);

echo os_gray('VERSION: ' . OWNSCRIPT_VERSION . '   -   MADE BY: Peedr0u (ERMENENTUM)') . PHP_EOL;

$parsed = os_argv_parse($argv ?? []);
$GLOBALS['OS_OPTS'] = $parsed['opts'];
if (($parsed['command'] ?? '') !== '' || !empty($parsed['opts'])) {
    $GLOBALS['OS_CLI_MODE'] = true;
    $command = $parsed['command'] !== '' ? $parsed['command'] : 'help';
    os_dispatch($command);
    exit(0);
}

os_repl();
