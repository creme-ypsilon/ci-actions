<?php
// security-baseline WP/PHP rule self-test fixture (semgrep --test).
// Each function isolates ONE rule so the per-line annotations stay unambiguous.
// Run: semgrep --test --config rules/wp-php.yaml rules/selftest/wp-php.php

// ---- wp-sql-unprepared ----
function sb_sql_bad($id) {
	global $wpdb;
	// ruleid: wp-sql-unprepared
	return $wpdb->get_row("SELECT * FROM {$wpdb->prefix}eb_users WHERE id = $id");
}
function sb_sql_ok($id) {
	global $wpdb;
	// ok: wp-sql-unprepared
	return $wpdb->get_row($wpdb->prepare("SELECT * FROM {$wpdb->prefix}eb_users WHERE id = %d", $id));
}

// ---- wp-nonce-missing (request data into a write; has cap, no nonce => only this fires) ----
function sb_nonce_bad() {
	global $wpdb;
	if (!current_user_can('manage_options')) wp_die('no');
	// ruleid: wp-nonce-missing
	$wpdb->update('eb_partners', array('name' => $_POST['name']), array('id' => 1));
}
function sb_nonce_ok() {
	global $wpdb;
	check_admin_referer('eb_save');
	if (!current_user_can('manage_options')) wp_die('no');
	// ok: wp-nonce-missing
	$wpdb->update('eb_partners', array('name' => sanitize_text_field($_POST['name'])), array('id' => 1));
}

// ---- wp-cap-missing (request data into a write; has nonce, no cap => only this fires) ----
function sb_cap_bad() {
	global $wpdb;
	check_admin_referer('eb_act');
	// ruleid: wp-cap-missing
	$wpdb->delete('eb_log', array('id' => $_POST['id']));
}
function sb_cap_ok() {
	global $wpdb;
	check_admin_referer('eb_act');
	if (!current_user_can('manage_woocommerce')) wp_die('no');
	// ok: wp-cap-missing
	$wpdb->delete('eb_log', array('id' => absint($_POST['id'])));
}

// ---- wp-unserialize-user-input ----
function sb_unser_bad() {
	// ruleid: wp-unserialize-user-input
	return unserialize($_COOKIE['eb_prefs']);
}
function sb_unser_ok() {
	// ok: wp-unserialize-user-input
	return unserialize($_COOKIE['eb_prefs'], array('allowed_classes' => false));
}

// ---- wp-file-include-user-input ----
function sb_lfi_bad() {
	// ruleid: wp-file-include-user-input
	include(ABSPATH . 'reports/' . $_GET['tpl'] . '.php');
}
function sb_lfi_ok() {
	// ok: wp-file-include-user-input
	include(ABSPATH . 'reports/' . basename($_GET['tpl']) . '.php');
}

// ---- wp-rest-exception-detail (mirrors real store rest-payment.php) ----
function sb_rest_bad($e) {
	// ruleid: wp-rest-exception-detail
	return new \WP_REST_Response(array(
		'error'   => 'internal',
		'message' => $e->getMessage(),
	), 500);
}
function sb_rest_ok($e) {
	error_log('[plugin] fatal: ' . $e->getMessage());
	// ok: wp-rest-exception-detail
	return new \WP_REST_Response(array('error' => 'internal'), 500);
}
// AJAX leak — the gap found 2026-06-29 (agency-site custom plugins leak via exactly this).
function sb_ajax_msg_bad($e) {
	// ruleid: wp-rest-exception-detail
	wp_send_json_error($e->getMessage());
}
function sb_ajax_arr_bad($e) {
	// ruleid: wp-rest-exception-detail
	wp_send_json_error(array('line' => $e->getLine(), 'file' => $e->getFile()), 500);
}
function sb_ajax_trace_bad($e) {
	// ruleid: wp-rest-exception-detail
	wp_send_json(array('ok' => false, 'detail' => $e->getTraceAsString()));
}
function sb_ajax_success_bad($e) {
	// ruleid: wp-rest-exception-detail
	wp_send_json_success(array('debug' => $e->getMessage()));
}
// wp_die() leak — the frontend/admin sink that terminates with raw exception detail.
function sb_die_msg_bad($e) {
	// ruleid: wp-rest-exception-detail
	wp_die($e->getMessage());
}
function sb_die_trace_bad($e) {
	// ruleid: wp-rest-exception-detail
	wp_die($e->getTraceAsString(), 'Fatal error', array('response' => 500));
}
function sb_ajax_ok($e) {
	error_log('[plugin] fatal: ' . $e->getMessage());
	// ok: wp-rest-exception-detail
	wp_send_json_error('internal error');
}
function sb_die_ok($e) {
	error_log('[plugin] fatal: ' . $e->getMessage());
	// ok: wp-rest-exception-detail
	wp_die('An unexpected error occurred. Please try again.');
}

// ---- wp-rest-wp-error-detail (T2 advisory — the store rest-categories WP_Error case) ----
function sb_wperror_bad($wpe) {
	// ruleid: wp-rest-wp-error-detail
	wp_send_json_error($wpe->get_error_message());
}
function sb_wperror_rest_bad($wpe) {
	// ruleid: wp-rest-wp-error-detail
	return new \WP_REST_Response(array('message' => $wpe->get_error_message()), 500);
}
function sb_wperror_success_bad($wpe) {
	// ruleid: wp-rest-wp-error-detail
	wp_send_json_success(array('note' => $wpe->get_error_message()));
}
function sb_wperror_die_bad($wpe) {
	// ruleid: wp-rest-wp-error-detail
	wp_die($wpe->get_error_message());
}
function sb_wperror_ok() {
	// ok: wp-rest-wp-error-detail
	wp_send_json_error('plain curated string');
}

// ---- CWE-209 LAUNDERED shapes (the inline grep above MISSES these — re-audit 2026-06-30) ----

// (a) wp-rest-laundered-error-data — WP_Error data taints a response (inline + two-step normalizer)
function sb_launder_inline($payload, $err) {
	// ruleid: wp-rest-laundered-error-data
	return new \WP_REST_Response(array_merge($payload, $err->get_error_data()), 502);
}
function sb_launder_twostep($payload, $err) {
	$payload = array_merge($payload, $err->get_error_data());
	// ruleid: wp-rest-laundered-error-data
	return new \WP_REST_Response($payload, 502);
}
function sb_launder_twostep_var($payload, $err) {
	$data = $err->get_error_data();
	$payload = array_merge($payload, $data);
	// ruleid: wp-rest-laundered-error-data
	wp_send_json_error($payload);
}
function sb_launder_logonly($payload, $err) {
	$debug = array_merge($payload, $err->get_error_data());
	error_log('[plugin] ' . wp_json_encode($debug));
	// merged data only logged; the response body is clean
	// ok: wp-rest-laundered-error-data
	return new \WP_REST_Response(array('error' => 'internal'), 502);
}
function sb_launder_capgated($payload, $err) {
	if (!current_user_can('manage_options')) wp_die('no');
	$payload = array_merge($payload, $err->get_error_data());
	// admin-only diagnostic surface
	// ok: wp-rest-laundered-error-data
	return new \WP_REST_Response($payload, 502);
}

// (b) wp-error-data-array-detail — a debug-labeled array key holds a raw accessor (the SOURCE)
function sb_dataarr_wperror($resp) {
	// ruleid: wp-error-data-array-detail
	return new WP_Error('flight_confirm_failed', 'Could not confirm', array(
		'detail' => $resp->get_error_message(),
	));
}
function sb_dataarr_sql() {
	global $wpdb;
	// ruleid: wp-error-data-array-detail
	return array(
		'ok'  => false,
		'sql' => $wpdb->last_error,
	);
}
function sb_dataarr_trace($e) {
	// ruleid: wp-error-data-array-detail
	return [
		'trace' => $e->getTraceAsString(),
	];
}
function sb_dataarr_ok_literal() {
	// curated string, not a raw accessor
	// ok: wp-error-data-array-detail
	return array('detail' => 'Please retry in a moment.');
}
function sb_dataarr_ok_msgkey($e) {
	// 'message' is not a flagged debug key (logger array)
	// ok: wp-error-data-array-detail
	$log = array('message' => $e->getMessage(), 'time' => 1);
	error_log(wp_json_encode($log));
	return true;
}

// (c) wp-error-detail-in-redirect — error detail reflected into a redirect URL (portal social callback)
function sb_redirect_wperror($result) {
	// ruleid: wp-error-detail-in-redirect
	wp_safe_redirect(add_query_arg('login_error', urlencode($result->get_error_message()), home_url('/login/')));
	exit;
}
function sb_redirect_exc($e) {
	// ruleid: wp-error-detail-in-redirect
	wp_redirect(add_query_arg('err', rawurlencode($e->getMessage()), home_url('/login/')));
	exit;
}
function sb_redirect_ok($result) {
	// generic code, no raw detail
	// ok: wp-error-detail-in-redirect
	wp_safe_redirect(add_query_arg('login_error', 'oauth_failed', home_url('/login/')));
	exit;
}

// (d) wp-error-upstream-text — WP_Error wrapping upstream provider body text (oauth callback)
function sb_upstream_oauth($body) {
	// ruleid: wp-error-upstream-text
	return new WP_Error('oauth_error', $body['error_description'] ?? $body['error']);
}
function sb_upstream_ns($body) {
	// ruleid: wp-error-upstream-text
	return new \WP_Error('provider_error', $body['message'] ?? 'unknown', array('status' => 502));
}
function sb_upstream_ok_literal() {
	// curated literal message
	// ok: wp-error-upstream-text
	return new WP_Error('oauth_error', __('Sign-in failed. Please try again.', 'arhs'));
}
function sb_upstream_ok_var($msg) {
	// plain local string, not an upstream-body fallback
	// ok: wp-error-upstream-text
	return new WP_Error('oauth_error', $msg);
}

// ---- wp-weak-crypto-signing (signing var fires; cache-key does not) ----
function sb_crypto_bad($payload, $secret) {
	// ruleid: wp-weak-crypto-signing
	$signature = md5($payload . $secret);
	return $signature;
}
function sb_crypto_ok($ip) {
	// ok: wp-weak-crypto-signing
	$cache_key = md5($ip);
	return $cache_key;
}

// ---- wp-turnstile-test-sitekey ----
function sb_turnstile_bad() {
	// ruleid: wp-turnstile-test-sitekey
	$sitekey = defined('TURNSTILE_KEY') ? TURNSTILE_KEY : '0x0000000000000000000000';
	return $sitekey;
}
function sb_turnstile_ok() {
	// ok: wp-turnstile-test-sitekey
	$sitekey = defined('TURNSTILE_KEY') ? TURNSTILE_KEY : '';
	return $sitekey;
}

// ---- wp-unescaped-output (T2 advisory) ----
function sb_xss_bad() {
	// ruleid: wp-unescaped-output
	echo $_GET['q'];
}
function sb_xss_ok() {
	// ok: wp-unescaped-output
	echo esc_html($_GET['q']);
}

// ---- wp-sql-unprepared, the shapes it missed: a second argument, concatenation; and what it must not say ----
function sb_sql_shapes($id, $status) {
	global $wpdb;
	// ruleid: wp-sql-unprepared
	$a = $wpdb->get_row("SELECT * FROM {$wpdb->prefix}eb_users WHERE id = $id", ARRAY_A);
	// ruleid: wp-sql-unprepared
	$b = $wpdb->get_results('SELECT * FROM t WHERE status = ' . $status . ' LIMIT 5', ARRAY_A);
	// ok: wp-sql-unprepared
	$c = $wpdb->get_results("SELECT id FROM {$wpdb->prefix}eb_users LIMIT 5", ARRAY_A);
	// ok: wp-sql-unprepared
	$d = $wpdb->get_var('SELECT COUNT(*) FROM ' . $wpdb->posts . ' WHERE post_status = "publish"');
	// ok: wp-sql-unprepared
	$e = $wpdb->get_row($wpdb->prepare("SELECT * FROM {$wpdb->prefix}eb_users WHERE id = %d", $id), ARRAY_A);
	return array($a, $b, $c, $d, $e);
}

// ---- a table name prepare() cannot bind is let pass, but not when the request picks it ----
function sb_sql_names($id, $where) {
	global $wpdb;
	$t = $wpdb->prefix . 'eb_users';
	// ok: wp-sql-unprepared, wp-sql-from-request
	$a = $wpdb->query("ALTER TABLE {$t} ADD COLUMN x INT");
	// ok: wp-sql-unprepared, wp-sql-from-request
	$b = $wpdb->get_var('SELECT COUNT(*) FROM ' . $wpdb->prefix . $t);
	// ok: wp-sql-unprepared, wp-sql-from-request
	$b = $wpdb->query("DROP TABLE IF EXISTS {$t}");
	// ok: wp-sql-unprepared, wp-sql-from-request
	$c = $wpdb->get_var("SELECT COUNT(*) FROM {$wpdb->prefix}{$t} WHERE x = 1");
	// ruleid: wp-sql-unprepared
	$d = $wpdb->get_results("SELECT * FROM {$t} {$where}");
	// ruleid: wp-sql-unprepared, wp-sql-from-request
	$e = $wpdb->get_results("SELECT * FROM {$_GET['t']} WHERE x = 1");
	// ruleid: wp-sql-unprepared, wp-sql-from-request
	$f = $wpdb->query('DELETE FROM ' . $_COOKIE['t']);
	$name = $wpdb->prefix . sanitize_text_field($_GET['t']);
	// ruleid: wp-sql-from-request
	$g = $wpdb->query("DELETE FROM {$name}");
	$known = array('a' => 'eb_a', 'b' => 'eb_b');
	$pick = $known[$_GET['t']] ?? 'eb_a';
	// ok: wp-sql-unprepared, wp-sql-from-request
	$h = $wpdb->get_results("SELECT * FROM {$pick}");
	$safe = $wpdb->prefix . sanitize_key($_GET['t']);
	// ok: wp-sql-unprepared, wp-sql-from-request
	$i = $wpdb->get_results("SELECT * FROM {$safe}");
	$ids = array_map('absint', (array) $_POST['ids']);
	$in = implode(',', array_fill(0, count($ids), '%d'));
	// ok: wp-sql-unprepared, wp-sql-from-request
	$j = $wpdb->get_results($wpdb->prepare("SELECT * FROM {$t} WHERE id IN ({$in})", $ids));
	return array($a, $b, $c, $d, $e, $f, $g, $h, $i, $j);
}

// ---- a guard inside a closure counts, as it does in a named function ----
add_action('wp_ajax_sb_closure_ok', function () {
	check_ajax_referer('sb');
	if (!current_user_can('manage_options')) wp_die('no');
	// ok: wp-nonce-missing, wp-cap-missing
	update_option('sb_closure', $_POST['v']);
});
add_action('wp_ajax_sb_closure_bad', function () {
	// ruleid: wp-nonce-missing, wp-cap-missing
	update_option('sb_closure', $_POST['v']);
});

// ---- wp-file-include, every file function ----
function sb_file_shapes($ctx) {
	// ruleid: wp-file-include-user-input
	include_once($_GET['page'] . '.php');
	// ruleid: wp-file-include-user-input
	require_once($_REQUEST['page']);
	// ruleid: wp-file-include-user-input
	$a = file_get_contents('exports/' . $_GET['f'], false, $ctx);
	// ruleid: wp-file-include-user-input
	$b = fopen($_POST['f'], 'r');
	// ruleid: wp-file-include-user-input
	unlink(WP_CONTENT_DIR . '/' . $_POST['f']);
	// ok: wp-file-include-user-input
	unlink(WP_CONTENT_DIR . '/' . sanitize_file_name($_POST['f']));
	// ok: wp-file-include-user-input
	$c = fopen(basename($_POST['f']), 'r');
	// ok: wp-file-include-user-input
	include_once(__DIR__ . '/a.php');
	// ok: wp-file-include-user-input
	unlink(get_attached_file(absint($_POST['id'])));
	// ok: wp-file-include-user-input
	wp_delete_file(WP_CONTENT_DIR . '/' . wp_basename($_GET['f']));
	// ok: wp-file-include-user-input
	include(__DIR__ . '/tabs/' . sanitize_key($_GET['tab']) . '.php');
	// ok: wp-file-include-user-input
	$d = fopen(WP_CONTENT_DIR . '/' . (int) $_GET['id'] . '.csv', 'r');
	return array($a, $b, $c, $d);
}

// ---- Cloudflare's published Turnstile test keys, site and secret ----
function sb_test_keys() {
	// ruleid: wp-turnstile-test-sitekey
	$a = '1x00000000000000000000AA';
	// ruleid: wp-turnstile-test-sitekey
	$b = "2x00000000000000000000BB";
	// ruleid: wp-turnstile-test-sitekey
	$c = '3x00000000000000000000FF';
	// ruleid: wp-turnstile-test-sitekey
	$d = '1x0000000000000000000000000000000AA';
	// ok: wp-turnstile-test-sitekey
	$e = '0x4AAAAAAAsitekey';
	return array($a, $b, $c, $d, $e);
}

// ---- wp-code-exec-user-input: request data run as code or as a command, through a variable too ----
function sb_exec_bad(WP_REST_Request $request) {
	// ruleid: wp-code-exec-user-input
	eval($_POST['code']);
	$file = 'img/' . $_GET['file'];
	// ruleid: wp-code-exec-user-input
	exec("convert $file out.png", $out);
	$cmd = $request->get_param('cmd');
	// ruleid: wp-code-exec-user-input
	$a = shell_exec('git log ' . $cmd);
	// ruleid: wp-code-exec-user-input
	$b = call_user_func($_REQUEST['fn'], 1);
	// ruleid: wp-code-exec-user-input
	$c = `ping $cmd`;
	return array($out, $a, $b, $c);
}
function sb_exec_ok(WP_REST_Request $request) {
	// ok: wp-code-exec-user-input
	exec('convert ' . escapeshellarg($_GET['file']) . ' out.png', $out);
	// ok: wp-code-exec-user-input
	exec('nice -n ' . absint($_GET['n']) . ' true');
	// ok: wp-code-exec-user-input
	$a = shell_exec('git rev-parse HEAD');
	// ok: wp-code-exec-user-input
	$b = call_user_func(array('SB_Plugin', 'run'), $request->get_param('id'));
	// ok: wp-code-exec-user-input
	$c = curl_exec(curl_init('https://api.example.test/' . rawurlencode($_GET['q'])));
	return array($out, $a, $b, $c);
}

// ---- wp-ssrf-user-input: the request picks the ORIGIN; a value inside a fixed URL is not one ----
function sb_ssrf_bad(WP_REST_Request $request) {
	// ruleid: wp-ssrf-user-input
	$a = wp_remote_get($_GET['url']);
	$url = esc_url_raw($request->get_param('feed'));
	// ruleid: wp-ssrf-user-input
	$b = wp_remote_post($url, array('timeout' => 5));
	$ch = curl_init();
	// ruleid: wp-ssrf-user-input
	curl_setopt($ch, CURLOPT_URL, $_POST['u']);
	// ruleid: wp-ssrf-user-input
	$c = wp_remote_get("{$url}/feed.xml");
	// ruleid: wp-ssrf-user-input
	$c = wp_remote_get("https://{$_GET['host']}/feed/{$c}.xml");
	// ruleid: wp-ssrf-user-input
	$d = wp_remote_get(sprintf('%s/feed.xml', $url));
	// ruleid: wp-ssrf-user-input
	$e = wp_remote_get(sprintf('%s://%s/feed.xml', 'https', $_GET['host']));
	return array($a, $b, $ch, $c, $d, $e);
}
class SB_Client {
	const API = 'https://api.example.test';
	private $base = 'https://api.example.test';
	function get_ok(WP_REST_Request $request) {
		$id = $request->get_param('id');
		$url = 'https://api.example.test/v1/items/' . $id;
		// ok: wp-ssrf-user-input
		$a = wp_remote_get($url);
		// ok: wp-ssrf-user-input
		$b = wp_remote_get("https://api.example.test/v1/items/{$id}?x=1", array());
		// ok: wp-ssrf-user-input
		$c = wp_remote_get(self::API . '/v1/items/' . $id);
		// ok: wp-ssrf-user-input
		$d = wp_remote_get($this->base . '/v1/items/' . $id);
		// ok: wp-ssrf-user-input
		$e = wp_remote_get(add_query_arg(array('q' => $id), 'https://api.example.test/search'));
		// ok: wp-ssrf-user-input
		$f = wp_safe_remote_get($_GET['url']);
		// ok: wp-ssrf-user-input
		$g = wp_remote_post('https://api.example.test/v1', array('body' => $_POST));
		// ok: wp-ssrf-user-input
		$h = wp_remote_get(home_url('/x/' . $id));
		// ok: wp-ssrf-user-input
		$i = wp_remote_get(sprintf('%s/items/%s', $this->base, $id));
		// ok: wp-ssrf-user-input
		$j = wp_remote_get("{$this->base}/items/{$id}");
		$feeds = array('a' => 'https://a.example.test/', 'b' => 'https://b.example.test/');
		// ok: wp-ssrf-user-input
		$k = wp_remote_get($feeds[$request->get_param('feed')]);
		return array($a, $b, $c, $d, $e, $f, $g, $h, $i, $j);
	}
}

// ---- wp-tls-verify-off ----
function sb_tls($ch) {
	// ruleid: wp-tls-verify-off
	$a = wp_remote_get('https://api.example.test/', array('timeout' => 5, 'sslverify' => false));
	// ruleid: wp-tls-verify-off
	curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);
	// ruleid: wp-tls-verify-off
	curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 0);
	// ruleid: wp-tls-verify-off
	curl_setopt_array($ch, array(CURLOPT_URL => 'https://api.example.test/', CURLOPT_SSL_VERIFYPEER => false));
	$args = [
		'timeout' => 5,
		// ruleid: wp-tls-verify-off
		'sslverify' => false,
	];
	// ruleid: wp-tls-verify-off
	$args['sslverify'] = false;
	// ruleid: wp-tls-verify-off
	add_filter('https_ssl_verify', '__return_false');
	// ok: wp-tls-verify-off
	$args['sslverify'] = apply_filters('https_local_ssl_verify', false);
	// ok: wp-tls-verify-off
	$b = wp_remote_get('https://api.example.test/', array('sslverify' => true));
	// ok: wp-tls-verify-off
	curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, true);
	// ok: wp-tls-verify-off
	curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 2);
	return array($a, $b, $args);
}
