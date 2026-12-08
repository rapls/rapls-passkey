<?php
/**
 * The Pro launch-pricing notice: shown only in its window, only to an
 * administrator of a site without Pro, never beside the review request, and
 * gone for good for whoever closes it.
 *
 *   php tests/smoke-launch-notice.php
 *
 * @package RaplsPasskey
 */

namespace RaplsPasskey\Credentials {
	// The review request asks this how many passkeys exist.
	class CredentialRepository {
		public function count_all(): int {
			return (int) $GLOBALS['__passkeys'];
		}
	}
}

namespace {

// phpcs:disable

define( 'ABSPATH', __DIR__ . '/' );
define( 'DAY_IN_SECONDS', 86400 );

class Redirected extends \Exception {}

$GLOBALS['__opt']      = array( 'date_format' => 'F j, Y' );
$GLOBALS['__filters']  = array();
$GLOBALS['__meta']     = array();
$GLOBALS['__user']     = 1;
$GLOBALS['__caps']     = true;
$GLOBALS['__locale']   = 'en_US';
$GLOBALS['__tz']       = 'UTC';
$GLOBALS['__passkeys'] = 0;
$GLOBALS['__nonce_ok'] = true;
$GLOBALS['__get']      = array();

function apply_filters( $tag, $value, ...$args ) {
	return array_key_exists( $tag, $GLOBALS['__filters'] ) ? $GLOBALS['__filters'][ $tag ] : $value;
}
function add_action() {}
function get_option( $k, $d = false ) { return $GLOBALS['__opt'][ $k ] ?? $d; }
function update_option( $k, $v, $a = null ) { $GLOBALS['__opt'][ $k ] = $v; return true; }
function is_user_logged_in() { return true; }
function current_user_can( $c ) { return (bool) $GLOBALS['__caps']; }
function get_current_user_id() { return $GLOBALS['__user']; }
function get_user_meta( $u, $k, $single = false ) { return $GLOBALS['__meta'][ $u ][ $k ] ?? ''; }
function update_user_meta( $u, $k, $v ) { $GLOBALS['__meta'][ $u ][ $k ] = $v; return true; }
function get_user_locale() { return $GLOBALS['__locale']; }
function wp_date( $format, $ts ) {
	$d = new DateTime( '@' . $ts );
	$d->setTimezone( new DateTimeZone( $GLOBALS['__tz'] ) );
	return $d->format( $format );
}
function add_query_arg( $a, $b = null, $c = null ) {
	if ( is_array( $a ) ) {
		return $b . ( false === strpos( (string) $b, '?' ) ? '?' : '&' ) . http_build_query( $a );
	}
	return '/wp-admin/options-general.php?page=rapls-passkey&' . $a . '=' . $b;
}
function remove_query_arg( $keys ) { return '/wp-admin/options-general.php?page=rapls-passkey'; }
function wp_nonce_url( $u, $action = -1 ) { return $u . '&_wpnonce=n'; }
function check_admin_referer( $action ) {
	if ( ! $GLOBALS['__nonce_ok'] ) {
		throw new Redirected( 'nonce-fail' );
	}
	return true;
}
function wp_safe_redirect( $u ) { throw new Redirected( $u ); }
function sanitize_key( $s ) { return preg_replace( '/[^a-z0-9_\-]/', '', strtolower( (string) $s ) ); }
function wp_unslash( $v ) { return $v; }
function __( $t, $d = null ) { return $t; }
function esc_html( $t ) { return $t; }
function esc_html_e( $t, $d = null ) { echo $t; }
function esc_attr_e( $t, $d = null ) { echo $t; }
function esc_url( $u ) { return $u; }

require dirname( __DIR__ ) . '/src/Support/Utm.php';
require dirname( __DIR__ ) . '/src/Admin/ReviewPrompt.php';
require dirname( __DIR__ ) . '/src/Admin/LaunchNotice.php';

use RaplsPasskey\Admin\LaunchNotice;
use RaplsPasskey\Admin\ReviewPrompt;
use RaplsPasskey\Credentials\CredentialRepository;

$pass  = 0;
$failc = 0;
function check( $label, $cond ) {
	global $pass, $failc;
	echo ( $cond ? '  PASS  ' : '  FAIL  ' ) . $label . "\n";
	$cond ? $pass++ : $failc++;
}
function notice() {
	return new LaunchNotice( new ReviewPrompt( new CredentialRepository() ) );
}
function html() {
	ob_start();
	notice()->render();
	return (string) ob_get_clean();
}

// ── The window ───────────────────────────────────────────────────────────────
check( 'end is 2027-01-01 00:00 JST', '2026-12-31T15:00:00+00:00' === gmdate( 'c', LaunchNotice::END ) );
check( 'shown now (before the end)', '' !== html() );

$GLOBALS['__filters']['rapls_passkey_promo_launch_window'] = array( 'start' => 0, 'end' => time() - 1 );
check( 'hidden once the window has ended', '' === html() );
$GLOBALS['__filters']['rapls_passkey_promo_launch_window'] = array( 'start' => time() + 3600, 'end' => time() + 7200 );
check( 'hidden before the window starts', '' === html() );
$GLOBALS['__filters']['rapls_passkey_promo_launch_window'] = 'garbage';
check( 'a broken window filter falls back to the constant', '' !== html() );
unset( $GLOBALS['__filters']['rapls_passkey_promo_launch_window'] );

// ── The date shown ───────────────────────────────────────────────────────────
$GLOBALS['__tz'] = 'Asia/Tokyo';
check( 'Asia/Tokyo: December 31', false !== strpos( html(), 'ends on December 31, 2026.' ) );
$GLOBALS['__tz'] = 'UTC';
check( 'UTC: December 31 too', false !== strpos( html(), 'ends on December 31, 2026.' ) );
$GLOBALS['__opt']['date_format'] = 'Y年n月j日';
$GLOBALS['__tz']                 = 'Asia/Tokyo';
check( 'site date format is used, no time', false !== strpos( html(), 'ends on 2026年12月31日.' ) );
$GLOBALS['__opt']['date_format'] = 'F j, Y';
$GLOBALS['__tz']                 = 'UTC';

// ── Copy and link ────────────────────────────────────────────────────────────
$out = html();
check( 'second line lists Pro features', false !== strpos( $out, 'Cross-device QR sign-in, role-based passkey enforcement, recovery codes, and more.' ) );
check( 'no price in the notice', ! preg_match( '/[$¥€]|\d+\s*%|円/u', $out ) );
check( 'English admin: en page', false !== strpos( $out, 'https://raplsworks.com/rapls-passkey-pro-en/?utm_source=plugin&utm_medium=launch-notice&utm_campaign=rapls-passkey' ) );
$GLOBALS['__locale'] = 'ja';
check( 'Japanese admin: ja page with UTM', false !== strpos( html(), 'https://raplsworks.com/rapls-passkey-pro-ja/?utm_source=plugin&utm_medium=launch-notice&utm_campaign=rapls-passkey' ) );
$GLOBALS['__locale'] = 'en_US';
check( 'a close link with a nonce', false !== strpos( $out, 'rapls_pk_launch_dismiss=1&_wpnonce=' ) );
check( 'plain white card, no image', false !== strpos( $out, 'class="card ' ) && false === strpos( $out, '<img' ) );

// ── Who sees it ──────────────────────────────────────────────────────────────
$GLOBALS['__caps'] = false;
check( 'not without manage_options', '' === html() );
$GLOBALS['__caps'] = true;

$GLOBALS['__filters']['rapls_passkey_show_promo_notice'] = false;
check( 'the off filter hides it', '' === html() );
unset( $GLOBALS['__filters']['rapls_passkey_show_promo_notice'] );

$GLOBALS['__filters']['rapls_passkey/is_pro'] = true;
check( 'not with licensed Pro', '' === html() );
unset( $GLOBALS['__filters']['rapls_passkey/is_pro'] );

// ── Beside the review request ────────────────────────────────────────────────
$GLOBALS['__opt']['rapls_passkey_activated_at'] = gmdate( 'Y-m-d H:i:s', time() - 8 * DAY_IN_SECONDS );
$GLOBALS['__passkeys']                          = 1;
$review                                         = new ReviewPrompt( new CredentialRepository() );
check( 'review due: is_due() is true', true === $review->is_due() );
check( 'review due: launch notice stands back', '' === html() );
$GLOBALS['__opt']['rapls_passkey_review_prompt'] = 'done';
check( 'review answered: is_due() is false', false === $review->is_due() );
check( 'review answered: launch notice shows', '' !== html() );
unset( $GLOBALS['__opt']['rapls_passkey_review_prompt'] );
$GLOBALS['__passkeys'] = 0;
check( 'no passkey yet: review not due, notice shows', false === $review->is_due() && '' !== html() );

// ── Closing ──────────────────────────────────────────────────────────────────
$GLOBALS['__get'] = $_GET = array( 'rapls_pk_launch_dismiss' => '1', '_wpnonce' => 'n' );
$GLOBALS['__nonce_ok'] = false;
try { notice()->handle_dismiss(); $r = 'none'; } catch ( Redirected $e ) { $r = $e->getMessage(); }
check( 'bad nonce: refused, nothing stored', 'nonce-fail' === $r && '' === get_user_meta( 1, LaunchNotice::META, true ) );
$GLOBALS['__nonce_ok'] = true;
$GLOBALS['__caps']     = false;
try { notice()->handle_dismiss(); $r = 'none'; } catch ( Redirected $e ) { $r = $e->getMessage(); }
check( 'no manage_options: nothing stored', '' === get_user_meta( 1, LaunchNotice::META, true ) );
$GLOBALS['__caps'] = true;
try { notice()->handle_dismiss(); $r = 'none'; } catch ( Redirected $e ) { $r = $e->getMessage(); }
check( 'close: back to the settings screen', '/wp-admin/options-general.php?page=rapls-passkey' === $r );
check( 'close: stored in user meta', 1 === get_user_meta( 1, LaunchNotice::META, true ) );
check( 'closed: not shown to that user', '' === html() );
$GLOBALS['__user'] = 2;
check( 'another administrator still sees it', '' !== html() );
$_GET = array();
try { notice()->handle_dismiss(); $r = 'none'; } catch ( Redirected $e ) { $r = $e->getMessage(); }
check( 'no close argument: handler does nothing', 'none' === $r );

// ── Placement and cleanup (source checks) ────────────────────────────────────
$src      = (string) file_get_contents( dirname( __DIR__ ) . '/src/Admin/LaunchNotice.php' );
$settings = (string) file_get_contents( dirname( __DIR__ ) . '/src/Admin/SettingsPage.php' );
$uninst   = (string) file_get_contents( dirname( __DIR__ ) . '/uninstall.php' );
check( 'not hooked to admin_notices', false === strpos( $src, 'admin_notices' ) && false === strpos( $src, 'get_current_screen' ) );
check( 'no outside requests', ! preg_match( '/wp_remote_|file_get_contents|curl_/', $src ) );
$form_end = strrpos( $settings, '</form>' );
$call     = strpos( $settings, '$this->launch?->render()' );
check( 'drawn by the settings screen, after its forms', false !== $call && false !== $form_end && $call > $form_end );
check( 'drawn once, by the settings screen', 1 === substr_count( $settings, 'launch?->render()' ) );
check( 'uninstall clears the dismissals', false !== strpos( $uninst, "'rapls_passkey_promo_launch26_dismissed'" ) );

// Pro installed but its licence lapsed: is_pro is false, the constant is not.
define( 'RAPLS_PASSKEY_PRO_VERSION', '0.15.7' );
$GLOBALS['__user'] = 3;
check( 'not with Pro installed and its licence lapsed', '' === html() );

echo "\n  {$pass} passed, {$failc} failed\n";
exit( $failc ? 1 : 0 );
}
