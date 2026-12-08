<?php
/**
 * Rapls Passkey Pro launch-pricing notice on this plugin's settings screen.
 *
 * @package RaplsPasskey
 */

namespace RaplsPasskey\Admin;

use RaplsPasskey\Support\Utm;

defined( 'ABSPATH' ) || exit;

/**
 * Tells the site's administrators, once, that Pro's launch pricing ends.
 *
 * WordPress.org guideline 11 shapes all of it. This is not an admin notice: the
 * settings screen calls render() itself, after its forms, so it cannot appear
 * on any other screen. It is a plain white card with two lines of text and one
 * link — no image, no countdown, and no price (the price lives on the page the
 * link opens, so the plugin can never show a stale one). Nothing is fetched
 * from outside the plugin. It is shown only until the window ends, each
 * administrator can close it for good, and a filter turns it off.
 *
 * It also stands back while the review request is due, so the two never
 * appear together, and it is not shown on a site that has Pro installed — even
 * with a lapsed licence, where the regular upgrade panel does come back.
 */
final class LaunchNotice {

	/** Launch pricing ends 2026-12-31T15:00:00Z (2027-01-01 00:00 JST). */
	public const END = 1798729200;

	/** user_meta key recording that the user closed the notice. */
	public const META = 'rapls_passkey_promo_launch26_dismissed';

	/** Query argument on the close link. */
	private const ARG = 'rapls_pk_launch_dismiss';

	/**
	 * @param ReviewPrompt $review The review request, to stand back while it is due.
	 */
	public function __construct( private ReviewPrompt $review ) {}

	/**
	 * Hook the close-link handler.
	 */
	public function register(): void {
		add_action( 'admin_init', array( $this, 'handle_dismiss' ) );
	}

	/**
	 * The window, after the filter, as ['start' => int, 'end' => int] (Unix time, UTC).
	 *
	 * @return array{start: int, end: int}
	 */
	public function window(): array {
		$default = array(
			'start' => 0,
			'end'   => self::END,
		);

		/**
		 * Filter the launch-notice window (Unix time, UTC). Used to test the
		 * notice without editing the constant.
		 *
		 * @param array $window ['start' => int, 'end' => int].
		 */
		$window = apply_filters( 'rapls_passkey_promo_launch_window', $default );
		if ( ! is_array( $window ) || ! isset( $window['start'], $window['end'] ) ) {
			return $default;
		}
		return array(
			'start' => (int) $window['start'],
			'end'   => (int) $window['end'],
		);
	}

	/**
	 * Is Pro on this site? Pro's own "is_pro" signal stops when its licence
	 * lapses; the constant does not, and a lapsed customer is still a customer.
	 *
	 * @return bool
	 */
	private function pro_installed(): bool {
		return defined( 'RAPLS_PASSKEY_PRO_VERSION' ) || (bool) apply_filters( 'rapls_passkey/is_pro', false );
	}

	/**
	 * Every condition for showing the notice.
	 *
	 * @return bool
	 */
	public function is_eligible(): bool {
		$window = $this->window();
		$now    = time();
		if ( $now < $window['start'] || $now >= $window['end'] ) {
			return false;
		}
		if ( ! is_user_logged_in() || ! current_user_can( 'manage_options' ) ) {
			return false;
		}
		if ( $this->pro_installed() ) {
			return false;
		}
		if ( get_user_meta( get_current_user_id(), self::META, true ) ) {
			return false;
		}
		if ( $this->review->is_due() ) {
			return false;
		}

		/**
		 * Filter whether the Pro launch notice is shown.
		 *
		 * @param bool $show Default true.
		 */
		return (bool) apply_filters( 'rapls_passkey_show_promo_notice', true );
	}

	/**
	 * admin_init: handle the close link. A link, not a form or AJAX, so it
	 * works without JavaScript and cannot nest inside the settings form.
	 */
	public function handle_dismiss(): void {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- the nonce is checked below.
		if ( ! isset( $_GET[ self::ARG ] ) ) {
			return;
		}
		check_admin_referer( self::ARG );
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}

		update_user_meta( get_current_user_id(), self::META, 1 );

		wp_safe_redirect( remove_query_arg( array( self::ARG, '_wpnonce' ) ) );
		exit;
	}

	/**
	 * Where "See Pro features" goes: the Japanese or English page by the
	 * administrator's own language, tagged so the visit can be told apart.
	 *
	 * @return string
	 */
	public function features_url(): string {
		$url = ( 0 === strpos( (string) get_user_locale(), 'ja' ) )
			? 'https://raplsworks.com/rapls-passkey-pro-ja/'
			: 'https://raplsworks.com/rapls-passkey-pro-en/';

		return Utm::url( $url, 'launch-notice' );
	}

	/**
	 * Print the notice, if it is eligible. Called by the settings screen, after
	 * its forms.
	 */
	public function render(): void {
		if ( ! $this->is_eligible() ) {
			return;
		}

		// The pricing ends when the window does; name the last day it applies,
		// in the site's own date format and timezone.
		$last = wp_date( (string) get_option( 'date_format' ), $this->window()['end'] - 60 );
		?>
		<div class="card rapls-passkey-launch-notice" style="max-width:none;margin-top:20px;position:relative">
			<a href="<?php echo esc_url( wp_nonce_url( add_query_arg( self::ARG, '1' ), self::ARG ) ); ?>"
				style="position:absolute;top:8px;right:12px;text-decoration:none;font-size:18px;line-height:1"
				aria-label="<?php esc_attr_e( 'Dismiss this notice', 'rapls-passkey' ); ?>">&times;</a>
			<p>
				<strong>
					<?php
					echo esc_html(
						sprintf(
							/* translators: %s: the last day of the launch pricing, as a date in the site's date format (e.g. "December 31, 2026"). */
							__( 'Rapls Passkey Pro launch pricing ends on %s.', 'rapls-passkey' ),
							(string) $last
						)
					);
					?>
				</strong>
			</p>
			<p><?php esc_html_e( 'Cross-device QR sign-in, role-based passkey enforcement, recovery codes, and more.', 'rapls-passkey' ); ?></p>
			<p>
				<a href="<?php echo esc_url( $this->features_url() ); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'See Pro features', 'rapls-passkey' ); ?></a>
			</p>
		</div>
		<?php
	}
}
