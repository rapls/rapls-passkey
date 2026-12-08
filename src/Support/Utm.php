<?php
/**
 * Campaign tags on links to raplsworks.com.
 *
 * @package RaplsPasskey
 */

namespace RaplsPasskey\Support;

defined( 'ABSPATH' ) || exit;

/**
 * Adds utm_* parameters to a raplsworks.com link, so a visit that came from
 * inside the plugin can be told apart in the site's analytics.
 *
 * Nothing is sent anywhere: the tags are part of the link the administrator
 * chooses to follow, and they name only the place in the plugin the link sits
 * (never the site or the user). Use it for raplsworks.com links only — not for
 * WordPress.org, GitHub or anyone else's site — and not in the plugin header or
 * readme.txt, which WordPress.org shows as they are.
 */
final class Utm {

	/**
	 * Tag a link.
	 *
	 * @param string $url     raplsworks.com URL (an existing query string is kept).
	 * @param string $medium  Where the link sits: settings, plugin-row, launch-notice, ...
	 * @param string $content Optional: which of several links in the same place.
	 * @return string The URL, unescaped — pass it through esc_url() on output.
	 */
	public static function url( string $url, string $medium, string $content = '' ): string {
		$args = array(
			'utm_source'   => 'plugin',
			'utm_medium'   => $medium,
			'utm_campaign' => 'rapls-passkey',
		);
		if ( '' !== $content ) {
			$args['utm_content'] = $content;
		}
		return add_query_arg( $args, $url );
	}
}
