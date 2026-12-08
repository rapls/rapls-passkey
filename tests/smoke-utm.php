<?php
/**
 * Campaign tags on raplsworks.com links: the right values, an existing query
 * string kept, and only raplsworks.com links tagged.
 *
 *   php tests/smoke-utm.php
 *
 * @package RaplsPasskey
 */

// phpcs:disable

define( 'ABSPATH', __DIR__ . '/' );

// Same contract as WordPress's add_query_arg( array, url ) for these inputs.
function add_query_arg( $args, $url ) {
	$frag = '';
	if ( false !== ( $h = strpos( $url, '#' ) ) ) {
		$frag = substr( $url, $h );
		$url  = substr( $url, 0, $h );
	}
	return $url . ( false === strpos( $url, '?' ) ? '?' : '&' ) . http_build_query( $args ) . $frag;
}

require dirname( __DIR__ ) . '/src/Support/Utm.php';

use RaplsPasskey\Support\Utm;

$pass  = 0;
$failc = 0;
function check( $label, $cond ) {
	global $pass, $failc;
	echo ( $cond ? '  PASS  ' : '  FAIL  ' ) . $label . "\n";
	$cond ? $pass++ : $failc++;
}

check( 'source / medium / campaign', 'https://raplsworks.com/x/?utm_source=plugin&utm_medium=plugin-row&utm_campaign=rapls-passkey' === Utm::url( 'https://raplsworks.com/x/', 'plugin-row' ) );
check( 'content when given', 'https://raplsworks.com/x/?utm_source=plugin&utm_medium=settings&utm_campaign=rapls-passkey&utm_content=pro-card' === Utm::url( 'https://raplsworks.com/x/', 'settings', 'pro-card' ) );
check( 'an existing query string is kept', 'https://raplsworks.com/x/?lang=ja&utm_source=plugin&utm_medium=settings&utm_campaign=rapls-passkey' === Utm::url( 'https://raplsworks.com/x/?lang=ja', 'settings' ) );

// Every raplsworks.com link in the shipped code goes through Utm::url(), and
// nothing else does.
$root  = dirname( __DIR__ );
$files = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $root . '/src' ) );
$bare  = array();
$other = array();
foreach ( $files as $f ) {
	if ( 'php' !== $f->getExtension() ) {
		continue;
	}
	foreach ( file( (string) $f ) as $n => $line ) {
		if ( false !== strpos( $line, "'https://raplsworks.com/" ) && false === strpos( $line, 'Utm::url(' ) && false === strpos( $line, '? \'https://raplsworks.com/' ) && false === strpos( $line, ": 'https://raplsworks.com/" ) ) {
			$bare[] = basename( (string) $f ) . ':' . ( $n + 1 );
		}
		if ( preg_match( "/Utm::url\\(\\s*'https?:\\/\\/(?!raplsworks\\.com\\/)/", $line ) ) {
			$other[] = basename( (string) $f ) . ':' . ( $n + 1 );
		}
	}
}
check( 'no untagged raplsworks.com link in src/ (' . implode( ', ', $bare ) . ')', array() === $bare );
check( 'no other site is tagged (' . implode( ', ', $other ) . ')', array() === $other );

$header = (string) file_get_contents( $root . '/rapls-passkey.php' );
$readme = (string) file_get_contents( $root . '/readme.txt' );
check( 'plugin header is not tagged', false === strpos( $header, 'utm_' ) );
check( 'readme.txt is not tagged', false === strpos( $readme, 'utm_' ) );

echo "\n  {$pass} passed, {$failc} failed\n";
exit( $failc ? 1 : 0 );
