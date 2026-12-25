<?php
/**
 * Child worker for parallel race checks. Started by tests/lab-tests.php with
 * a shared barrier directory so all processes call the plugin at once.
 *
 * Usage: php tests/race-worker.php check <user_id> <code>
 *        php tests/race-worker.php start <user_id>
 *
 * Env: SECONDSEAL_WP_LOAD (optional), SECONDSEAL_RACE_IP,
 *      SECONDSEAL_RACE_BARRIER, SECONDSEAL_RACE_INDEX.
 *
 * @package SecondSeal
 */

declare( strict_types=1 );

if ( 'cli' !== PHP_SAPI ) {
	exit( 1 );
}

$wp_load = getenv( 'SECONDSEAL_WP_LOAD' );
$wp_load = $wp_load ? $wp_load : dirname( __DIR__, 4 ) . '/wp-load.php';

if ( ! is_file( $wp_load ) ) {
	fwrite( STDERR, "Cannot find wp-load.php at {$wp_load}.\n" );
	exit( 1 );
}

$ip                      = (string) ( getenv( 'SECONDSEAL_RACE_IP' ) ?: '127.0.0.1' );
$_SERVER['REMOTE_ADDR']  = $ip;
$_SERVER['HTTP_HOST']    = '127.0.0.1';

require_once $wp_load;

add_filter(
	'secondseal_client_ip',
	static function () use ( $ip ): string {
		return $ip;
	}
);

$barrier = (string) getenv( 'SECONDSEAL_RACE_BARRIER' );

if ( '' !== $barrier ) {
	$index = (string) ( getenv( 'SECONDSEAL_RACE_INDEX' ) ?: '0' );
	file_put_contents( $barrier . '/ready-' . $index, '1' );
	$deadline = microtime( true ) + 30;

	while ( ! file_exists( $barrier . '/go' ) && microtime( true ) < $deadline ) {
		usleep( 1000 );
	}
}

$mode = isset( $argv[1] ) && is_string( $argv[1] ) ? $argv[1] : '';
$uid  = isset( $argv[2] ) ? (int) $argv[2] : 0;

if ( 'check' === $mode && $uid > 0 ) {
	$code = isset( $argv[3] ) ? (string) $argv[3] : '';
	echo secondseal_check_code( $uid, $code ) ? '1' : '0';
	exit( 0 );
}

if ( 'start' === $mode && $uid > 0 ) {
	$user = get_user_by( 'id', $uid );

	if ( ! $user instanceof WP_User ) {
		echo 'ERR:no_user';
		exit( 0 );
	}

	$result = secondseal_start_challenge( $user );
	echo is_wp_error( $result ) ? 'ERR:' . $result->get_error_code() : (string) $result;
	exit( 0 );
}

echo 'ERR:unknown_mode';
exit( 1 );
