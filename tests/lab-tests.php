<?php
/**
 * WordPress integration checks for SecondSeal (run inside the lab container
 * with the PHP CLI, not through wp eval, so WP_CLI is not defined).
 *
 *   php /var/www/html/wp-content/plugins/secondseal/tests/lab-tests.php
 *
 * Covers SEC-01/02/03 plus regression checks for TOTP, backup codes, static
 * password, email OTP, XML-RPC, trusted devices and the wp-login.php flow.
 * Temporary users/transients are cleaned up; no external services are used.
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
	fwrite( STDERR, "Cannot find wp-load.php at {$wp_load}. Set SECONDSEAL_WP_LOAD.\n" );
	exit( 1 );
}

$_SERVER['REMOTE_ADDR'] = $_SERVER['REMOTE_ADDR'] ?? '127.0.0.1';
$_SERVER['HTTP_HOST']   = $_SERVER['HTTP_HOST'] ?? '127.0.0.1';

require_once $wp_load;

use SecondSeal\Admin\Admin as SecondSealAdmin;
use SecondSeal\Admin\Manager;
use SecondSeal\Auth;
use SecondSeal\Crypto;
use SecondSeal\Github_Updater;
use SecondSeal\Mailer;
use SecondSeal\Plugin;
use SecondSeal\Providers\Static_Provider;
use SecondSeal\Rate_Limiter;
use SecondSeal\Totp;
use SecondSeal\User;

$ss_results = array();
$ss_users   = array();
$ss_cookies = array();
$ss_mails   = array();
$ss_ip      = '198.51.100.1';

$GLOBALS['ss_test_users'] = array();

$GLOBALS['ss_current_ip'] = $ss_ip;

add_filter(
	'secondseal_client_ip',
	static function () {
		return isset( $GLOBALS['ss_current_ip'] ) ? (string) $GLOBALS['ss_current_ip'] : '127.0.0.1';
	}
);

// Never send real mail in tests.
add_filter(
	'pre_wp_mail',
	static function ( $return, $atts ) use ( &$ss_mails ) {
		$ss_mails[] = $atts;

		return true;
	},
	10,
	2
);

$check = static function ( string $name, bool $condition, string $detail = '' ) use ( &$ss_results ): void {
	$ss_results[] = array(
		'name'   => $name,
		'pass'   => $condition,
		'detail' => $detail,
	);
};

function ss_new_user( string $prefix, string $password = 'Test-Passw0rd!123', string $role = 'subscriber' ) {
	$login = $prefix . '_' . bin2hex( random_bytes( 4 ) );
	$email = $login . '@example.test';
	$id    = wp_insert_user(
		array(
			'user_login' => $login,
			'user_pass'  => $password,
			'user_email' => $email,
			'role'       => $role,
		)
	);

	if ( is_wp_error( $id ) ) {
		throw new RuntimeException( 'wp_insert_user failed: ' . $id->get_error_message() );
	}

	$user = get_user_by( 'id', (int) $id );
	$GLOBALS['ss_test_users'][] = (int) $id;

	return $user;
}

function ss_enable_totp( int $user_id, ?string $secret = null ): string {
	$secret = $secret ? $secret : Totp::generate_secret();
	User::set_secret( $user_id, $secret );
	User::add_method( $user_id, 'totp' );

	return $secret;
}

function ss_trust_cookie( \WP_User $user, ?int $expires = null ): string {
	$epoch   = User::ensure_trust_epoch( (int) $user->ID );
	$expires = $expires ?? ( time() + 3600 );
	$mac     = hash_hmac(
		'sha256',
		$user->ID . '|' . $expires,
		wp_salt( 'auth' ) . '|secondseal-trust|' . $epoch . '|' . $user->user_pass
	);

	return $user->ID . '|' . $expires . '|' . $mac;
}

function ss_invoke_private( $object, string $method, ...$args ) {
	$ref = new ReflectionMethod( $object, $method );
	$ref->setAccessible( true );

	return $ref->invoke( $object, ...$args );
}

function ss_http( string $url, array $post = array(), string $cookie_file = '', array $headers = array(), ?string $raw_body = null, string $cookie_header = '' ): array {
	$ch = curl_init( $url );

	if ( false === $ch ) {
		throw new RuntimeException( 'curl_init failed' );
	}

	$response_headers = array();

	curl_setopt( $ch, CURLOPT_RETURNTRANSFER, true );
	curl_setopt( $ch, CURLOPT_FOLLOWLOCATION, false );
	curl_setopt( $ch, CURLOPT_TIMEOUT, 15 );
	curl_setopt( $ch, CURLOPT_CONNECTTIMEOUT, 10 );

	if ( array() !== $headers ) {
		curl_setopt( $ch, CURLOPT_HTTPHEADER, $headers );
	}

	if ( '' !== $cookie_file ) {
		curl_setopt( $ch, CURLOPT_COOKIEFILE, $cookie_file );
		curl_setopt( $ch, CURLOPT_COOKIEJAR, $cookie_file );
	}

	if ( '' !== $cookie_header ) {
		curl_setopt( $ch, CURLOPT_COOKIE, $cookie_header );
	}

	if ( null !== $raw_body ) {
		curl_setopt( $ch, CURLOPT_POST, true );
		curl_setopt( $ch, CURLOPT_POSTFIELDS, $raw_body );
	} elseif ( array() !== $post ) {
		curl_setopt( $ch, CURLOPT_POST, true );
		curl_setopt( $ch, CURLOPT_POSTFIELDS, http_build_query( $post ) );
	}

	curl_setopt(
		$ch,
		CURLOPT_HEADERFUNCTION,
		static function ( $curl, $line ) use ( &$response_headers ) {
			$length = strlen( $line );
			$trim   = trim( $line );

			if ( '' !== $trim ) {
				$response_headers[] = $trim;
			}

			return $length;
		}
	);

	$body = curl_exec( $ch );
	$err  = curl_error( $ch );
	$code = (int) curl_getinfo( $ch, CURLINFO_RESPONSE_CODE );
	curl_close( $ch );

	if ( false === $body ) {
		throw new RuntimeException( 'curl failed: ' . $err );
	}

	$location = '';
	$set      = array();

	foreach ( $response_headers as $line ) {
		if ( 0 === stripos( $line, 'Location:' ) ) {
			$location = trim( substr( $line, 9 ) );
		}

		if ( 0 === stripos( $line, 'Set-Cookie:' ) ) {
			$set[] = trim( substr( $line, 11 ) );
		}
	}

	return array(
		'code'     => $code,
		'body'     => $body,
		'location' => $location,
		'set'      => $set,
	);
}

function ss_cookie_value( array $set_cookies, string $name ): string {
	foreach ( $set_cookies as $line ) {
		if ( 0 === strpos( $line, $name . '=' ) ) {
			$first = explode( ';', substr( $line, strlen( $name ) + 1 ), 2 )[0];

			return urldecode( $first );
		}
	}

	return '';
}

/**
 * Runs race-worker.php in N PHP CLI processes behind a file barrier.
 *
 * @param int      $count Number of children.
 * @param string[] $args  Worker args (mode, user id, code...).
 * @param string   $ip    Client IP every child reports for rate limits.
 * @return array<int, array{out: string, err: string, code: int}>
 */
function ss_parallel_workers( int $count, array $args, string $ip ): array {
	$barrier = rtrim( sys_get_temp_dir(), '/\\' ) . '/ss-race-' . bin2hex( random_bytes( 4 ) );

	if ( ! mkdir( $barrier, 0777, true ) && ! is_dir( $barrier ) ) {
		throw new RuntimeException( 'Could not create race barrier dir' );
	}

	$base_env = getenv();

	if ( ! is_array( $base_env ) ) {
		$base_env = array();
	}

	$base_env['SECONDSEAL_RACE_IP']      = $ip;
	$base_env['SECONDSEAL_RACE_BARRIER'] = $barrier;

	$worker = __DIR__ . '/race-worker.php';
	$procs  = array();
	$pipes  = array();

	for ( $i = 0; $i < $count; $i++ ) {
		$env = $base_env;
		$env['SECONDSEAL_RACE_INDEX'] = (string) $i;

		$cmd = escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $worker );

		foreach ( $args as $arg ) {
			$cmd .= ' ' . escapeshellarg( (string) $arg );
		}

		$desc  = array(
			0 => array( 'pipe', 'r' ),
			1 => array( 'pipe', 'w' ),
			2 => array( 'pipe', 'w' ),
		);
		$pipes_i = array();
		$proc    = proc_open( $cmd, $desc, $pipes_i, null, $env );

		if ( ! is_resource( $proc ) ) {
			throw new RuntimeException( 'Could not start race worker' );
		}

		fclose( $pipes_i[0] );
		$procs[ $i ] = $proc;
		$pipes[ $i ] = $pipes_i;
	}

	$deadline = microtime( true ) + 40;

	while ( microtime( true ) < $deadline ) {
		$ready = 0;

		for ( $i = 0; $i < $count; $i++ ) {
			if ( file_exists( $barrier . '/ready-' . $i ) ) {
				++$ready;
			}
		}

		if ( $ready >= $count ) {
			break;
		}

		usleep( 20000 );
	}

	file_put_contents( $barrier . '/go', '1' );

	$outputs = array();

	foreach ( $procs as $i => $proc ) {
		$out = stream_get_contents( $pipes[ $i ][1] );
		$err = stream_get_contents( $pipes[ $i ][2] );
		fclose( $pipes[ $i ][1] );
		fclose( $pipes[ $i ][2] );
		$code = proc_close( $proc );

		$outputs[ $i ] = array(
			'out'  => trim( (string) $out ),
			'err'  => trim( (string) $err ),
			'code' => (int) $code,
		);
	}

	foreach ( (array) glob( $barrier . '/*' ) as $file ) {
		@unlink( $file );
	}

	@rmdir( $barrier );

	return $outputs;
}

/**
 * Fires curl handles concurrently without following redirects.
 *
 * @param array<int, array{url: string, post?: array, cookie_header?: string}> $requests Requests.
 * @return array<int, array{code: int, body: string, location: string, set: string[]}>
 */
function ss_http_multi( array $requests ): array {
	$mh      = curl_multi_init();
	$handles = array();
	$headers = array();

	foreach ( $requests as $i => $request ) {
		$ch         = curl_init( $request['url'] );
		$headers[ $i ] = array();

		if ( false === $ch ) {
			throw new RuntimeException( 'curl_init failed' );
		}

		curl_setopt( $ch, CURLOPT_RETURNTRANSFER, true );
		curl_setopt( $ch, CURLOPT_FOLLOWLOCATION, false );
		curl_setopt( $ch, CURLOPT_TIMEOUT, 20 );
		curl_setopt( $ch, CURLOPT_CONNECTTIMEOUT, 10 );

		if ( ! empty( $request['post'] ) ) {
			curl_setopt( $ch, CURLOPT_POST, true );
			curl_setopt( $ch, CURLOPT_POSTFIELDS, http_build_query( $request['post'] ) );
		}

		if ( ! empty( $request['cookie_header'] ) ) {
			curl_setopt( $ch, CURLOPT_COOKIE, $request['cookie_header'] );
		}

		curl_setopt(
			$ch,
			CURLOPT_HEADERFUNCTION,
			static function ( $curl, $line ) use ( &$headers, $i ) {
				$trimmed = trim( $line );

				if ( '' !== $trimmed ) {
					$headers[ $i ][] = $trimmed;
				}

				return strlen( $line );
			}
		);

		curl_multi_add_handle( $mh, $ch );
		$handles[ $i ] = $ch;
	}

	do {
		$status = curl_multi_exec( $mh, $active );

		if ( $active ) {
			curl_multi_select( $mh, 0.2 );
		}
	} while ( $active && CURLM_OK === $status );

	$results = array();

	foreach ( $handles as $i => $ch ) {
		$body     = (string) curl_multi_getcontent( $ch );
		$code     = (int) curl_getinfo( $ch, CURLINFO_RESPONSE_CODE );
		$location = '';
		$set      = array();

		foreach ( $headers[ $i ] as $line ) {
			if ( 0 === stripos( $line, 'Location:' ) ) {
				$location = trim( substr( $line, 9 ) );
			}

			if ( 0 === stripos( $line, 'Set-Cookie:' ) ) {
				$set[] = trim( substr( $line, 11 ) );
			}
		}

		$results[ $i ] = array(
			'code'     => $code,
			'body'     => $body,
			'location' => $location,
			'set'      => $set,
		);

		curl_multi_remove_handle( $mh, $ch );
		curl_close( $ch );
	}

	curl_multi_close( $mh );

	return $results;
}

function ss_form_post( string $url, \WP_User $user, string $password, string $cookie_file, string $cookie_header = '' ): array {
	$get = ss_http( $url, array(), $cookie_file );

	if ( 200 !== $get['code'] ) {
		throw new RuntimeException( 'GET login failed: ' . $get['code'] );
	}

	return ss_http(
		$url,
		array(
			'log'         => $user->user_login,
			'pwd'         => $password,
			'wp-submit'   => 'Log In',
			'redirect_to' => 'http://127.0.0.1/wp-admin/',
			'testcookie'  => '1',
		),
		$cookie_file,
		array(),
		null,
		$cookie_header
	);
}

try {
	// ---------------------------------------------------------------------
	// Unit-ish checks inside WordPress (TOTP, Crypto, backup, static, email).
	// ---------------------------------------------------------------------
	$check( 'plugin active', class_exists( Auth::class ) && class_exists( Rate_Limiter::class ) );

	$secret = Totp::base32_encode( '12345678901234567890' );
	$check( 'TOTP RFC 6238 vector 59', '287082' === Totp::code( $secret, 59 ) );
	$check( 'TOTP RFC 6238 vector 1111111109', '081804' === Totp::code( $secret, 1111111109 ) );
	$check( 'TOTP RFC 6238 vector 20000000000', '353130' === Totp::code( $secret, 20000000000 ) );
	$raw = random_bytes( 20 );
	$check( 'TOTP Base32 round-trip (fixed input)', $raw === Totp::base32_decode( Totp::base32_encode( $raw ) ) );

	$crypto = \SecondSeal\Crypto::encrypt( 'JBSWY3DPEHPK3PXP' );
	$check( 'Crypto round-trip', 'JBSWY3DPEHPK3PXP' === \SecondSeal\Crypto::decrypt( $crypto ) );
	$check( 'Crypto rejects tamper', '' === \SecondSeal\Crypto::decrypt( substr( $crypto, 0, -4 ) . 'AAAA' ) );

	// Backup codes.
	$u_backup = ss_new_user( 'ss_backup' );
	ss_enable_totp( (int) $u_backup->ID );
	$backup_codes = User::generate_backup_codes( (int) $u_backup->ID );
	$check( 'backup generates 10 codes', 10 === count( $backup_codes ) );
	$first_backup = $backup_codes[0];
	$check( 'backup code works once', true === User::consume_backup_code( (int) $u_backup->ID, $first_backup ) );
	$check( 'backup code replay rejected', false === User::consume_backup_code( (int) $u_backup->ID, $first_backup ) );
	$check( 'backup remaining 9', 9 === User::remaining_backup_codes( (int) $u_backup->ID ) );

	// Static password provider.
	$u_static = ss_new_user( 'ss_static' );
	update_user_meta( (int) $u_static->ID, User::META_STATIC, wp_hash_password( 'second-static-pass' ) );
	User::add_method( (int) $u_static->ID, 'static' );
	$GLOBALS['ss_current_ip'] = '198.51.100.10';
	Rate_Limiter::clear( (int) $u_static->ID, '198.51.100.10' );
	$check( 'static password accepted', true === \SecondSeal\Providers::get( 'static' )->verify( (int) $u_static->ID, 'second-static-pass' ) );
	$check( 'static password rejected', false === \SecondSeal\Providers::get( 'static' )->verify( (int) $u_static->ID, 'wrong-static-pass' ) );

	// TOTP verify + replay protection through public API.
	$u_totp = ss_new_user( 'ss_totp' );
	$totp_secret = ss_enable_totp( (int) $u_totp->ID );
	$GLOBALS['ss_current_ip'] = '198.51.100.11';
	Rate_Limiter::clear( (int) $u_totp->ID, '198.51.100.11' );
	$totp_code = Totp::code( $totp_secret );
	$check( 'TOTP login code accepted', true === secondseal_check_code( (int) $u_totp->ID, $totp_code ) );
	$check( 'TOTP replay rejected', false === secondseal_check_code( (int) $u_totp->ID, $totp_code ) );
	Rate_Limiter::clear( (int) $u_totp->ID, '198.51.100.11' );

	// Email OTP send/verify (mocked wp_mail via pre_wp_mail).
	$u_email = ss_new_user( 'ss_email' );
	User::add_method( (int) $u_email->ID, 'email' );
	delete_transient( 'twofactor_wp_email_' . $u_email->ID );
	delete_transient( 'twofactor_wp_email_sends_' . $u_email->ID );
	$mail_before = count( $ss_mails );
	$check( 'email code sent', true === Mailer::send( $u_email, false ) );
	$last_mail = end( $ss_mails );
	$email_code = '';
	if ( preg_match( '/\b(\d{6})\b/', (string) ( $last_mail['message'] ?? '' ), $m ) ) {
		$email_code = $m[1];
	}
	$check( 'email code extracted from mail', 6 === strlen( $email_code ), 'mails=' . ( count( $ss_mails ) - $mail_before ) );
	$check( 'email code verified', true === Mailer::verify( (int) $u_email->ID, $email_code ) );
	$check( 'email reset attempts after verify', false === Mailer::verify( (int) $u_email->ID, $email_code ) );

	// Email cooldown survives code transient deletion (failed attempts).
	delete_transient( 'twofactor_wp_email_sends_' . $u_email->ID );
	add_filter( 'secondseal_email_cooldown', static function () { return 60; } );
	$check( 'email first send ok', true === Mailer::send( $u_email, true ) );
	$check( 'email immediate resend throttled', false === Mailer::send( $u_email, true ) && 'cooldown' === Mailer::last_error() );
	delete_transient( 'twofactor_wp_email_' . $u_email->ID );
	$check( 'email cooldown survives code deletion', false === Mailer::send( $u_email, false ) && 'cooldown' === Mailer::last_error() );
	remove_all_filters( 'secondseal_email_cooldown' );

	// Email max sends per window.
	delete_transient( 'twofactor_wp_email_' . $u_email->ID );
	delete_transient( 'twofactor_wp_email_sends_' . $u_email->ID );
	add_filter( 'secondseal_email_cooldown', static function () { return 0; } );
	add_filter( 'secondseal_email_max_sends', static function () { return 3; } );
	$sent_count = 0;
	for ( $i = 0; $i < 3; $i++ ) {
		if ( Mailer::send( $u_email, true ) ) {
			++$sent_count;
		}
	}
	$check( 'email sends up to max 3', 3 === $sent_count );
	$check( 'email max send blocked', false === Mailer::send( $u_email, true ) && 'limit' === Mailer::last_error() );
	$check( 'email max send wrapper blocked', false === secondseal_send_email_code( $u_email ) );
	remove_all_filters( 'secondseal_email_cooldown' );
	remove_all_filters( 'secondseal_email_max_sends' );
	delete_transient( 'twofactor_wp_email_' . $u_email->ID );
	delete_transient( 'twofactor_wp_email_sends_' . $u_email->ID );

	// ---------------------------------------------------------------------
	// SEC-01: centralized gate outside wp-login.php + integration hooks.
	// ---------------------------------------------------------------------
	$u_gate = ss_new_user( 'ss_gate' );
	$gate_secret = ss_enable_totp( (int) $u_gate->ID );
	$GLOBALS['ss_current_ip'] = '198.51.100.20';
	Rate_Limiter::clear( (int) $u_gate->ID, '198.51.100.20' );

	$result = wp_authenticate( $u_gate->user_login, 'Test-Passw0rd!123' );
	$check( 'SEC-01 wp_authenticate gated', is_wp_error( $result ) && 'secondseal_2fa_required' === $result->get_error_code(), is_wp_error( $result ) ? $result->get_error_code() : 'WP_User' );
	$data = is_wp_error( $result ) ? $result->get_error_data() : array();
	$check( 'SEC-01 gate error carries user_id/context', is_array( $data ) && (int) ( $data['user_id'] ?? 0 ) === (int) $u_gate->ID && 'web' === ( $data['context'] ?? '' ) );

	$login_count_before = did_action( 'wp_login' );
	$signon = wp_signon( array( 'user_login' => $u_gate->user_login, 'user_password' => 'Test-Passw0rd!123' ) );
	$check( 'SEC-01 wp_signon gated', is_wp_error( $signon ) && 'secondseal_2fa_required' === $signon->get_error_code() );
	$check( 'SEC-01 gated wp_signon did not fire wp_login', did_action( 'wp_login' ) === $login_count_before );

	// Cookie-only auth is not a password login and must not be blocked.
	$u_plain = ss_new_user( 'ss_plain' );
	$plain = wp_authenticate( $u_plain->user_login, 'Test-Passw0rd!123' );
	$check( 'SEC-01 non-2FA user still authenticates', $plain instanceof WP_User && (int) $plain->ID === (int) $u_plain->ID );
	$empty_auth = apply_filters( 'authenticate', null, '', '' );
	$check( 'SEC-01 empty credentials not gated', ! is_wp_error( $empty_auth ) || ! in_array( $empty_auth->get_error_code(), array( 'secondseal_2fa_required' ), true ) );

	// Trusted device cookie skips the gate (for this user only).
	$_COOKIE[ Auth::TRUST_COOKIE ] = ss_trust_cookie( $u_gate );
	$trusted_auth = wp_authenticate( $u_gate->user_login, 'Test-Passw0rd!123' );
	$check( 'SEC-01 valid trusted cookie skips gate', $trusted_auth instanceof WP_User && (int) $trusted_auth->ID === (int) $u_gate->ID );
	unset( $_COOKIE[ Auth::TRUST_COOKIE ] );

	// Explicit integration filter.
	add_filter(
		'secondseal_bypass_2fa_gate',
		static function ( $bypass, $user, $context ) {
			return true;
		},
		10,
		3
	);
	$bypassed = wp_authenticate( $u_gate->user_login, 'Test-Passw0rd!123' );
	$check( 'SEC-01 explicit bypass filter works', $bypassed instanceof WP_User && (int) $bypassed->ID === (int) $u_gate->ID );
	remove_all_filters( 'secondseal_bypass_2fa_gate' );

	// Inline custom form pattern: check code, then wp_authenticate in same request.
	$u_inline = ss_new_user( 'ss_inline' );
	$inline_secret = ss_enable_totp( (int) $u_inline->ID );
	$GLOBALS['ss_current_ip'] = '198.51.100.21';
	Rate_Limiter::clear( (int) $u_inline->ID, '198.51.100.21' );
	$first = wp_authenticate( $u_inline->user_login, 'Test-Passw0rd!123' );
	$check( 'SEC-01 inline first pass gated', is_wp_error( $first ) && 'secondseal_2fa_required' === $first->get_error_code() );
	$inline_ok = secondseal_check_code( (int) $u_inline->ID, Totp::code( $inline_secret ) );
	$second = wp_authenticate( $u_inline->user_login, 'Test-Passw0rd!123' );
	$check( 'SEC-01 inline check_code then authenticate works', $inline_ok && $second instanceof WP_User && (int) $second->ID === (int) $u_inline->ID );

	// Application password stays exempt.
	$u_app = ss_new_user( 'ss_app' );
	ss_enable_totp( (int) $u_app->ID );
	$created_app = WP_Application_Passwords::create_new_application_password( (int) $u_app->ID, array( 'name' => 'SecondSeal test' ) );
	$app_pass = is_array( $created_app ) ? $created_app[0] : '';
	add_filter( 'wp_is_application_passwords_available', '__return_true' );
	add_filter( 'application_password_is_api_request', '__return_true' );
	$GLOBALS['ss_current_ip'] = '198.51.100.22';
	Rate_Limiter::clear( (int) $u_app->ID, '198.51.100.22' );
	$app_auth = wp_authenticate( $u_app->user_login, $app_pass );
	$check( 'SEC-01 application password exempt', $app_auth instanceof WP_User && (int) $app_auth->ID === (int) $u_app->ID, is_wp_error( $app_auth ) ? $app_auth->get_error_code() : 'no-app-pass' );
	remove_all_filters( 'wp_is_application_passwords_available' );
	remove_all_filters( 'application_password_is_api_request' );

	// Challenge API for custom forms.
	$u_challenge = ss_new_user( 'ss_challenge' );
	ss_enable_totp( (int) $u_challenge->ID );
	$GLOBALS['ss_current_ip'] = '198.51.100.23';
	Rate_Limiter::clear( (int) $u_challenge->ID, '198.51.100.23' );
	$token1 = secondseal_start_challenge( $u_challenge, array( 'redirect' => 'http://127.0.0.1/', 'remember' => true ) );
	$token2 = secondseal_start_challenge( $u_challenge, array( 'redirect' => 'http://127.0.0.1/', 'remember' => false ) );
	$pending2 = get_transient( 'twofactor_wp_pending_' . hash( 'sha256', is_string( $token2 ) ? $token2 : '' ) );
	$check( 'SEC-01 start_challenge returns tokens', is_string( $token1 ) && is_string( $token2 ) && 64 === strlen( $token1 ) );
	$check( 'SEC-01 start_challenge stores redirect/remember', is_array( $pending2 ) && (int) $pending2['user_id'] === (int) $u_challenge->ID && 'http://127.0.0.1/' === $pending2['redirect'] && false === $pending2['remember'] );
	$check( 'SEC-01 new challenge invalidates old pending', false === get_transient( 'twofactor_wp_pending_' . hash( 'sha256', is_string( $token1 ) ? $token1 : '' ) ) );

	// ---------------------------------------------------------------------
	// SEC-02: trusted-device cookie revocation / epoch binding.
	// ---------------------------------------------------------------------
	$u_reset = ss_new_user( 'ss_reset' );
	ss_enable_totp( (int) $u_reset->ID );
	$GLOBALS['ss_current_ip'] = '198.51.100.30';
	Rate_Limiter::clear( (int) $u_reset->ID, '198.51.100.30' );
	$old_cookie = ss_trust_cookie( $u_reset );
	$_COOKIE[ Auth::TRUST_COOKIE ] = $old_cookie;
	$check( 'SEC-02 current trusted cookie valid', true === secondseal_is_trusted( $u_reset ) );
	$_COOKIE[ Auth::TRUST_COOKIE ] = $old_cookie . 'x';
	$check( 'SEC-02 tampered trusted cookie rejected', false === secondseal_is_trusted( $u_reset ) );
	$_COOKIE[ Auth::TRUST_COOKIE ] = ( (int) $u_reset->ID ) . '|' . ( time() - 10 ) . '|' . explode( '|', $old_cookie )[2];
	$check( 'SEC-02 expired trusted cookie rejected', false === secondseal_is_trusted( $u_reset ) );
	$_COOKIE[ Auth::TRUST_COOKIE ] = $old_cookie;

	$manager = new Manager();
	$_POST['twofactor_confirm'] = '1';
	$flag = ss_invoke_private( $manager, 'reset', $u_reset );
	unset( $_POST['twofactor_confirm'] );
	$check( 'SEC-02 manager reset revoked old cookie', 'reset' === $flag && ! User::is_enabled( (int) $u_reset->ID ) && false === secondseal_is_trusted( $u_reset ) );

	$u_disable = ss_new_user( 'ss_disable' );
	ss_enable_totp( (int) $u_disable->ID );
	$old_disable_cookie = ss_trust_cookie( $u_disable );
	$_COOKIE[ Auth::TRUST_COOKIE ] = $old_disable_cookie;
	$check( 'SEC-02 disable fixture trusted', true === secondseal_is_trusted( $u_disable ) );
	$flag = ss_invoke_private( $manager, 'disable', $u_disable, 'totp' );
	$check( 'SEC-02 disable revoked old cookie', 'disabled' === $flag && false === secondseal_is_trusted( $u_disable ) );

	$u_reenroll = ss_new_user( 'ss_reenroll' );
	$old_secret = ss_enable_totp( (int) $u_reenroll->ID );
	$old_reenroll_cookie = ss_trust_cookie( $u_reenroll );
	$_COOKIE[ Auth::TRUST_COOKIE ] = $old_reenroll_cookie;
	$check( 'SEC-02 re-enroll fixture trusted', true === secondseal_is_trusted( $u_reenroll ) );
	$new_secret = Totp::generate_secret();
	User::set_pending_secret( (int) $u_reenroll->ID, $new_secret );
	$_POST['twofactor_code'] = Totp::code( $new_secret );
	$flag = ss_invoke_private( $manager, 'confirm_totp', $u_reenroll );
	unset( $_POST['twofactor_code'] );
	$check( 'SEC-02 re-enroll revoked old cookie', 'enabled' === $flag && false === secondseal_is_trusted( $u_reenroll ) && $old_secret !== User::get_secret( (int) $u_reenroll->ID ) );

	// Targeted forget does not rotate the current (admin) user's epoch/cookie.
	$admin = get_users( array( 'role' => 'administrator', 'number' => 1 ) );
	$admin = is_array( $admin ) && isset( $admin[0] ) ? $admin[0] : ss_new_user( 'ss_admin' );
	$admin_id_before = (int) $admin->ID;
	$admin_cookie = ss_trust_cookie( $admin );
	$admin_epoch_before = User::get_trust_epoch( $admin_id_before );
	$u_target = ss_new_user( 'ss_target' );
	ss_enable_totp( (int) $u_target->ID );
	$target_cookie = ss_trust_cookie( $u_target );
	wp_set_current_user( $admin_id_before );
	$_COOKIE[ Auth::TRUST_COOKIE ] = $admin_cookie;
	Auth::forget_trusted( (int) $u_target->ID );
	$check( 'SEC-02 targeted forget leaves admin trust intact', $admin_epoch_before === User::get_trust_epoch( $admin_id_before ) && true === secondseal_is_trusted( $admin ) );
	$_COOKIE[ Auth::TRUST_COOKIE ] = $target_cookie;
	$check( 'SEC-02 targeted forget revokes target cookie', false === secondseal_is_trusted( $u_target ) );
	wp_set_current_user( 0 );
	unset( $_COOKIE[ Auth::TRUST_COOKIE ] );

	// Password change invalidates trusted devices.
	$u_passwd = ss_new_user( 'ss_passwd' );
	ss_enable_totp( (int) $u_passwd->ID );
	$cookie_passwd = ss_trust_cookie( $u_passwd );
	$_COOKIE[ Auth::TRUST_COOKIE ] = $cookie_passwd;
	$epoch_passwd = User::get_trust_epoch( (int) $u_passwd->ID );
	wp_set_password( 'New-Test-Passw0rd!999', (int) $u_passwd->ID );
	$u_passwd_fresh = get_user_by( 'id', (int) $u_passwd->ID );
	$check( 'SEC-02 password change rotates epoch', $epoch_passwd !== User::get_trust_epoch( (int) $u_passwd->ID ) );
	$check( 'SEC-02 password change rejects old cookie', false === secondseal_is_trusted( $u_passwd_fresh ) );
	unset( $_COOKIE[ Auth::TRUST_COOKIE ] );

	// ---------------------------------------------------------------------
	// SEC-03: rate limit / lockout for codes, pending starts, email resends.
	// ---------------------------------------------------------------------
	$u_limit = ss_new_user( 'ss_limit' );
	$limit_secret = ss_enable_totp( (int) $u_limit->ID );
	$limit_ip = '198.51.100.40';
	$GLOBALS['ss_current_ip'] = $limit_ip;
	Rate_Limiter::clear( (int) $u_limit->ID, $limit_ip );
	for ( $i = 0; $i < 5; $i++ ) {
		$ok = secondseal_check_code( (int) $u_limit->ID, '000000' );
		$check( 'SEC-03 wrong code attempt ' . ( $i + 1 ) . ' rejected', false === $ok );
	}
	$lock = Rate_Limiter::is_locked( (int) $u_limit->ID, $limit_ip );
	$check( 'SEC-03 lockout after 5 failures', $lock['locked'] && $lock['failures'] >= 5 && $lock['retry_after'] > 0 );
	$check( 'SEC-03 retry_after public helper', secondseal_retry_after( (int) $u_limit->ID ) > 0 );
	$check( 'SEC-03 correct code rejected while locked', false === secondseal_check_code( (int) $u_limit->ID, Totp::code( $limit_secret ) ) );
	$started_locked = secondseal_start_challenge( $u_limit );
	$check( 'SEC-03 start_challenge locked error', is_wp_error( $started_locked ) && 'secondseal_locked' === $started_locked->get_error_code() && (int) ( $started_locked->get_error_data()['retry_after'] ?? 0 ) > 0 );
	Rate_Limiter::clear( (int) $u_limit->ID, $limit_ip );
	$check( 'SEC-03 clear releases lock', 0 === secondseal_retry_after( (int) $u_limit->ID ) && true === secondseal_check_code( (int) $u_limit->ID, Totp::code( $limit_secret ) ) );

	// Per-IP cap across several users.
	$ip_shared = '198.51.100.42';
	$GLOBALS['ss_current_ip'] = $ip_shared;
	Rate_Limiter::clear( 0, $ip_shared );
	$ip_users = array();
	for ( $i = 0; $i < 3; $i++ ) {
		$ip_users[] = ss_new_user( 'ss_iplimit' );
		ss_enable_totp( (int) $ip_users[ $i ]->ID );
	}
	foreach ( array( 0 => 4, 1 => 4, 2 => 2 ) as $idx => $fails ) {
		for ( $j = 0; $j < $fails; $j++ ) {
			secondseal_check_code( (int) $ip_users[ $idx ]->ID, '000000' );
		}
	}
	$ip_lock = Rate_Limiter::is_locked( (int) $ip_users[0]->ID, $ip_shared );
	$check( 'SEC-03 per-IP lockout across users', $ip_lock['locked'] && 'ip' === $ip_lock['reason'] && $ip_lock['failures'] >= 10 );
	$check( 'SEC-03 per-IP lock blocks start_challenge', is_wp_error( secondseal_start_challenge( $ip_users[0] ) ) );
	Rate_Limiter::clear( 0, $ip_shared );
	foreach ( $ip_users as $u ) {
		Rate_Limiter::clear( (int) $u->ID );
	}

	// Pending challenge creation cap and one active pending per user.
	$u_challenge_cap = ss_new_user( 'ss_chalcap' );
	ss_enable_totp( (int) $u_challenge_cap->ID );
	$cap_ip = '198.51.100.41';
	$GLOBALS['ss_current_ip'] = $cap_ip;
	Rate_Limiter::clear( (int) $u_challenge_cap->ID, $cap_ip );
	delete_transient( 'twofactor_wp_challenge_user_' . $u_challenge_cap->ID );
	delete_transient( 'twofactor_wp_challenge_ip_' . hash( 'sha256', $cap_ip ) );
	add_filter( 'secondseal_challenge_user_attempts', static function () { return 2; } );
	$t1 = secondseal_start_challenge( $u_challenge_cap );
	$t2 = secondseal_start_challenge( $u_challenge_cap );
	$t3 = secondseal_start_challenge( $u_challenge_cap );
	$check( 'SEC-03 challenge cap blocks third start', is_string( $t1 ) && is_string( $t2 ) && is_wp_error( $t3 ) && 'secondseal_rate_limited' === $t3->get_error_code() );
	remove_all_filters( 'secondseal_challenge_user_attempts' );
	$check( 'SEC-03 one active pending transient stored', is_string( get_transient( 'twofactor_wp_pending_active_' . $u_challenge_cap->ID ) ) );
	$check( 'SEC-03 previous pending token invalidated', false === get_transient( 'twofactor_wp_pending_' . hash( 'sha256', is_string( $t1 ) ? $t1 : '' ) ) );

	// Pending flow uses 5 tries/5 min unchanged (tested via HTTP below too).

	// ---------------------------------------------------------------------
	// Regression: HTTP wp-login.php flow, trusted cookie revocation, lockout,
	// XML-RPC policy.
	// ---------------------------------------------------------------------
	Rate_Limiter::clear( 0, '127.0.0.1' );

	// Regression: wp-login.php without 2FA still logs in normally.
	$u_http_plain = ss_new_user( 'ss_http_plain' );
	$cookie_plain = tempnam( sys_get_temp_dir(), 'ss-cookie-' );
	$ss_cookies[] = $cookie_plain;
	$plain_login   = ss_form_post( 'http://127.0.0.1/wp-login.php', $u_http_plain, 'Test-Passw0rd!123', $cookie_plain );
	$check( 'HTTP wp-login no-2FA user logs in without verify step', 302 === $plain_login['code'] && false === strpos( $plain_login['location'], 'step=verify' ) && false === strpos( $plain_login['location'], 'twofactor=' ) );

	$u_http = ss_new_user( 'ss_http' );
	$http_secret = ss_enable_totp( (int) $u_http->ID );
	$cookie_file = tempnam( sys_get_temp_dir(), 'ss-cookie-' );
	$ss_cookies[] = $cookie_file;

	$login_post = ss_form_post( 'http://127.0.0.1/wp-login.php', $u_http, 'Test-Passw0rd!123', $cookie_file );
	$check( 'HTTP wp-login password redirects to verify step', 302 === $login_post['code'] && false !== strpos( $login_post['location'], 'step=verify' ) );

	$verify_page = ss_http( 'http://127.0.0.1/wp-login.php?step=verify', array(), $cookie_file );
	$check( 'HTTP verify page renders', 200 === $verify_page['code'] && false !== strpos( $verify_page['body'], 'twofactorform' ) );

	$bad_code = ss_http( 'http://127.0.0.1/wp-login.php?step=verify', array( 'twofactor_code' => '000000' ), $cookie_file );
	$check( 'HTTP wrong code re-renders form', 200 === $bad_code['code'] && false !== strpos( $bad_code['body'], 'twofactorform' ) );

	// Use a fresh pending because the wrong code added one failure.
	$u_http = ss_new_user( 'ss_http_ok' );
	$http_secret = ss_enable_totp( (int) $u_http->ID );
	Rate_Limiter::clear( (int) $u_http->ID, '127.0.0.1' );
	$cookie_file2 = tempnam( sys_get_temp_dir(), 'ss-cookie-' );
	$ss_cookies[] = $cookie_file2;
	$login_post = ss_form_post( 'http://127.0.0.1/wp-login.php', $u_http, 'Test-Passw0rd!123', $cookie_file2 );
	$verify_ok = ss_http( 'http://127.0.0.1/wp-login.php?step=verify', array( 'twofactor_code' => Totp::code( $http_secret ), 'twofactor_remember' => '1' ), $cookie_file2 );
	$trusted_value = ss_cookie_value( $verify_ok['set'], Auth::TRUST_COOKIE );
	$check( 'HTTP correct TOTP finishes login', 302 === $verify_ok['code'] && false === strpos( $verify_ok['location'], 'step=verify' ) && false === strpos( $verify_ok['location'], 'twofactor=' ) );
	$check( 'HTTP login sets trusted cookie', '' !== $trusted_value );
	$admin_page = ss_http( 'http://127.0.0.1/wp-admin/', array(), $cookie_file2 );
	$check( 'HTTP authenticated cookie reaches wp-admin', in_array( $admin_page['code'], array( 200, 302 ), true ) && false === strpos( $admin_page['location'], 'wp-login.php' ) );

	// Trusted cookie skips step before reset.
	$cookie_file3 = tempnam( sys_get_temp_dir(), 'ss-cookie-' );
	$ss_cookies[] = $cookie_file3;
	$ss_http_trusted_before = ss_form_post( 'http://127.0.0.1/wp-login.php', $u_http, 'Test-Passw0rd!123', $cookie_file3, Auth::TRUST_COOKIE . '=' . rawurlencode( $trusted_value ) );
	$check( 'HTTP trusted cookie skips step before reset', 302 === $ss_http_trusted_before['code'] && false === strpos( $ss_http_trusted_before['location'], 'step=verify' ) );

	// Reset revokes the old cookie even in the same HTTP flow.
	Auth::forget_trusted( (int) $u_http->ID );
	$cookie_file4 = tempnam( sys_get_temp_dir(), 'ss-cookie-' );
	$ss_cookies[] = $cookie_file4;
	$after_reset_login = ss_form_post( 'http://127.0.0.1/wp-login.php', $u_http, 'Test-Passw0rd!123', $cookie_file4, Auth::TRUST_COOKIE . '=' . rawurlencode( $trusted_value ) );
	$check( 'HTTP old trusted cookie rejected after reset', 302 === $after_reset_login['code'] && false !== strpos( $after_reset_login['location'], 'step=verify' ) );

	// Full 5 wrong codes then new password login is blocked (no fresh pending).
	$u_lock = ss_new_user( 'ss_httplock' );
	ss_enable_totp( (int) $u_lock->ID );
	Rate_Limiter::clear( (int) $u_lock->ID, '127.0.0.1' );
	$cookie_lock = tempnam( sys_get_temp_dir(), 'ss-cookie-' );
	$ss_cookies[] = $cookie_lock;
	$lock_login = ss_form_post( 'http://127.0.0.1/wp-login.php', $u_lock, 'Test-Passw0rd!123', $cookie_lock );
	$statuses   = array();
	$last_post  = array();
	for ( $i = 0; $i < 5; $i++ ) {
		$last_post  = ss_http( 'http://127.0.0.1/wp-login.php?step=verify', array( 'twofactor_code' => '000000' ), $cookie_lock );
		$statuses[] = $last_post['code'];
	}
	$check( 'HTTP 5 wrong codes: 4 renders then too_many redirect', array( 200, 200, 200, 200, 302 ) === $statuses && false !== strpos( $last_post['location'], 'twofactor=too_many' ) );
	$cookie_lock2 = tempnam( sys_get_temp_dir(), 'ss-cookie-' );
	$ss_cookies[] = $cookie_lock2;
	$relogin = ss_form_post( 'http://127.0.0.1/wp-login.php', $u_lock, 'Test-Passw0rd!123', $cookie_lock2 );
	$check( 'HTTP password restart blocked by lockout', 302 === $relogin['code'] && false !== strpos( $relogin['location'], 'twofactor=locked' ) && false === strpos( $relogin['location'], 'step=verify' ) );
	Rate_Limiter::clear( (int) $u_lock->ID, '127.0.0.1' );

	// XML-RPC: no-2FA user allowed; 2FA user password refused.
	$u_xml_plain = ss_new_user( 'ss_xmlplain' );
	$u_xml_2fa   = ss_new_user( 'ss_xml2fa' );
	ss_enable_totp( (int) $u_xml_2fa->ID );
	$xml_body = static function ( string $login, string $password ): string {
		$safe_login = htmlspecialchars( $login, ENT_XML1 );
		$safe_pass  = htmlspecialchars( $password, ENT_XML1 );

		return '<?xml version="1.0"?><methodCall><methodName>wp.getUsersBlogs</methodName><params><param><value><string>' . $safe_login . '</string></value></param><param><value><string>' . $safe_pass . '</string></value></param></params></methodCall>';
	};
	$xml_ok = ss_http( 'http://127.0.0.1/xmlrpc.php', array(), '', array( 'Content-Type: text/xml' ), $xml_body( $u_xml_plain->user_login, 'Test-Passw0rd!123' ) );
	$check( 'XML-RPC non-2FA user authenticates', 200 === $xml_ok['code'] && false !== strpos( $xml_ok['body'], 'blogName' ) && false === strpos( $xml_ok['body'], '<fault>' ) );
	$xml_blocked = ss_http( 'http://127.0.0.1/xmlrpc.php', array(), '', array( 'Content-Type: text/xml' ), $xml_body( $u_xml_2fa->user_login, 'Test-Passw0rd!123' ) );
	$check( 'XML-RPC 2FA password refused', 200 === $xml_blocked['code'] && false !== strpos( $xml_blocked['body'], '<fault>' ) );

	// ---------------------------------------------------------------------
	// Admin switches: require reminder policy + enforce_roles scope/filter.
	// ---------------------------------------------------------------------
	$all_roles    = array_keys( wp_roles()->get_names() );
	$orig_require = (string) Plugin::option( 'require', 'none' );
	update_option( Plugin::OPTION, array( 'require' => 'none', 'enforce_roles' => $all_roles ) );

	$u_switch_plain = ss_new_user( 'ss_switch_plain' );
	$u_switch_2fa   = ss_new_user( 'ss_switch_2fa' );
	$switch_secret  = ss_enable_totp( (int) $u_switch_2fa->ID );
	$GLOBALS['ss_current_ip'] = '198.51.100.60';
	Rate_Limiter::clear( (int) $u_switch_2fa->ID, '198.51.100.60' );

	// require=none: no-2FA user logs in without coercion; 2FA user still needs code.
	$check( 'switch require option stored none', 'none' === Plugin::option( 'require', '' ) );
	$auth_plain_none = wp_authenticate( $u_switch_plain->user_login, 'Test-Passw0rd!123' );
	$check( 'require=none: no-2FA user authenticates', $auth_plain_none instanceof WP_User && (int) $auth_plain_none->ID === (int) $u_switch_plain->ID );
	$auth_2fa_none = wp_authenticate( $u_switch_2fa->user_login, 'Test-Passw0rd!123' );
	$check( 'require=none: enrolled user still requires 2FA', is_wp_error( $auth_2fa_none ) && 'secondseal_2fa_required' === $auth_2fa_none->get_error_code() );

	$cookie_switch_plain = tempnam( sys_get_temp_dir(), 'ss-cookie-' );
	$ss_cookies[] = $cookie_switch_plain;
	$switch_plain_login = ss_form_post( 'http://127.0.0.1/wp-login.php', $u_switch_plain, 'Test-Passw0rd!123', $cookie_switch_plain );
	$check( 'HTTP require=none: no-2FA login passes', 302 === $switch_plain_login['code'] && false === strpos( $switch_plain_login['location'], 'step=verify' ) && false === strpos( $switch_plain_login['location'], 'twofactor=' ) );

	$cookie_switch_2fa = tempnam( sys_get_temp_dir(), 'ss-cookie-' );
	$ss_cookies[] = $cookie_switch_2fa;
	$switch_2fa_login = ss_form_post( 'http://127.0.0.1/wp-login.php', $u_switch_2fa, 'Test-Passw0rd!123', $cookie_switch_2fa );
	$check( 'HTTP require=none: enrolled user redirects to verify', 302 === $switch_2fa_login['code'] && false !== strpos( $switch_2fa_login['location'], 'step=verify' ) );

	// Reminder policy: none/all/administrators change wp-admin reminders only.
	wp_set_current_user( (int) $u_switch_plain->ID );
	ob_start();
	( new SecondSealAdmin() )->maybe_nudge();
	$nudge_none = ob_get_clean();
	$check( 'require=none: no reminder for unenrolled user', '' === trim( $nudge_none ) );

	update_option( Plugin::OPTION, array( 'require' => 'all', 'enforce_roles' => $all_roles ) );
	$GLOBALS['ss_current_ip'] = '198.51.100.61';
	Rate_Limiter::clear( (int) $u_switch_2fa->ID, '198.51.100.61' );
	wp_set_current_user( (int) $u_switch_plain->ID );
	ob_start();
	( new SecondSealAdmin() )->maybe_nudge();
	$nudge_all = ob_get_clean();
	$check( 'require=all: reminder shown to unenrolled user', false !== strpos( $nudge_all, 'recommends two-factor authentication' ) );
	$auth_plain_all = wp_authenticate( $u_switch_plain->user_login, 'Test-Passw0rd!123' );
	$check( 'require=all: unenrolled user is not hard-locked', $auth_plain_all instanceof WP_User );

	update_option( Plugin::OPTION, array( 'require' => 'administrators', 'enforce_roles' => $all_roles ) );
	wp_set_current_user( (int) $u_switch_plain->ID );
	ob_start();
	( new SecondSealAdmin() )->maybe_nudge();
	$nudge_admins_sub = ob_get_clean();
	$check( 'require=administrators: subscriber gets no reminder', '' === trim( $nudge_admins_sub ) );
	$u_switch_admin = ss_new_user( 'ss_switch_admin', 'Test-Passw0rd!123', 'administrator' );
	wp_set_current_user( (int) $u_switch_admin->ID );
	ob_start();
	( new SecondSealAdmin() )->maybe_nudge();
	$nudge_admins_admin = ob_get_clean();
	$check( 'require=administrators: admin role gets reminder', false !== strpos( $nudge_admins_admin, 'recommends two-factor authentication' ) );
	wp_set_current_user( 0 );

	// Default all roles enforced: subscriber and administrator opt-in both gated.
	update_option( Plugin::OPTION, array( 'require' => 'none', 'enforce_roles' => $all_roles ) );
	$u_scope_sub = ss_new_user( 'ss_scope_sub' );
	ss_enable_totp( (int) $u_scope_sub->ID );
	$u_scope_admin = ss_new_user( 'ss_scope_admin', 'Test-Passw0rd!123', 'administrator' );
	ss_enable_totp( (int) $u_scope_admin->ID );
	$GLOBALS['ss_current_ip'] = '198.51.100.62';
	Rate_Limiter::clear( (int) $u_scope_sub->ID, '198.51.100.62' );
	Rate_Limiter::clear( (int) $u_scope_admin->ID, '198.51.100.62' );
	$scope_sub_auth   = wp_authenticate( $u_scope_sub->user_login, 'Test-Passw0rd!123' );
	$scope_admin_auth = wp_authenticate( $u_scope_admin->user_login, 'Test-Passw0rd!123' );
	$check( 'default roles scope: subscriber with 2FA gated', is_wp_error( $scope_sub_auth ) && 'secondseal_2fa_required' === $scope_sub_auth->get_error_code() );
	$check( 'default roles scope: administrator opt-in still gated', is_wp_error( $scope_admin_auth ) && 'secondseal_2fa_required' === $scope_admin_auth->get_error_code() );

	// Admin switch: subscribers excluded -> they log in with password only; admins stay enforced.
	update_option( Plugin::OPTION, array( 'require' => 'none', 'enforce_roles' => array( 'administrator' ) ) );
	$check( 'role switch: subscriber reported 2FA off', false === secondseal_is_enabled( (int) $u_scope_sub->ID ) && array() === secondseal_methods( (int) $u_scope_sub->ID ) );
	$auth_sub_excluded = wp_authenticate( $u_scope_sub->user_login, 'Test-Passw0rd!123' );
	$check( 'role switch: excluded subscriber authenticates without code', $auth_sub_excluded instanceof WP_User && (int) $auth_sub_excluded->ID === (int) $u_scope_sub->ID );
	$auth_admin_excluded = wp_authenticate( $u_scope_admin->user_login, 'Test-Passw0rd!123' );
	$check( 'role switch: administrator still gated', is_wp_error( $auth_admin_excluded ) && 'secondseal_2fa_required' === $auth_admin_excluded->get_error_code() );

	$cookie_scope_sub = tempnam( sys_get_temp_dir(), 'ss-cookie-' );
	$ss_cookies[] = $cookie_scope_sub;
	$scope_sub_login = ss_form_post( 'http://127.0.0.1/wp-login.php', $u_scope_sub, 'Test-Passw0rd!123', $cookie_scope_sub );
	$check( 'HTTP role switch: excluded subscriber wp-login passes without code', 302 === $scope_sub_login['code'] && false === strpos( $scope_sub_login['location'], 'step=verify' ) );

	$flag_role = ss_invoke_private( $manager, 'enable', $u_scope_sub, 'email' );
	$check( 'role switch: enabling method blocked for excluded role', 'role_disabled' === $flag_role && false === User::has_method( (int) $u_scope_sub->ID, 'email' ) );

	// Empty role list disables enforcement for everyone.
	update_option( Plugin::OPTION, array( 'require' => 'none', 'enforce_roles' => array() ) );
	$auth_admin_none = wp_authenticate( $u_scope_admin->user_login, 'Test-Passw0rd!123' );
	$check( 'role switch: empty roles disables even administrator', $auth_admin_none instanceof WP_User && (int) $auth_admin_none->ID === (int) $u_scope_admin->ID );

	// secondseal_enforce_roles filter overrides the stored role list.
	update_option( Plugin::OPTION, array( 'require' => 'none', 'enforce_roles' => $all_roles ) );
	add_filter(
		'secondseal_enforce_roles',
		static function ( array $roles ): array {
			return array_values( array_intersect( $roles, array( 'subscriber' ) ) );
		}
	);
	$GLOBALS['ss_current_ip'] = '198.51.100.63';
	Rate_Limiter::clear( (int) $u_scope_admin->ID, '198.51.100.63' );
	Rate_Limiter::clear( (int) $u_scope_sub->ID, '198.51.100.63' );
	$filter_admin_auth = wp_authenticate( $u_scope_admin->user_login, 'Test-Passw0rd!123' );
	$filter_sub_auth   = wp_authenticate( $u_scope_sub->user_login, 'Test-Passw0rd!123' );
	$check( 'SEC-01 enforce_roles filter excludes administrator', $filter_admin_auth instanceof WP_User );
	$check( 'SEC-01 enforce_roles filter still gates subscriber', is_wp_error( $filter_sub_auth ) && 'secondseal_2fa_required' === $filter_sub_auth->get_error_code() );
	remove_all_filters( 'secondseal_enforce_roles' );

	// Settings form sanitizer: selected roles, empty selection (all unchecked), preserve when only require changes.
	$admin_settings = new SecondSealAdmin();
	$saved_roles    = $admin_settings->sanitize( array( 'require' => 'none', 'enforce_roles_submitted' => '1', 'enforce_roles' => array( 'subscriber', 'unknown_role' ) ) );
	$saved_empty    = $admin_settings->sanitize( array( 'require' => 'all', 'enforce_roles_submitted' => '1' ) );
	$check( 'settings sanitize keeps only valid selected roles', array( 'subscriber' ) === ( $saved_roles['enforce_roles'] ?? null ) && 'none' === ( $saved_roles['require'] ?? '' ) );
	$check( 'settings sanitize stores empty selection explicitly', array() === ( $saved_empty['enforce_roles'] ?? null ) && 'all' === ( $saved_empty['require'] ?? '' ) );

	// Restore the original reminder policy with safe default all roles.
	update_option( Plugin::OPTION, array( 'require' => $orig_require, 'enforce_roles' => $all_roles ) );
	$preserved = $admin_settings->sanitize( array( 'require' => 'administrators' ) );
	$check( 'settings sanitize preserves roles on require-only update', $all_roles === ( $preserved['enforce_roles'] ?? null ) );
	$check( 'admin switch restored default all roles', $all_roles === Plugin::enforced_roles() );

	// ---------------------------------------------------------------------
	// 0.1.4 fixes: BLUE-01 fail-closed, R-02/R-03/R-05, BLUE-07, R-07,
	// BLUE-03/04, R-08, R-01/BLUE-02 parallel races, uninstall.
	// ---------------------------------------------------------------------
	wp_set_current_user( 0 );
	$ss_count_ones = static function ( array $outputs ): int {
		$n = 0;

		foreach ( $outputs as $row ) {
			if ( '1' === $row['out'] ) {
				++$n;
			}
		}

		return $n;
	};

	// BLUE-01 / R-06: fail-closed when stored data cannot be decrypted.
	$u_corrupt = ss_new_user( 'ss_corrupt' );
	ss_enable_totp( (int) $u_corrupt->ID );
	update_user_meta( (int) $u_corrupt->ID, User::META_SECRET, 'v1:' . base64_encode( str_repeat( 'A', 40 ) ) ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode
	$GLOBALS['ss_current_ip'] = '198.51.101.1';
	Rate_Limiter::clear( (int) $u_corrupt->ID, '198.51.101.1' );
	$config_hook_hits = 0;
	add_action(
		'secondseal_config_error',
		static function () use ( &$config_hook_hits ): void {
			++$config_hook_hits;
		},
		10,
		3
	);
	$auth_corrupt = wp_authenticate( $u_corrupt->user_login, 'Test-Passw0rd!123' );
	$check( 'BLUE-01 corrupt TOTP secret fails closed (config_error)', is_wp_error( $auth_corrupt ) && 'secondseal_config_error' === $auth_corrupt->get_error_code(), is_wp_error( $auth_corrupt ) ? $auth_corrupt->get_error_code() : 'WP_User' );
	$check( 'BLUE-01 config error hook fired without secrets', $config_hook_hits >= 1 );
	$check( 'BLUE-01 corrupt method not silently reported off-only', false === secondseal_is_enabled( (int) $u_corrupt->ID ) && array( 'totp' ) === User::broken_methods( (int) $u_corrupt->ID ) );
	$start_corrupt = secondseal_start_challenge( $u_corrupt );
	$check( 'BLUE-01 start_challenge refuses broken config', is_wp_error( $start_corrupt ) && 'secondseal_config_error' === $start_corrupt->get_error_code() );
	$check( 'BLUE-01 check_code refuses broken config', false === secondseal_check_code( (int) $u_corrupt->ID, '123456' ) );
	remove_all_actions( 'secondseal_config_error' );

	$u_plain_meta = ss_new_user( 'ss_plainmeta' );
	ss_enable_totp( (int) $u_plain_meta->ID );
	update_user_meta( (int) $u_plain_meta->ID, User::META_SECRET, 'plain:' . base64_encode( 'JBSWY3DPEHPK3PXP' ) ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode
	$GLOBALS['ss_current_ip'] = '198.51.101.2';
	Rate_Limiter::clear( (int) $u_plain_meta->ID, '198.51.101.2' );
	$auth_plain_meta = wp_authenticate( $u_plain_meta->user_login, 'Test-Passw0rd!123' );
	$check( 'R-06 plain: secret meta rejected fail-closed', is_wp_error( $auth_plain_meta ) && 'secondseal_config_error' === $auth_plain_meta->get_error_code() && '' === Crypto::decrypt( 'plain:' . base64_encode( 'x' ), 'secret:1' ) ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode

	// R-06 legacy v1 is read-only migrated to user-bound v2 on first read.
	$u_legacy = ss_new_user( 'ss_legacy' );
	$legacy_secret = Totp::generate_secret();
	$legacy_iv     = random_bytes( 12 );
	$legacy_tag    = '';
	$legacy_raw    = openssl_encrypt( $legacy_secret, 'aes-256-gcm', hash( 'sha256', wp_salt( 'auth' ) . '|secondseal', true ), OPENSSL_RAW_DATA, $legacy_iv, $legacy_tag );
	update_user_meta( (int) $u_legacy->ID, User::META_SECRET, 'v1:' . base64_encode( $legacy_iv . $legacy_tag . $legacy_raw ) ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode
	User::add_method( (int) $u_legacy->ID, 'totp' );
	$check( 'R-06 legacy v1 decrypts and migrates to v2', $legacy_secret === User::get_secret( (int) $u_legacy->ID ) && 0 === strpos( (string) get_user_meta( (int) $u_legacy->ID, User::META_SECRET, true ), 'v2:' ) );
	$GLOBALS['ss_current_ip'] = '198.51.101.3';
	Rate_Limiter::clear( (int) $u_legacy->ID, '198.51.101.3' );
	$check( 'R-06 migrated legacy secret still verifies now', true === secondseal_check_code( (int) $u_legacy->ID, Totp::code( $legacy_secret ) ) );
	$check( 'R-06 stored new secret is v2 with AAD context', 0 === strpos( (string) get_user_meta( (int) $u_legacy->ID, User::META_SECRET, true ), 'v2:' ) );

	// R-02: enrollment TOTP slice is consumed and cannot be replayed.
	$u_enroll = ss_new_user( 'ss_enroll' );
	$enroll_secret = Totp::generate_secret();
	$check( 'R-02 pending secret stored encrypted with TTL payload', true === User::set_pending_secret( (int) $u_enroll->ID, $enroll_secret ) && false === strpos( (string) get_user_meta( (int) $u_enroll->ID, User::META_PENDING, true ), $enroll_secret ) );
	$enroll_code = Totp::code( $enroll_secret );
	$flag_enroll = ss_invoke_private( $manager, 'confirm_totp', $u_enroll, array( 'twofactor_code' => $enroll_code ) );
	$check( 'R-02 confirm_totp enables TOTP', 'enabled' === $flag_enroll && User::is_enabled( (int) $u_enroll->ID ) && '' === (string) get_user_meta( (int) $u_enroll->ID, User::META_PENDING, true ) );
	$GLOBALS['ss_current_ip'] = '198.51.101.4';
	Rate_Limiter::clear( (int) $u_enroll->ID, '198.51.101.4' );
	$check( 'R-02 enrollment code rejected for login replay', false === secondseal_check_code( (int) $u_enroll->ID, $enroll_code ) );
	$stored_display = get_transient( 'twofactor_wp_backup_' . $u_enroll->ID );
	$pulled_codes   = User::pull_display_codes( (int) $u_enroll->ID );
	$check( 'R-03 backup display transient is encrypted, never plaintext codes', is_string( $stored_display ) && 0 === strpos( $stored_display, 'v2:' ) && 10 === count( $pulled_codes ) && false === strpos( $stored_display, (string) $pulled_codes[0] ) );
	$check( 'R-03 backup display transient is one-time read', false === get_transient( 'twofactor_wp_backup_' . $u_enroll->ID ) && array() === User::pull_display_codes( (int) $u_enroll->ID ) );

	// R-03 / BLUE-05: disable and re-enroll invalidate/rotate codes and state.
	$u_disable_clean = ss_new_user( 'ss_disableclean' );
	ss_enable_totp( (int) $u_disable_clean->ID );
	$old_backup_codes = User::generate_backup_codes( (int) $u_disable_clean->ID );
	User::store_display_codes( (int) $u_disable_clean->ID, $old_backup_codes );
	$GLOBALS['ss_current_ip'] = '198.51.101.5';
	Rate_Limiter::clear( (int) $u_disable_clean->ID, '198.51.101.5' );
	$disable_token = secondseal_start_challenge( $u_disable_clean );
	$flag_disable  = ss_invoke_private( $manager, 'disable', $u_disable_clean, 'totp' );
	$check( 'R-03 disable last method removes backup codes and encrypted transient', 'disabled' === $flag_disable && 0 === User::remaining_backup_codes( (int) $u_disable_clean->ID ) && false === get_transient( 'twofactor_wp_backup_' . $u_disable_clean->ID ) );
	$check( 'R-03 disable last method clears pending challenge', is_string( $disable_token ) && false === get_transient( 'twofactor_wp_pending_' . hash( 'sha256', $disable_token ) ) && false === get_transient( 'twofactor_wp_pending_active_' . $u_disable_clean->ID ) );
	$check( 'R-03 old backup code rejected after disable', false === secondseal_check_code( (int) $u_disable_clean->ID, $old_backup_codes[0] ) );
	$check( 'R-03 backup codes cannot be generated without an enabled method', 'not_enabled' === ss_invoke_private( $manager, 'new_backup_codes', $u_disable_clean ) );

	$u_email_clean = ss_new_user( 'ss_emailclean' );
	User::add_method( (int) $u_email_clean->ID, 'email' );
	delete_transient( 'twofactor_wp_email_' . $u_email_clean->ID );
	delete_transient( 'twofactor_wp_email_sends_' . $u_email_clean->ID );
	Mailer::send( $u_email_clean, true );
	$email_clean_mail = end( $ss_mails );
	$email_clean_code = '';
	if ( preg_match( '/\b(\d{6})\b/', (string) ( $email_clean_mail['message'] ?? '' ), $m_email ) ) {
		$email_clean_code = $m_email[1];
	}
	ss_invoke_private( $manager, 'disable', $u_email_clean, 'email' );
	$check( 'BLUE-05 disable email clears code and send history transients', '' !== $email_clean_code && false === get_transient( 'twofactor_wp_email_' . $u_email_clean->ID ) && false === get_transient( 'twofactor_wp_email_sends_' . $u_email_clean->ID ) );
	User::add_method( (int) $u_email_clean->ID, 'email' );
	$GLOBALS['ss_current_ip'] = '198.51.101.6';
	Rate_Limiter::clear( (int) $u_email_clean->ID, '198.51.101.6' );
	$check( 'BLUE-05 old email code rejected after disable/re-enable', false === secondseal_check_code( (int) $u_email_clean->ID, $email_clean_code ) );

	$u_reenroll = ss_new_user( 'ss_reenroll2' );
	ss_enable_totp( (int) $u_reenroll->ID );
	$reenroll_old_codes = User::generate_backup_codes( (int) $u_reenroll->ID );
	$reenroll_secret    = Totp::generate_secret();
	User::set_pending_secret( (int) $u_reenroll->ID, $reenroll_secret );
	$flag_reenroll = ss_invoke_private( $manager, 'confirm_totp', $u_reenroll, array( 'twofactor_code' => Totp::code( $reenroll_secret ) ) );
	$new_display_codes = User::pull_display_codes( (int) $u_reenroll->ID );
	$check( 'R-03 re-enrollment rotates backup codes', 'enabled' === $flag_reenroll && 10 === User::remaining_backup_codes( (int) $u_reenroll->ID ) && 10 === count( $new_display_codes ) && false === User::consume_backup_code( (int) $u_reenroll->ID, $reenroll_old_codes[0] ) );

	$u_no_method = ss_new_user( 'ss_nomethod' );
	$orphan_codes = User::generate_backup_codes( (int) $u_no_method->ID );
	$GLOBALS['ss_current_ip'] = '198.51.101.7';
	Rate_Limiter::clear( (int) $u_no_method->ID, '198.51.101.7' );
	$check( 'R-03 backup code rejected when no method is enabled', false === secondseal_check_code( (int) $u_no_method->ID, $orphan_codes[0] ) );

	// R-04 / BLUE-09: per-target edit_user meta cap + higher-privilege guard.
	$delegated_role = 'ss_delegated_' . bin2hex( random_bytes( 3 ) );
	add_role( $delegated_role, 'Delegated', array( 'read' => true, 'edit_users' => true ) );
	$u_delegated = ss_new_user( 'ss_delegated', 'Test-Passw0rd!123', $delegated_role );
	$u_adm_target = ss_new_user( 'ss_admintarget', 'Test-Passw0rd!123', 'administrator' );
	$u_sub_target = ss_new_user( 'ss_subtarget' );
	wp_set_current_user( (int) $u_delegated->ID );
	$check( 'R-04 delegated role can edit_users but not manage administrator target', current_user_can( 'edit_users' ) && false === Manager::can_manage_user( (int) $u_adm_target->ID ) );
	$row_admin  = ( new SecondSealAdmin() )->user_row_actions( array(), $u_adm_target );
	$row_sub    = ( new SecondSealAdmin() )->user_row_actions( array(), $u_sub_target );
	$check( 'R-04 user row action hidden for higher-privilege target', ! isset( $row_admin['twofactor_wp'] ) && true === Manager::can_manage_user( (int) $u_sub_target->ID ) );
	wp_set_current_user( (int) $u_adm_target->ID );
	$check( 'R-04 administrator can manage subscriber target', true === Manager::can_manage_user( (int) $u_sub_target->ID ) );
	$row_sub_admin = ( new SecondSealAdmin() )->user_row_actions( array(), $u_sub_target );
	$check( 'R-04 user row action shown when allowed', isset( $row_sub_admin['twofactor_wp'] ) );
	wp_set_current_user( 0 );
	remove_role( $delegated_role );

	// R-05 / BLUE-08: re-auth for sensitive changes and static policy.
	$u_reauth = ss_new_user( 'ss_reauth' );
	ss_enable_totp( (int) $u_reauth->ID );
	wp_set_current_user( (int) $u_reauth->ID );
	$check( 'R-05 sensitive actions require reauth', Manager::requires_reauth( 'enable' ) && Manager::requires_reauth( 'confirm_totp' ) && Manager::requires_reauth( 'disable' ) && Manager::requires_reauth( 'backup' ) && Manager::requires_reauth( 'reset' ) && false === Manager::requires_reauth( 'forget_device' ) );
	$check( 'R-05 reauth validates current password', false === Manager::check_reauth( (int) $u_reauth->ID, '' ) && false === Manager::check_reauth( (int) $u_reauth->ID, 'wrong-password' ) && true === Manager::check_reauth( (int) $u_reauth->ID, 'Test-Passw0rd!123' ) );
	$flag_reauth = ss_invoke_private( $manager, 'process', $u_reauth, 'disable', 'totp', 'profile', array() );
	$check( 'R-05 disable without password refused', 'reauth_failed' === $flag_reauth && User::is_enabled( (int) $u_reauth->ID ) );
	$flag_reauth2 = ss_invoke_private( $manager, 'process', $u_reauth, 'disable', 'totp', 'profile', array( 'twofactor_password' => 'wrong' ) );
	$check( 'R-05 disable with wrong password refused', 'reauth_failed' === $flag_reauth2 && User::is_enabled( (int) $u_reauth->ID ) );
	$flag_reauth3 = ss_invoke_private( $manager, 'process', $u_reauth, 'disable', 'totp', 'profile', array( 'twofactor_password' => 'Test-Passw0rd!123' ) );
	$check( 'R-05 disable with current password succeeds', 'disabled' === $flag_reauth3 && false === User::is_enabled( (int) $u_reauth->ID ) );

	$u_static_policy = ss_new_user( 'ss_staticpolicy' );
	$check( 'R-05 static rejects whitespace-only', 'whitespace_password' === Static_Provider::validate_password( str_repeat( ' ', 8 ), $u_static_policy ) && 'whitespace_password' === Static_Provider::validate_password( 'valid pass 123', $u_static_policy ) );
	$check( 'R-05 static rejects short and >72 bytes', 'weak_password' === Static_Provider::validate_password( 'short123456', $u_static_policy ) && 'long_password' === Static_Provider::validate_password( str_repeat( 'a', 73 ), $u_static_policy ) );
	$check( 'R-05 static rejects same as account password', 'static_equals_account' === Static_Provider::validate_password( 'Test-Passw0rd!123', $u_static_policy ) );
	$check( 'R-05 static accepts 12+ chars <=72 bytes', '' === Static_Provider::validate_password( 'valid-static-pass-123', $u_static_policy ) );
	$flag_static_bad = ss_invoke_private( $manager, 'process', $u_static_policy, 'enable', 'static', 'profile', array( 'twofactor_password' => 'Test-Passw0rd!123', 'twofactor_static' => str_repeat( ' ', 12 ) ) );
	$check( 'R-05 static whitespace refused through handler', 'whitespace_password' === $flag_static_bad && '' === (string) get_user_meta( (int) $u_static_policy->ID, User::META_STATIC, true ) );
	$flag_static_ok = ss_invoke_private( $manager, 'process', $u_static_policy, 'enable', 'static', 'profile', array( 'twofactor_password' => 'Test-Passw0rd!123', 'twofactor_static' => 'valid-static-pass-123' ) );
	$check( 'R-05 static valid password enabled with reauth', 'enabled' === $flag_static_ok && true === \SecondSeal\Providers::get( 'static' )->verify( (int) $u_static_policy->ID, 'valid-static-pass-123' ) );
	wp_set_current_user( 0 );

	// BLUE-07: trusted cookie opt-in, TTL configurable, logout hook.
	$check( 'BLUE-07 trust window defaults to 30 days', 30 === Auth::trust_days() );
	$check( 'BLUE-07 logout clears current trust cookie hook', false !== has_action( 'wp_logout', array( Auth::class, 'clear_trust_cookie' ) ) );
	$u_trust_noopt = ss_new_user( 'ss_trustnoopt' );
	$trust_noopt_secret = ss_enable_totp( (int) $u_trust_noopt->ID );
	Rate_Limiter::clear( (int) $u_trust_noopt->ID, '127.0.0.1' );
	$cookie_noopt = tempnam( sys_get_temp_dir(), 'ss-cookie-' );
	$ss_cookies[] = $cookie_noopt;
	ss_form_post( 'http://127.0.0.1/wp-login.php', $u_trust_noopt, 'Test-Passw0rd!123', $cookie_noopt );
	$verify_noopt = ss_http( 'http://127.0.0.1/wp-login.php?step=verify', array( 'twofactor_code' => Totp::code( $trust_noopt_secret ) ), $cookie_noopt );
	$check( 'BLUE-07 verification without opt-in sets no trusted cookie', 302 === $verify_noopt['code'] && false === strpos( $verify_noopt['location'], 'step=verify' ) && '' === ss_cookie_value( $verify_noopt['set'], Auth::TRUST_COOKIE ) );
	$u_trust_opt = ss_new_user( 'ss_trustopt' );
	$trust_opt_secret = ss_enable_totp( (int) $u_trust_opt->ID );
	Rate_Limiter::clear( (int) $u_trust_opt->ID, '127.0.0.1' );
	$cookie_opt = tempnam( sys_get_temp_dir(), 'ss-cookie-' );
	$ss_cookies[] = $cookie_opt;
	ss_form_post( 'http://127.0.0.1/wp-login.php', $u_trust_opt, 'Test-Passw0rd!123', $cookie_opt );
	$verify_opt = ss_http( 'http://127.0.0.1/wp-login.php?step=verify', array( 'twofactor_code' => Totp::code( $trust_opt_secret ), 'twofactor_remember' => '1' ), $cookie_opt );
	$trust_opt_value = ss_cookie_value( $verify_opt['set'], Auth::TRUST_COOKIE );
	$trust_opt_parts = explode( '|', $trust_opt_value );
	$trust_opt_exp   = isset( $trust_opt_parts[1] ) ? (int) $trust_opt_parts[1] : 0;
	$check( 'BLUE-07 opt-in issues trusted cookie for ~30 days (not 90)', '' !== $trust_opt_value && ( $trust_opt_exp - time() ) > 29 * DAY_IN_SECONDS && ( $trust_opt_exp - time() ) <= 30 * DAY_IN_SECONDS + 60 );
	add_filter( 'secondseal_trust_days', static function (): int { return 0; } );
	$check( 'BLUE-07 trust days filter can disable trust', 0 === Auth::trust_days() );
	$u_trust_disabled = ss_new_user( 'ss_trustdisabled' );
	ss_enable_totp( (int) $u_trust_disabled->ID );
	$_COOKIE[ Auth::TRUST_COOKIE ] = ss_trust_cookie( $u_trust_disabled );
	$check( 'BLUE-07 trust_days=0 invalidates existing trusted cookies', false === secondseal_is_trusted( $u_trust_disabled ) );
	unset( $_COOKIE[ Auth::TRUST_COOKIE ] );
	remove_all_filters( 'secondseal_trust_days' );

	// R-07: role-scope change rotates trust epochs / old cookie rejected.
	$u_roletrust = ss_new_user( 'ss_roletrust' );
	ss_enable_totp( (int) $u_roletrust->ID );
	$role_cookie = ss_trust_cookie( $u_roletrust );
	$_COOKIE[ Auth::TRUST_COOKIE ] = $role_cookie;
	$epoch_before = User::get_trust_epoch( (int) $u_roletrust->ID );
	$check( 'R-07 role-trust fixture valid', true === secondseal_is_trusted( $u_roletrust ) );
	update_option( Plugin::OPTION, array( 'require' => 'none', 'enforce_roles' => array_values( array_diff( $all_roles, array( 'subscriber' ) ) ) ) );
	$check( 'R-07 changing enforce_roles rotates trust epoch', $epoch_before !== User::get_trust_epoch( (int) $u_roletrust->ID ) );
	$check( 'R-07 old trusted cookie rejected after role exclusion', false === secondseal_is_trusted( $u_roletrust ) );
	update_option( Plugin::OPTION, array( 'require' => $orig_require, 'enforce_roles' => $all_roles ) );
	$check( 'R-07 old trusted cookie rejected after role restore', false === secondseal_is_trusted( $u_roletrust ) );
	unset( $_COOKIE[ Auth::TRUST_COOKIE ] );

	// BLUE-03: successful check clears both user and IP counters.
	$u_clear_ip = ss_new_user( 'ss_clearip' );
	$clear_secret = ss_enable_totp( (int) $u_clear_ip->ID );
	$clear_ip = '198.51.101.8';
	$GLOBALS['ss_current_ip'] = $clear_ip;
	Rate_Limiter::clear( (int) $u_clear_ip->ID, $clear_ip );
	secondseal_check_code( (int) $u_clear_ip->ID, '000000' );
	secondseal_check_code( (int) $u_clear_ip->ID, '000001' );
	$before_clear = Rate_Limiter::is_locked( (int) $u_clear_ip->ID, $clear_ip );
	$clear_ok = secondseal_check_code( (int) $u_clear_ip->ID, Totp::code( $clear_secret ) );
	$after_clear = Rate_Limiter::is_locked( (int) $u_clear_ip->ID, $clear_ip );
	$check( 'BLUE-03 success clears user and IP failure counters', $before_clear['failures'] >= 2 && true === $clear_ok && 0 === $after_clear['failures'] && false === $after_clear['locked'] && false === get_transient( 'twofactor_wp_rl_ip_' . hash( 'sha256', $clear_ip ) ) );

	// BLUE-04: admin reset clears rate-limit/challenge/pending/backup state.
	$u_reset_state = ss_new_user( 'ss_resetstate' );
	ss_enable_totp( (int) $u_reset_state->ID );
	$reset_ip = '198.51.101.9';
	$GLOBALS['ss_current_ip'] = $reset_ip;
	Rate_Limiter::clear( (int) $u_reset_state->ID, $reset_ip );
	secondseal_check_code( (int) $u_reset_state->ID, '000000' );
	$reset_token = secondseal_start_challenge( $u_reset_state );
	User::generate_backup_codes( (int) $u_reset_state->ID );
	User::store_display_codes( (int) $u_reset_state->ID, array( 'AAAA-BBBB' ) );
	$flag_reset_state = ss_invoke_private( $manager, 'reset', $u_reset_state, array( 'twofactor_confirm' => '1' ) );
	$check(
		'BLUE-04 reset clears rate, challenge, pending, backup and display state',
		'reset' === $flag_reset_state
			&& false === get_transient( 'twofactor_wp_rl_user_' . $u_reset_state->ID )
			&& false === get_transient( 'twofactor_wp_challenge_user_' . $u_reset_state->ID )
			&& is_string( $reset_token ) && false === get_transient( 'twofactor_wp_pending_' . hash( 'sha256', $reset_token ) )
			&& false === get_transient( 'twofactor_wp_pending_active_' . $u_reset_state->ID )
			&& false === get_transient( 'twofactor_wp_backup_' . $u_reset_state->ID )
			&& 0 === User::remaining_backup_codes( (int) $u_reset_state->ID )
	);

	// R-08: pending secret TTL and legacy pending cleanup.
	$u_pttl = ss_new_user( 'ss_pttl' );
	$check( 'R-08 fresh pending secret readable', true === User::set_pending_secret( (int) $u_pttl->ID, 'PENDING-FRESH-SECRET' ) && 'PENDING-FRESH-SECRET' === User::get_pending_secret( (int) $u_pttl->ID ) );
	$expired_payload = wp_json_encode( array( 'secret' => 'PENDING-OLD-SECRET', 'created_at' => time() - User::PENDING_TTL - 10 ) );
	update_user_meta( (int) $u_pttl->ID, User::META_PENDING, Crypto::encrypt( (string) $expired_payload, 'pending:' . $u_pttl->ID ) );
	$check( 'R-08 expired pending secret cleared', '' === User::get_pending_secret( (int) $u_pttl->ID ) && '' === (string) get_user_meta( (int) $u_pttl->ID, User::META_PENDING, true ) );
	update_user_meta( (int) $u_pttl->ID, User::META_PENDING, Crypto::encrypt( 'LEGACY-PENDING', 'pending:' . $u_pttl->ID ) );
	$check( 'R-08 legacy pending secret without TTL cleared', '' === User::get_pending_secret( (int) $u_pttl->ID ) && '' === (string) get_user_meta( (int) $u_pttl->ID, User::META_PENDING, true ) );

	// R-01 / BLUE-02: parallel worker race tests (12 processes, barrier).
	$u_race_totp = ss_new_user( 'ss_racetotp' );
	$race_totp_secret = ss_enable_totp( (int) $u_race_totp->ID );
	$race_ip = '198.51.101.20';
	$GLOBALS['ss_current_ip'] = $race_ip;
	Rate_Limiter::clear( (int) $u_race_totp->ID, $race_ip );
	$race_totp_code = Totp::code( $race_totp_secret );
	$race_totp_out  = ss_parallel_workers( 12, array( 'check', (string) $u_race_totp->ID, $race_totp_code ), $race_ip );
	$race_totp_ones = $ss_count_ones( $race_totp_out );
	$check( 'R-01 12 parallel identical TOTP codes accepted exactly once', 1 === $race_totp_ones, 'accepted=' . $race_totp_ones . ' out=' . implode( ',', array_column( $race_totp_out, 'out' ) ) );

	$u_race_backup = ss_new_user( 'ss_racebackup' );
	ss_enable_totp( (int) $u_race_backup->ID );
	$race_backup_codes = User::generate_backup_codes( (int) $u_race_backup->ID );
	$race_backup_code  = $race_backup_codes[0];
	$GLOBALS['ss_current_ip'] = $race_ip;
	Rate_Limiter::clear( (int) $u_race_backup->ID, $race_ip );
	$race_backup_out  = ss_parallel_workers( 12, array( 'check', (string) $u_race_backup->ID, $race_backup_code ), $race_ip );
	$race_backup_ones = $ss_count_ones( $race_backup_out );
	$check( 'R-01 12 parallel identical backup codes accepted exactly once', 1 === $race_backup_ones && 9 === User::remaining_backup_codes( (int) $u_race_backup->ID ), 'accepted=' . $race_backup_ones . ' remaining=' . User::remaining_backup_codes( (int) $u_race_backup->ID ) );

	$u_race_email = ss_new_user( 'ss_raceemail' );
	User::add_method( (int) $u_race_email->ID, 'email' );
	delete_transient( 'twofactor_wp_email_' . $u_race_email->ID );
	delete_transient( 'twofactor_wp_email_sends_' . $u_race_email->ID );
	Mailer::send( $u_race_email, true );
	$race_email_mail = end( $ss_mails );
	$race_email_code = '';
	if ( preg_match( '/\b(\d{6})\b/', (string) ( $race_email_mail['message'] ?? '' ), $m_race_email ) ) {
		$race_email_code = $m_race_email[1];
	}
	$GLOBALS['ss_current_ip'] = $race_ip;
	Rate_Limiter::clear( (int) $u_race_email->ID, $race_ip );
	$race_email_out  = ss_parallel_workers( 12, array( 'check', (string) $u_race_email->ID, $race_email_code ), $race_ip );
	$race_email_ones = $ss_count_ones( $race_email_out );
	$check( 'R-01 12 parallel identical email codes accepted exactly once', 6 === strlen( $race_email_code ) && 1 === $race_email_ones && false === \SecondSeal\Atomic::fresh_transient( 'twofactor_wp_email_' . $u_race_email->ID ), 'accepted=' . $race_email_ones );

	$u_race_wrong = ss_new_user( 'ss_racewrong' );
	ss_enable_totp( (int) $u_race_wrong->ID );
	$wrong_ip = '198.51.101.21';
	$GLOBALS['ss_current_ip'] = $wrong_ip;
	Rate_Limiter::clear( (int) $u_race_wrong->ID, $wrong_ip );
	$race_wrong_out = ss_parallel_workers( 12, array( 'check', (string) $u_race_wrong->ID, '000000' ), $wrong_ip );
	$race_wrong_lock = Rate_Limiter::is_locked( (int) $u_race_wrong->ID, $wrong_ip );
	$check( 'R-01 12 parallel wrong codes all rejected and trigger lockout', 0 === $ss_count_ones( $race_wrong_out ) && true === $race_wrong_lock['locked'] && $race_wrong_lock['failures'] >= 5, 'failures=' . $race_wrong_lock['failures'] . ' locked=' . ( $race_wrong_lock['locked'] ? 'yes' : 'no' ) );

	$u_race_challenge = ss_new_user( 'ss_racechallenge' );
	ss_enable_totp( (int) $u_race_challenge->ID );
	$chal_ip = '198.51.101.22';
	$GLOBALS['ss_current_ip'] = $chal_ip;
	Rate_Limiter::clear( (int) $u_race_challenge->ID, $chal_ip );
	delete_transient( 'twofactor_wp_challenge_user_' . $u_race_challenge->ID );
	delete_transient( 'twofactor_wp_challenge_ip_' . hash( 'sha256', $chal_ip ) );
	$race_chal_out = ss_parallel_workers( 12, array( 'start', (string) $u_race_challenge->ID ), $chal_ip );
	$chal_tokens = array();
	foreach ( $race_chal_out as $row ) {
		if ( 0 !== strpos( $row['out'], 'ERR:' ) ) {
			$chal_tokens[] = $row['out'];
		}
	}
	$existing_pending = 0;
	foreach ( $chal_tokens as $token ) {
		if ( false !== get_transient( 'twofactor_wp_pending_' . hash( 'sha256', $token ) ) ) {
			++$existing_pending;
		}
	}
	$active_challenge = get_transient( 'twofactor_wp_pending_active_' . $u_race_challenge->ID );
	$check( 'R-01 parallel challenge starts keep exactly one active pending', count( $chal_tokens ) >= 1 && count( $chal_tokens ) <= 10 && 1 === $existing_pending && is_string( $active_challenge ), 'tokens=' . count( $chal_tokens ) . ' pending=' . $existing_pending );

	// R-01 / HTTP: one pending token + same valid code => one authenticated session.
	$u_http_race = ss_new_user( 'ss_httprace' );
	$http_race_secret = ss_enable_totp( (int) $u_http_race->ID );
	Rate_Limiter::clear( (int) $u_http_race->ID, '127.0.0.1' );
	$race_cookie = tempnam( sys_get_temp_dir(), 'ss-cookie-' );
	$ss_cookies[] = $race_cookie;
	$race_login = ss_form_post( 'http://127.0.0.1/wp-login.php', $u_http_race, 'Test-Passw0rd!123', $race_cookie );
	$race_pending = ss_cookie_value( $race_login['set'], Auth::COOKIE );
	$race_requests = array();
	for ( $i = 0; $i < 12; $i++ ) {
		$race_requests[] = array(
			'url'           => 'http://127.0.0.1/wp-login.php?step=verify',
			'post'          => array( 'twofactor_code' => Totp::code( $http_race_secret ) ),
			'cookie_header' => Auth::COOKIE . '=' . rawurlencode( $race_pending ),
		);
	}
	$race_http_results = ss_http_multi( $race_requests );
	$race_sessions = 0;
	foreach ( $race_http_results as $resp ) {
		foreach ( $resp['set'] as $line ) {
			if ( 0 === stripos( $line, 'wordpress_logged_in_' ) ) {
				++$race_sessions;
			}
		}
	}
	$check( 'R-01 12 parallel pending TOTP POSTs create exactly one session', 64 === strlen( $race_pending ) && 1 === $race_sessions, 'sessions=' . $race_sessions );

	$u_http_static_race = ss_new_user( 'ss_httpstaticrace' );
	update_user_meta( (int) $u_http_static_race->ID, User::META_STATIC, wp_hash_password( 'static-race-pass-123' ) );
	User::add_method( (int) $u_http_static_race->ID, 'static' );
	Rate_Limiter::clear( (int) $u_http_static_race->ID, '127.0.0.1' );
	$race_cookie2 = tempnam( sys_get_temp_dir(), 'ss-cookie-' );
	$ss_cookies[] = $race_cookie2;
	$race_login2 = ss_form_post( 'http://127.0.0.1/wp-login.php', $u_http_static_race, 'Test-Passw0rd!123', $race_cookie2 );
	$race_pending2 = ss_cookie_value( $race_login2['set'], Auth::COOKIE );
	$race_requests2 = array();
	for ( $i = 0; $i < 12; $i++ ) {
		$race_requests2[] = array(
			'url'           => 'http://127.0.0.1/wp-login.php?step=verify',
			'post'          => array( 'twofactor_code' => 'static-race-pass-123' ),
			'cookie_header' => Auth::COOKIE . '=' . rawurlencode( $race_pending2 ),
		);
	}
	$race_http_results2 = ss_http_multi( $race_requests2 );
	$race_sessions2 = 0;
	foreach ( $race_http_results2 as $resp ) {
		foreach ( $resp['set'] as $line ) {
			if ( 0 === stripos( $line, 'wordpress_logged_in_' ) ) {
				++$race_sessions2;
			}
		}
	}
	$check( 'R-01 12 parallel pending static-password POSTs create exactly one session', 64 === strlen( $race_pending2 ) && 1 === $race_sessions2, 'sessions=' . $race_sessions2 );

	$u_http_wrong = ss_new_user( 'ss_httpwrong' );
	ss_enable_totp( (int) $u_http_wrong->ID );
	$GLOBALS['ss_current_ip'] = '127.0.0.1';
	Rate_Limiter::clear( (int) $u_http_wrong->ID, '127.0.0.1' );
	$race_cookie3 = tempnam( sys_get_temp_dir(), 'ss-cookie-' );
	$ss_cookies[] = $race_cookie3;
	$race_login3 = ss_form_post( 'http://127.0.0.1/wp-login.php', $u_http_wrong, 'Test-Passw0rd!123', $race_cookie3 );
	$race_pending3 = ss_cookie_value( $race_login3['set'], Auth::COOKIE );
	$race_requests3 = array();
	for ( $i = 0; $i < 12; $i++ ) {
		$race_requests3[] = array(
			'url'           => 'http://127.0.0.1/wp-login.php?step=verify',
			'post'          => array( 'twofactor_code' => '000000' ),
			'cookie_header' => Auth::COOKIE . '=' . rawurlencode( $race_pending3 ),
		);
	}
	$race_http_results3 = ss_http_multi( $race_requests3 );
	$race_error_pages = 0;
	foreach ( $race_http_results3 as $resp ) {
		if ( 200 === $resp['code'] && false !== strpos( $resp['body'], 'twofactorform' ) ) {
			++$race_error_pages;
		}
	}
	$race_wrong_http_lock = Rate_Limiter::is_locked( (int) $u_http_wrong->ID, '127.0.0.1' );
	$check( 'R-01 12 parallel wrong pending POSTs cap error pages at 4 and lock out', $race_error_pages >= 1 && $race_error_pages <= 4 && true === $race_wrong_http_lock['locked'], 'error_pages=' . $race_error_pages . ' locked=' . ( $race_wrong_http_lock['locked'] ? 'yes' : 'no' ) );
	Rate_Limiter::clear( (int) $u_http_wrong->ID, '127.0.0.1' );

	// R-06 / R-03 binding: ciphertext and backup hashes are user-bound.
	$u_bound_a = ss_new_user( 'ss_bounda' );
	$u_bound_b = ss_new_user( 'ss_boundb' );
	$bound_secret = Totp::generate_secret();
	User::set_secret( (int) $u_bound_a->ID, $bound_secret );
	$bound_cipher = (string) get_user_meta( (int) $u_bound_a->ID, User::META_SECRET, true );
	update_user_meta( (int) $u_bound_b->ID, User::META_SECRET, $bound_cipher );
	User::add_method( (int) $u_bound_b->ID, 'totp' );
	$check( 'R-06 ciphertext transplanted across users rejected (AAD context)', 0 === strpos( $bound_cipher, 'v2:' ) && '' === User::get_secret( (int) $u_bound_b->ID ) );
	$GLOBALS['ss_current_ip'] = '198.51.101.90';
	Rate_Limiter::clear( (int) $u_bound_b->ID, '198.51.101.90' );
	$bound_auth = wp_authenticate( $u_bound_b->user_login, 'Test-Passw0rd!123' );
	$check( 'R-06 transplanted ciphertext blocks login fail-closed', is_wp_error( $bound_auth ) && 'secondseal_config_error' === $bound_auth->get_error_code() );

	$u_bk_a = ss_new_user( 'ss_bka' );
	ss_enable_totp( (int) $u_bk_a->ID );
	$bk_a_codes = User::generate_backup_codes( (int) $u_bk_a->ID );
	$u_bk_b = ss_new_user( 'ss_bkb' );
	ss_enable_totp( (int) $u_bk_b->ID );
	update_user_meta( (int) $u_bk_b->ID, User::META_BACKUP, get_user_meta( (int) $u_bk_a->ID, User::META_BACKUP, true ) );
	$check( 'R-03 backup hashes are bound to owning user id', false === User::consume_backup_code( (int) $u_bk_b->ID, $bk_a_codes[0] ) && false === User::consume_backup_code( (int) $u_bk_b->ID, $bk_a_codes[0] ) );

	$u_bad_email = ss_new_user( 'ss_bademail' );
	User::add_method( (int) $u_bad_email->ID, 'email' );
	global $wpdb;
	$wpdb->update( $wpdb->users, array( 'user_email' => '' ), array( 'ID' => (int) $u_bad_email->ID ) );
	clean_user_cache( (int) $u_bad_email->ID );
	$GLOBALS['ss_current_ip'] = '198.51.101.91';
	Rate_Limiter::clear( (int) $u_bad_email->ID, '198.51.101.91' );
	$bad_email_auth = wp_authenticate( $u_bad_email->user_login, 'Test-Passw0rd!123' );
	$check( 'BLUE-01 invalid email for stored email method fails closed', is_wp_error( $bad_email_auth ) && 'secondseal_config_error' === $bad_email_auth->get_error_code() );

	// Optional GitHub Releases updater (0.1.5): off by default, opt-in only.
	remove_all_filters( 'secondseal_github_updates_enabled' );
	remove_all_filters( 'secondseal_github_repository' );
	remove_all_filters( 'pre_http_request' );
	delete_option( Github_Updater::OPTION_ATTEMPT );
	delete_option( Github_Updater::OPTION_BLOCKED );
	Github_Updater::clear_cache();

	$check( 'Update 0.1.5: GitHub updater disabled by default', ! Github_Updater::is_enabled() && ! ( defined( 'SECONDSEAL_GITHUB_UPDATES' ) && SECONDSEAL_GITHUB_UPDATES ) );

	$ss_updater_http = array(
		'count'    => 0,
		'url'      => '',
		'args'     => array(),
		'response' => null,
	);
	add_filter( 'secondseal_github_updates_enabled', '__return_true' );
	add_filter(
		'secondseal_github_repository',
		static function () {
			return array(
				'owner' => 'example',
				'repo'  => 'secondseal-test',
			);
		}
	);
	add_filter(
		'pre_http_request',
		static function ( $preempt, $args, $url ) use ( &$ss_updater_http ) {
			++$ss_updater_http['count'];
			$ss_updater_http['url']  = $url;
			$ss_updater_http['args'] = $args;
			$response                = $ss_updater_http['response'];

			if ( is_wp_error( $response ) ) {
				return $response;
			}

			if ( is_array( $response ) ) {
				return $response;
			}

			return array(
				'headers'  => array(),
				'body'     => '',
				'response' => array(
					'code'    => 500,
					'message' => 'Error',
				),
				'cookies'  => array(),
				'filename' => null,
			);
		},
		10,
		3
	);

	$ss_updater_set = static function ( string $tag, array $assets = array(), int $status = 200, string $body = '', bool $wp_error = false ) use ( &$ss_updater_http ): void {
		delete_option( Github_Updater::OPTION_ATTEMPT );
		delete_option( Github_Updater::OPTION_BLOCKED );
		Github_Updater::clear_cache();

		if ( $wp_error ) {
			$ss_updater_http['response'] = new WP_Error( 'http_request_failed', 'timeout' );

			return;
		}

		if ( 200 !== $status ) {
			$ss_updater_http['response'] = array(
				'headers'  => array(),
				'body'     => 'error',
				'response' => array(
					'code'    => $status,
					'message' => 'Error',
				),
				'cookies'  => array(),
				'filename' => null,
			);

			return;
		}

		if ( '' === $body ) {
			$body = wp_json_encode(
				array(
					'tag_name'     => $tag,
					'html_url'     => 'https://github.com/example/secondseal-test/releases/tag/' . $tag,
					'body'         => "## Changes\n* Test changelog entry",
					'published_at' => '2026-12-25T00:00:00Z',
					'assets'       => $assets,
				)
			);
		}

		$ss_updater_http['response'] = array(
			'headers'  => array(),
			'body'     => (string) $body,
			'response' => array(
				'code'    => 200,
				'message' => 'OK',
			),
			'cookies'  => array(),
			'filename' => null,
		);
	};
	$ss_updater_asset = static function ( string $name = 'secondseal.zip', string $url = 'https://github.com/example/secondseal-test/releases/download/v9.9.9/secondseal.zip' ): array {
		return array(
			array(
				'name'                 => $name,
				'browser_download_url' => $url,
			),
		);
	};
	$ss_updater_transient = static function (): object {
		return (object) array(
			'last_checked' => time(),
			'checked'      => array(),
			'response'     => array(),
			'no_update'    => array(),
			'translations' => array(),
		);
	};

	$ss_updater_file    = Github_Updater::plugin_basename();
	$ss_updater_http['count'] = 0;
	$ss_updater_set( 'v9.9.9', $ss_updater_asset() );
	$ss_filtered = Github_Updater::filter_update_plugins( $ss_updater_transient() );
	$ss_offer    = $ss_filtered->response[ $ss_updater_file ] ?? null;
	$check(
		'Update 0.1.5: newer semver release offers update',
		is_object( $ss_offer )
			&& '9.9.9' === $ss_offer->new_version
			&& 'https://github.com/example/secondseal-test/releases/download/v9.9.9/secondseal.zip' === $ss_offer->package
			&& $ss_updater_file === $ss_offer->plugin
	);
	$ss_headers = array_change_key_case( (array) ( $ss_updater_http['args']['headers'] ?? array() ), CASE_LOWER );
	$check(
		'Update 0.1.5: API request has User-Agent, timeout and repo URL',
		1 === $ss_updater_http['count']
			&& false !== strpos( $ss_updater_http['url'], '/repos/example/secondseal-test/releases/latest' )
			&& 8 === (int) ( $ss_updater_http['args']['timeout'] ?? 0 )
			&& false !== stripos( (string) ( $ss_headers['user-agent'] ?? '' ), 'SecondSeal/' )
	);

	$ss_filtered_cached = Github_Updater::filter_update_plugins( $ss_updater_transient() );
	$ss_cached_release  = get_site_transient( Github_Updater::cache_key() );
	$check(
		'Update 0.1.5: cached release avoids second HTTP request',
		1 === $ss_updater_http['count']
			&& isset( $ss_filtered_cached->response[ $ss_updater_file ] )
			&& '9.9.9' === $ss_filtered_cached->response[ $ss_updater_file ]->new_version
			&& is_array( $ss_cached_release )
			&& ! empty( $ss_cached_release['ok'] )
	);

	// Simulate an update attempt that did not change the installed version.
	update_option(
		Github_Updater::OPTION_ATTEMPT,
		array(
			'from' => '0.1.4',
			'to'   => '9.9.9',
			'time' => time(),
		),
		false
	);
	Github_Updater::on_upgrade_complete(
		null,
		array(
			'type'   => 'plugin',
			'action' => 'update',
			'plugin' => $ss_updater_file,
		)
	);
	$ss_blocked = get_option( Github_Updater::OPTION_BLOCKED, array() );
	$check( 'Update 0.1.5: failed version bump blocks repeat offer', is_array( $ss_blocked ) && '9.9.9' === (string) ( $ss_blocked['version'] ?? '' ) && false === get_option( Github_Updater::OPTION_ATTEMPT ) );
	$ss_filtered_blocked = Github_Updater::filter_update_plugins( $ss_updater_transient() );
	$check( 'Update 0.1.5: blocked version is not offered again', empty( $ss_filtered_blocked->response[ $ss_updater_file ] ) );

	// A successful install clears the attempt marker and invalidates the cache.
	update_option(
		Github_Updater::OPTION_ATTEMPT,
		array(
			'from' => '0.1.4',
			'to'   => '0.1.5',
			'time' => time(),
		),
		false
	);
	Github_Updater::on_upgrade_complete(
		null,
		array(
			'type'   => 'plugin',
			'action' => 'update',
			'plugin' => $ss_updater_file,
		)
	);
	$check(
		'Update 0.1.5: completed install clears attempt, block and cache',
		false === get_option( Github_Updater::OPTION_ATTEMPT )
			&& false === get_option( Github_Updater::OPTION_BLOCKED )
			&& false === get_site_transient( Github_Updater::cache_key() )
	);

	$ss_updater_set( 'v0.1.5', $ss_updater_asset() );
	$ss_filtered_same = Github_Updater::filter_update_plugins( $ss_updater_transient() );
	$check( 'Update 0.1.5: same version not offered', empty( $ss_filtered_same->response[ $ss_updater_file ] ) );

	$ss_updater_set( 'v0.1.4', $ss_updater_asset() );
	$ss_filtered_old = Github_Updater::filter_update_plugins( $ss_updater_transient() );
	$check( 'Update 0.1.5: older version not offered', empty( $ss_filtered_old->response[ $ss_updater_file ] ) );

	$ss_updater_set( 'Release', $ss_updater_asset() );
	$ss_filtered_bad_tag = Github_Updater::filter_update_plugins( $ss_updater_transient() );
	$check( 'Update 0.1.5: non-semver Release tag ignored even with asset', empty( $ss_filtered_bad_tag->response[ $ss_updater_file ] ) );

	$ss_updater_set( 'Release', array() );
	$ss_filtered_broken = Github_Updater::filter_update_plugins( $ss_updater_transient() );
	$check( 'Update 0.1.5: current broken Release/1.0.2 release ignored', empty( $ss_filtered_broken->response[ $ss_updater_file ] ) );

	$ss_updater_set( 'v9.9.9', array() );
	$ss_filtered_no_asset = Github_Updater::filter_update_plugins( $ss_updater_transient() );
	$check( 'Update 0.1.5: release without asset not offered (no zipball fallback)', empty( $ss_filtered_no_asset->response[ $ss_updater_file ] ) );

	$ss_updater_set( 'v9.9.9', $ss_updater_asset( 'secondseal.zip', 'https://evil.example/secondseal.zip' ) );
	$ss_filtered_bad_host = Github_Updater::filter_update_plugins( $ss_updater_transient() );
	$check( 'Update 0.1.5: asset with untrusted host not offered', empty( $ss_filtered_bad_host->response[ $ss_updater_file ] ) );

	$ss_updater_set( 'v9.9.9', array(), 500 );
	$ss_t500 = $ss_updater_transient();
	$ss_f500 = Github_Updater::filter_update_plugins( $ss_t500 );
	$check( 'Update 0.1.5: GitHub 500 fails safely without update', $ss_f500 === $ss_t500 && empty( $ss_f500->response[ $ss_updater_file ] ) );

	$ss_updater_set( '', array(), 200, '', true );
	$ss_ttimeout = $ss_updater_transient();
	$ss_ftimeout = Github_Updater::filter_update_plugins( $ss_ttimeout );
	$check( 'Update 0.1.5: HTTP timeout WP_Error fails safely', $ss_ftimeout === $ss_ttimeout && empty( $ss_ftimeout->response[ $ss_updater_file ] ) );

	$ss_updater_set( '', array(), 200, 'not-json{' );
	$ss_tjson = $ss_updater_transient();
	$ss_fjson = Github_Updater::filter_update_plugins( $ss_tjson );
	$check( 'Update 0.1.5: invalid JSON fails safely', $ss_fjson === $ss_tjson && empty( $ss_fjson->response[ $ss_updater_file ] ) );

	$ss_updater_set( '', array(), 429 );
	$ss_t429        = $ss_updater_transient();
	$ss_f429        = Github_Updater::filter_update_plugins( $ss_t429 );
	$ss_cached_error = get_site_transient( Github_Updater::cache_key() );
	$check( 'Update 0.1.5: GitHub 429 fails safely and caches failure briefly', $ss_f429 === $ss_t429 && is_array( $ss_cached_error ) && false === $ss_cached_error['ok'] );

	$ss_updater_set( 'v9.9.9', $ss_updater_asset() );
	$ss_info = apply_filters( 'plugins_api', false, 'plugin_information', (object) array( 'slug' => 'secondseal' ) );
	$check(
		'Update 0.1.5: plugins_api returns changelog, URL and version',
		is_object( $ss_info )
			&& '9.9.9' === $ss_info->version
			&& 'https://github.com/example/secondseal-test/releases/download/v9.9.9/secondseal.zip' === $ss_info->download_link
			&& 'https://github.com/example/secondseal-test/releases/tag/v9.9.9' === $ss_info->homepage
			&& false !== strpos( (string) ( $ss_info->sections['changelog'] ?? '' ), 'Test changelog entry' )
	);
	$ss_info_other = apply_filters( 'plugins_api', false, 'plugin_information', (object) array( 'slug' => 'other-plugin' ) );
	$check( 'Update 0.1.5: plugins_api ignores other plugin slugs', false === $ss_info_other );

	$ss_updater_set( 'Release', $ss_updater_asset() );
	$ss_info_bad = apply_filters( 'plugins_api', false, 'plugin_information', (object) array( 'slug' => 'secondseal' ) );
	$check( 'Update 0.1.5: plugins_api ignores non-semver release', false === $ss_info_bad );

	$ss_updater_set( 'v9.9.9', $ss_updater_asset() );
	$ss_count_before_disable = $ss_updater_http['count'];
	add_filter( 'secondseal_github_updates_enabled', '__return_false', 20 );
	$ss_t_disabled            = $ss_updater_transient();
	$ss_f_disabled            = Github_Updater::filter_update_plugins( $ss_t_disabled );
	$ss_info_disabled         = apply_filters( 'plugins_api', false, 'plugin_information', (object) array( 'slug' => 'secondseal' ) );
	$check( 'Update 0.1.5: disable filter stops offers and HTTP requests', $ss_f_disabled === $ss_t_disabled && false === $ss_info_disabled && $ss_updater_http['count'] === $ss_count_before_disable );
	remove_filter( 'secondseal_github_updates_enabled', '__return_false', 20 );

	Github_Updater::clear_cache();
	remove_all_filters( 'pre_http_request' );
	remove_all_filters( 'secondseal_github_updates_enabled' );
	remove_all_filters( 'secondseal_github_repository' );
	delete_option( Github_Updater::OPTION_ATTEMPT );
	delete_option( Github_Updater::OPTION_BLOCKED );

	// BLUE-10 / R-08: uninstall cleans options, transients and user meta.
	$u_uninstall = ss_new_user( 'ss_uninstall' );
	ss_enable_totp( (int) $u_uninstall->ID );
	User::generate_backup_codes( (int) $u_uninstall->ID );
	User::store_display_codes( (int) $u_uninstall->ID, array( 'AAAA-BBBB' ) );
	set_transient( 'twofactor_wp_rl_user_' . $u_uninstall->ID, array( 'failures' => 1 ), 300 );
	update_option( Github_Updater::OPTION_BLOCKED, array( 'version' => '9.9.9' ), false );
	update_option( Github_Updater::OPTION_ATTEMPT, array( 'from' => '0.1.5', 'to' => '9.9.9' ), false );
	set_transient( 'secondseal_github_release_test', array( 'ok' => true ), 300 );
	$u_site_key = Github_Updater::cache_key();
	set_site_transient( $u_site_key, array( 'ok' => true, 'release' => array( 'tag_name' => 'v9.9.9' ) ), 300 );
	set_transient( 'ss_unrelated_transient', 'keep', 300 );
	update_option( 'ss_unrelated_option', 'keep', false );
	if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
		define( 'WP_UNINSTALL_PLUGIN', dirname( __DIR__ ) . '/uninstall.php' );
	}
	require dirname( __DIR__ ) . '/uninstall.php';
	$check(
		'BLUE-10 uninstall removes option, plugin transients and user meta',
		false === get_option( Plugin::OPTION )
			&& false === get_option( Github_Updater::OPTION_BLOCKED )
			&& false === get_option( Github_Updater::OPTION_ATTEMPT )
			&& false === get_transient( 'secondseal_github_release_test' )
			&& false === get_transient( 'twofactor_wp_backup_' . $u_uninstall->ID )
			&& false === get_transient( 'twofactor_wp_rl_user_' . $u_uninstall->ID )
			&& '' === (string) get_user_meta( (int) $u_uninstall->ID, User::META_SECRET, true )
			&& array() === User::methods( (int) $u_uninstall->ID )
	);
	$u_site_rows = (int) $wpdb->get_var(
		$wpdb->prepare(
			"SELECT COUNT(*) FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s",
			$wpdb->esc_like( '_site_transient_secondseal_' ) . '%',
			$wpdb->esc_like( '_site_transient_timeout_secondseal_' ) . '%'
		)
	);
	$check(
		'BLUE-10 uninstall removes updater site transient and timeout',
		false === get_site_transient( $u_site_key )
			&& false === get_site_option( '_site_transient_timeout_' . $u_site_key )
			&& 0 === $u_site_rows
	);
	$check(
		'BLUE-10 uninstall keeps unrelated transients and options',
		'keep' === get_transient( 'ss_unrelated_transient' ) && 'keep' === get_option( 'ss_unrelated_option' )
	);
	delete_transient( 'ss_unrelated_transient' );
	delete_option( 'ss_unrelated_option' );
} catch ( Throwable $e ) {
	$check( 'test run completed without exception', false, $e->getMessage() . ' @ ' . $e->getFile() . ':' . $e->getLine() );
}

// Cleanup temporary users, cookie files and transients.
wp_set_current_user( 0 );
$_COOKIE = array();

foreach ( $ss_cookies as $file ) {
	if ( '' !== $file && is_file( $file ) ) {
		@unlink( $file );
	}
}

foreach ( array_unique( array_map( 'intval', $GLOBALS['ss_test_users'] ?? array() ) ) as $uid ) {
	if ( $uid <= 0 ) {
		continue;
	}

	if ( ! function_exists( 'wp_delete_user' ) ) {
		require_once ABSPATH . 'wp-admin/includes/user.php';
	}

	wp_delete_user( $uid );
}

$passed = 0;
$failed = 0;

foreach ( $ss_results as $row ) {
	if ( $row['pass'] ) {
		++$passed;
		echo "PASS  {$row['name']}\n";
	} else {
		++$failed;
		echo "FAIL  {$row['name']}" . ( '' !== $row['detail'] ? " ({$row['detail']})" : '' ) . "\n";
	}
}

echo "\n{$passed} passed, {$failed} failed\n";
exit( $failed > 0 ? 1 : 0 );
