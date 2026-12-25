<?php
/**
 * Email one-time codes: sending, throttling, checking.
 *
 * State transitions are atomic across concurrent requests, and the stored
 * code is only an HMAC (bound to the user) — never the plaintext code.
 *
 * @package SecondSeal
 */

declare( strict_types=1 );

namespace SecondSeal;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Mailer {

	public const TTL      = 600;
	public const COOLDOWN = 60;
	public const MAX_ATTEMPTS = 5;
	public const MAX_SENDS = 5;
	public const SEND_WINDOW = 900;

	/**
	 * Reason for the last failed send(): '', 'cooldown', 'limit', 'email' or
	 * 'mail'. Kept separate from the boolean return for UI messages.
	 */
	private static $last_error = '';

	/**
	 * Sends a fresh code unless a live one is already in flight.
	 *
	 * @param \WP_User $user  Recipient.
	 * @param bool     $force Ignore the "already sent" check (resend button).
	 */
	public static function send( \WP_User $user, bool $force = false ): bool {
		$user_id = (int) $user->ID;

		try {
			return (bool) Atomic::run(
				'mail:' . $user_id,
				static function () use ( $user, $user_id, $force ): bool {
					self::$last_error = '';

					$key      = self::key( $user_id );
					$existing = Atomic::fresh_transient( $key );
					$now      = time();

					$cooldown  = max( 0, (int) apply_filters( 'secondseal_email_cooldown', self::COOLDOWN ) );
					$window    = max( 60, (int) apply_filters( 'secondseal_email_send_window', self::SEND_WINDOW ) );
					$max_sends = max( 1, (int) apply_filters( 'secondseal_email_max_sends', self::MAX_SENDS ) );
					$history   = self::get_history( $user_id, $now, $window );

					if ( is_array( $existing ) ) {
						$age = $now - (int) ( $existing['sent_at'] ?? 0 );

						if ( ! $force && $age < self::TTL ) {
							return true; // A live code is already on its way.
						}

						if ( $age < $cooldown ) {
							self::$last_error = 'cooldown';

							return false;
						}
					}

					// The code transient disappears after five wrong attempts; keep the
					// resend cooldown in separate send history so restarting the login
					// flow cannot bypass it.
					if ( $history['last'] > 0 && ( $now - $history['last'] ) < $cooldown ) {
						self::$last_error = 'cooldown';

						return false;
					}

					if ( $history['count'] >= $max_sends ) {
						self::$last_error = 'limit';

						return false;
					}

					if ( ! is_email( $user->user_email ) ) {
						self::$last_error = 'email';

						return false;
					}

					$code = (string) random_int( 100000, 999999 );

					$subject = sprintf(
						/* translators: %s: site name. */
						__( '[%s] Your sign-in code', 'secondseal' ),
						wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES )
					);

					$body = sprintf(
						/* translators: 1: verification code, 2: number of minutes, 3: site name. */
						__( "Your verification code: %1\$s\n\nIt expires in %2\$d minutes. If you did not try to sign in to %3\$s, change your password now.", 'secondseal' ),
						$code,
						(int) ( self::TTL / 60 ),
						wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES )
					);

					if ( ! wp_mail( $user->user_email, $subject, $body ) ) {
						self::$last_error = 'mail';

						return false;
					}

					set_transient(
						$key,
						array(
							'hash'     => self::hash( $user_id, $code ),
							'sent_at'  => $now,
							'expires'  => $now + self::TTL,
							'attempts' => 0,
						),
						self::TTL
					);

					$history['count'] = $history['count'] + 1;
					$history['first'] = $history['first'] > 0 ? $history['first'] : $now;
					$history['last']  = $now;

					set_transient( self::history_key( $user_id ), $history, max( $window, self::TTL ) + 60 );

					return true;
				}
			);
		} catch ( \Throwable $e ) {
			self::$last_error = 'mail';

			return false;
		}
	}

	public static function last_error(): string {
		return self::$last_error;
	}

	public static function error_message( string $error = '' ): string {
		if ( '' === $error ) {
			$error = self::$last_error;
		}

		if ( 'limit' === $error ) {
			return __( 'Too many email codes requested. Please wait a few minutes and try again.', 'secondseal' );
		}

		return __( 'Please wait a minute before asking for another code.', 'secondseal' );
	}

	/**
	 * @return array{count: int, first: int, last: int}
	 */
	private static function get_history( int $user_id, int $now, int $window ): array {
		$data = Atomic::fresh_transient( self::history_key( $user_id ) );

		if ( ! is_array( $data ) ) {
			return array( 'count' => 0, 'first' => 0, 'last' => 0 );
		}

		$first = (int) ( $data['first'] ?? 0 );

		if ( $first <= 0 || ( $now - $first ) > $window ) {
			return array( 'count' => 0, 'first' => 0, 'last' => 0 );
		}

		return array(
			'count' => (int) ( $data['count'] ?? 0 ),
			'first' => $first,
			'last'  => (int) ( $data['last'] ?? 0 ),
		);
	}

	/**
	 * Atomically verifies and consumes an email code. Parallel requests with
	 * the same code can only ever produce one success.
	 */
	public static function verify( int $user_id, string $code ): bool {
		try {
			return (bool) Atomic::run(
				'state',
				static function () use ( $user_id, $code ): bool {
					$key  = self::key( $user_id );
					$data = Atomic::fresh_transient( $key );

					if ( ! is_array( $data ) ) {
						return false;
					}

					if ( (int) ( $data['attempts'] ?? 0 ) >= self::MAX_ATTEMPTS || time() > (int) ( $data['expires'] ?? 0 ) ) {
						delete_transient( $key );

						return false;
					}

					if ( ! hash_equals( (string) $data['hash'], self::hash( $user_id, $code ) ) ) {
						++$data['attempts'];

						$remaining = max( 1, (int) $data['expires'] - time() );
						set_transient( $key, $data, $remaining );

						return false;
					}

					delete_transient( $key );

					return true;
				}
			);
		} catch ( \Throwable $e ) {
			return false;
		}
	}

	public static function mask_email( string $email ): string {
		$at = strpos( $email, '@' );

		if ( false === $at || $at < 1 ) {
			return $email;
		}

		$name   = substr( $email, 0, $at );
		$domain = substr( $email, $at + 1 );
		$masked = substr( $name, 0, 1 ) . str_repeat( '*', max( 1, strlen( $name ) - 1 ) );

		return $masked . '@' . $domain;
	}

	private static function key( int $user_id ): string {
		return 'twofactor_wp_email_' . $user_id;
	}

	private static function history_key( int $user_id ): string {
		return 'twofactor_wp_email_sends_' . $user_id;
	}

	private static function hash( int $user_id, string $code ): string {
		return hash_hmac( 'sha256', $user_id . '|' . $code, wp_salt( 'auth' ) . '|secondseal-email' );
	}
}
