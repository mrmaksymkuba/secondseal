<?php
/**
 * Server-side throttling for second-factor attempts, pending starts and email
 * resends. All state lives in short-lived transients (TTL bounded) and is
 * keyed by user ID and hashed client IP, never by the submitted code.
 *
 * Every read-modify-write runs inside Atomic's cross-request lock so
 * parallel attempts cannot lose increments or escape lockout.
 *
 * @package SecondSeal
 */

declare( strict_types=1 );

namespace SecondSeal;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Rate_Limiter {

	public const WINDOW           = 900; // 15 minutes.
	public const USER_LIMIT       = 5;   // Wrong codes per user per window.
	public const IP_LIMIT         = 10;  // Wrong codes per IP per window.
	public const LOCK_BASE        = 300; // First lockout: 5 minutes.
	public const LOCK_MAX         = 3600; // Cap: 1 hour.
	public const CHALLENGE_WINDOW = 600; // 10 minutes.
	public const CHALLENGE_USER   = 10;  // Pending logins per user per window.
	public const CHALLENGE_IP     = 20;  // Pending logins per IP per window.

	/**
	 * Best-effort client IP. Uses REMOTE_ADDR only; sites behind a trusted
	 * proxy that need the forwarded address can use the secondseal_client_ip
	 * filter (never trust a raw X-Forwarded-For header). Invalid values
	 * collapse to 0.0.0.0.
	 */
	public static function client_ip(): string {
		$ip = isset( $_SERVER['REMOTE_ADDR'] ) && is_string( $_SERVER['REMOTE_ADDR'] )
			? wp_unslash( $_SERVER['REMOTE_ADDR'] )
			: '';

		/** Filters the client IP used for rate limiting. */
		$ip = (string) apply_filters( 'secondseal_client_ip', $ip );
		$ip = trim( $ip );

		if ( false === filter_var( $ip, FILTER_VALIDATE_IP ) ) {
			return '0.0.0.0';
		}

		return $ip;
	}

	/**
	 * A per-IP limit of 0 disables IP counters (useful behind shared NAT or a
	 * proxy that is not configured with secondseal_client_ip).
	 */
	public static function ip_limit(): int {
		return (int) apply_filters( 'secondseal_rate_limit_ip_attempts', self::IP_LIMIT );
	}

	/**
	 * Returns the current failure/lockout state for a user and IP.
	 *
	 * @return array{locked: bool, retry_after: int, failures: int, reason: string}
	 */
	public static function is_locked( int $user_id, string $ip = '' ): array {
		if ( '' === $ip ) {
			$ip = self::client_ip();
		}

		try {
			return (array) Atomic::run(
				'state',
				static function () use ( $user_id, $ip ): array {
					$now  = time();
					$user = self::read_counter( self::user_key( $user_id ), $now );
					$addr = self::ip_limit() > 0
						? self::read_counter( self::ip_key( $ip ), $now )
						: array( 'retry_after' => 0, 'failures' => 0 );

					$retry_after = 0;
					$reason      = '';

					if ( $user['retry_after'] > $retry_after ) {
						$retry_after = $user['retry_after'];
						$reason      = 'user';
					}

					if ( $addr['retry_after'] > $retry_after ) {
						$retry_after = $addr['retry_after'];
						$reason      = 'ip';
					}

					return array(
						'locked'      => $retry_after > 0,
						'retry_after' => $retry_after,
						'failures'    => max( $user['failures'], $addr['failures'] ),
						'reason'      => $reason,
					);
				}
			);
		} catch ( \Throwable $e ) {
			// Fail closed when the state store cannot be locked.
			return array(
				'locked'      => true,
				'retry_after' => 60,
				'failures'    => 0,
				'reason'      => 'lock',
			);
		}
	}

	/**
	 * Records one failed second-factor check. Returns the new snapshot.
	 *
	 * @return array{locked: bool, retry_after: int, failures: int, reason: string}
	 */
	public static function record_failure( int $user_id, string $ip = '', string $context = 'login' ): array {
		if ( '' === $ip ) {
			$ip = self::client_ip();
		}

		try {
			return (array) Atomic::run(
				'state',
				static function () use ( $user_id, $ip, $context ): array {
					$now      = time();
					$window   = max( 60, (int) apply_filters( 'secondseal_rate_limit_window', self::WINDOW ) );
					$base     = max( 1, (int) apply_filters( 'secondseal_rate_limit_lock_seconds', self::LOCK_BASE ) );
					$max_lock = max( $base, (int) apply_filters( 'secondseal_rate_limit_max_lock_seconds', self::LOCK_MAX ) );

					$user_limit = max( 1, (int) apply_filters( 'secondseal_rate_limit_user_attempts', self::USER_LIMIT ) );
					$ip_limit   = self::ip_limit();

					self::bump_counter( self::user_key( $user_id ), $now, $window, $user_limit, $base, $max_lock );

					if ( $ip_limit > 0 ) {
						self::bump_counter( self::ip_key( $ip ), $now, $window, $ip_limit, $base, $max_lock );
					}

					/** Fires after a failed second-factor check (no code is passed). */
					do_action( 'secondseal_2fa_failed', $user_id, $ip, $context );

					$snapshot = self::is_locked( $user_id, $ip );

					if ( $snapshot['locked'] ) {
						/** Fires when a second-factor lockout is active after a failure. */
						do_action( 'secondseal_2fa_locked', $user_id, $ip, (int) $snapshot['retry_after'], $context );
					}

					return $snapshot;
				}
			);
		} catch ( \Throwable $e ) {
			return array(
				'locked'      => true,
				'retry_after' => 60,
				'failures'    => 0,
				'reason'      => 'lock',
			);
		}
	}

	/**
	 * Clears the failure counter for a user and/or an IP. Called after a
	 * successful verification with both user and IP so a success resets the
	 * whole failure state for that browser/user.
	 */
	public static function clear( int $user_id = 0, string $ip = '' ): void {
		try {
			Atomic::run(
				'state',
				static function () use ( $user_id, $ip ): void {
					if ( $user_id > 0 ) {
						delete_transient( self::user_key( $user_id ) );
					}

					if ( '' !== $ip ) {
						delete_transient( self::ip_key( $ip ) );
					}
				}
			);
		} catch ( \Throwable $e ) {
			return;
		}
	}

	/**
	 * Clears user-scoped failure and challenge counters, e.g. after an admin
	 * reset or when the last method is removed.
	 */
	public static function reset_user( int $user_id ): void {
		try {
			Atomic::run(
				'state',
				static function () use ( $user_id ): void {
					delete_transient( self::user_key( $user_id ) );
					delete_transient( self::challenge_user_key( $user_id ) );
				}
			);
		} catch ( \Throwable $e ) {
			return;
		}
	}

	/**
	 * Checks how many pending logins a user/IP may still start in the window.
	 *
	 * @return array{allowed: bool, retry_after: int}
	 */
	public static function check_challenge_limit( int $user_id, string $ip = '' ): array {
		if ( '' === $ip ) {
			$ip = self::client_ip();
		}

		try {
			return (array) Atomic::run(
				'state',
				static function () use ( $user_id, $ip ): array {
					$now    = time();
					$window = max( 60, (int) apply_filters( 'secondseal_challenge_window', self::CHALLENGE_WINDOW ) );

					$checks = array(
						array( self::challenge_user_key( $user_id ), max( 1, (int) apply_filters( 'secondseal_challenge_user_attempts', self::CHALLENGE_USER ) ) ),
					);

					if ( self::ip_limit() > 0 ) {
						$checks[] = array( self::challenge_ip_key( $ip ), max( 1, (int) apply_filters( 'secondseal_challenge_ip_attempts', self::CHALLENGE_IP ) ) );
					}

					foreach ( $checks as $check ) {
						$data = Atomic::fresh_transient( $check[0] );

						if ( ! is_array( $data ) ) {
							continue;
						}

						$first = (int) ( $data['first'] ?? 0 );
						$count = (int) ( $data['count'] ?? 0 );

						if ( $first <= 0 || ( $now - $first ) > $window ) {
							continue;
						}

						if ( $count >= $check[1] ) {
							return array(
								'allowed'     => false,
								'retry_after' => max( 1, ( $first + $window ) - $now ),
							);
						}
					}

					return array(
						'allowed'     => true,
						'retry_after' => 0,
					);
				}
			);
		} catch ( \Throwable $e ) {
			return array(
				'allowed'     => false,
				'retry_after' => 60,
			);
		}
	}

	public static function record_challenge_start( int $user_id, string $ip = '' ): void {
		if ( '' === $ip ) {
			$ip = self::client_ip();
		}

		try {
			Atomic::run(
				'state',
				static function () use ( $user_id, $ip ): void {
					$now    = time();
					$window = max( 60, (int) apply_filters( 'secondseal_challenge_window', self::CHALLENGE_WINDOW ) );

					self::bump_simple_counter( self::challenge_user_key( $user_id ), $now, $window );

					if ( self::ip_limit() > 0 ) {
						self::bump_simple_counter( self::challenge_ip_key( $ip ), $now, $window );
					}
				}
			);
		} catch ( \Throwable $e ) {
			return;
		}
	}

	/**
	 * @return array{retry_after: int, failures: int}
	 */
	private static function read_counter( string $key, int $now ): array {
		$data = Atomic::fresh_transient( $key );

		if ( ! is_array( $data ) ) {
			return array( 'retry_after' => 0, 'failures' => 0 );
		}

		$window = max( 60, (int) apply_filters( 'secondseal_rate_limit_window', self::WINDOW ) );
		$first  = (int) ( $data['first'] ?? 0 );
		$until  = (int) ( $data['locked_until'] ?? 0 );

		$retry_after = max( 0, $until - $now );

		if ( $retry_after > 0 ) {
			return array( 'retry_after' => $retry_after, 'failures' => (int) ( $data['failures'] ?? 0 ) );
		}

		if ( $first <= 0 || ( $now - $first ) > $window ) {
			return array( 'retry_after' => 0, 'failures' => 0 );
		}

		return array( 'retry_after' => 0, 'failures' => (int) ( $data['failures'] ?? 0 ) );
	}

	private static function bump_counter( string $key, int $now, int $window, int $limit, int $base, int $max_lock ): void {
		$data = Atomic::fresh_transient( $key );

		if ( ! is_array( $data ) ) {
			$data = array();
		}

		$first   = (int) ( $data['first'] ?? 0 );
		$count   = (int) ( $data['failures'] ?? 0 );
		$until   = (int) ( $data['locked_until'] ?? 0 );

		if ( $first <= 0 || ( $now - $first ) > $window ) {
			$first = $now;
			$count = 0;

			if ( $until <= $now ) {
				$until = 0;
			}
		}

		++$count;

		if ( $count >= $limit ) {
			$over      = min( 6, $count - $limit );
			$lock      = min( $max_lock, $base * ( 2 ** $over ) );
			$candidate = $now + $lock;

			if ( $candidate > $until ) {
				$until = $candidate;
			}
		}

		$ttl = $window + 60;

		if ( $until > $now ) {
			$ttl = max( $ttl, ( $until - $now ) + 60 );
		}

		set_transient(
			$key,
			array(
				'failures'     => $count,
				'first'        => $first,
				'last'         => $now,
				'locked_until' => $until,
			),
			$ttl
		);
	}

	private static function bump_simple_counter( string $key, int $now, int $window ): void {
		$data = Atomic::fresh_transient( $key );

		if ( ! is_array( $data ) ) {
			$data = array();
		}

		$first = (int) ( $data['first'] ?? 0 );
		$count = (int) ( $data['count'] ?? 0 );

		if ( $first <= 0 || ( $now - $first ) > $window ) {
			$first = $now;
			$count = 0;
		}

		set_transient(
			$key,
			array(
				'count' => $count + 1,
				'first' => $first,
			),
			$window + 60
		);
	}

	private static function user_key( int $user_id ): string {
		return 'twofactor_wp_rl_user_' . $user_id;
	}

	private static function ip_key( string $ip ): string {
		return 'twofactor_wp_rl_ip_' . hash( 'sha256', $ip );
	}

	private static function challenge_user_key( int $user_id ): string {
		return 'twofactor_wp_challenge_user_' . $user_id;
	}

	private static function challenge_ip_key( string $ip ): string {
		return 'twofactor_wp_challenge_ip_' . hash( 'sha256', $ip );
	}
}
