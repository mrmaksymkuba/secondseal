<?php
/**
 * Per-user storage: enabled methods, secrets, backup codes.
 *
 * @package SecondSeal
 */

declare( strict_types=1 );

namespace SecondSeal;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class User {

	public const META_METHODS    = '_twofactor_wp_methods';
	public const META_SECRET     = '_twofactor_wp_secret';
	public const META_STATIC     = '_twofactor_wp_static_hash';
	public const META_BACKUP     = '_twofactor_wp_backup_codes';
	public const META_LAST       = '_twofactor_wp_last_slice';
	public const META_PENDING    = '_twofactor_wp_pending_secret';
	public const META_TRUST_EPOCH = '_twofactor_wp_trust_epoch';

	public const BACKUP_COUNT = 10;
	public const PENDING_TTL  = 1800; // 30 minutes to finish authenticator setup.
	public const BACKUP_TRANSIENT_TTL = 300;

	/**
	 * @return string[]
	 */
	public static function methods( int $user_id ): array {
		$methods = get_user_meta( $user_id, self::META_METHODS, true );

		if ( ! is_array( $methods ) ) {
			return array();
		}

		return array_values( array_filter( $methods, 'is_string' ) );
	}

	public static function has_method( int $user_id, string $slug ): bool {
		return in_array( $slug, self::methods( $user_id ), true );
	}

	public static function add_method( int $user_id, string $slug ): void {
		Atomic::run(
			'state',
			static function () use ( $user_id, $slug ): void {
				$methods = self::methods( $user_id );

				if ( ! in_array( $slug, $methods, true ) ) {
					$methods[] = $slug;
					update_user_meta( $user_id, self::META_METHODS, $methods );
				}
			}
		);
	}

	public static function remove_method( int $user_id, string $slug ): void {
		Atomic::run(
			'state',
			static function () use ( $user_id, $slug ): void {
				$methods = array_values( array_diff( self::methods( $user_id ), array( $slug ) ) );

				if ( array() === $methods ) {
					delete_user_meta( $user_id, self::META_METHODS );

					return;
				}

				update_user_meta( $user_id, self::META_METHODS, $methods );
			}
		);
	}

	/**
	 * Drops this worker's cached copy of a user's meta so the next read comes
	 * from the database (another worker may have changed it while we waited).
	 */
	public static function flush_cache( int $user_id ): void {
		if ( function_exists( 'wp_cache_delete' ) ) {
			wp_cache_delete( $user_id, 'user_meta' );
		}
	}

	public static function is_enabled( int $user_id ): bool {
		return array() !== Providers::enabled_for( $user_id );
	}

	/**
	 * Method slugs stored for the user that cannot currently be configured
	 * (missing provider, undecryptable secret, invalid email, missing hash).
	 *
	 * @return string[]
	 */
	public static function broken_methods( int $user_id ): array {
		$methods = self::methods( $user_id );

		if ( array() === $methods ) {
			return array();
		}

		$user = get_user_by( 'id', $user_id );

		if ( ! $user instanceof \WP_User || ! Plugin::is_2fa_enforced_for_user( $user ) ) {
			return array();
		}

		$all    = Providers::all();
		$broken = array();

		foreach ( $methods as $slug ) {
			$provider = $all[ $slug ] ?? null;

			if ( ! $provider instanceof Providers\Provider || ! $provider->is_configured( $user_id ) ) {
				$broken[] = sanitize_key( $slug );
			}
		}

		return array_values( array_unique( $broken ) );
	}

	/**
	 * Logs an unreadable configured method without any secret material.
	 *
	 * @param string[] $methods Method slugs that failed configuration.
	 */
	public static function log_config_error( int $user_id, array $methods, string $reason = '' ): void {
		$slugs = array_values( array_filter( array_map( 'sanitize_key', array_map( 'strval', $methods ) ) ) );
		$text  = sprintf(
			'SecondSeal: configured 2FA data for user %d cannot be loaded (methods: %s%s); sign-in is blocked.',
			$user_id,
			array() === $slugs ? 'unknown' : implode( ', ', $slugs ),
			'' === $reason ? '' : '; reason: ' . sanitize_key( $reason )
		);

		// phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log
		error_log( $text );

		/** Fires when stored 2FA data is unreadable (no secrets are passed). */
		do_action( 'secondseal_config_error', $user_id, $slugs, $reason );
	}

	public static function get_secret( int $user_id ): string {
		self::flush_cache( $user_id );
		$stored = (string) get_user_meta( $user_id, self::META_SECRET, true );

		if ( '' === $stored ) {
			return '';
		}

		$context = 'secret:' . $user_id;
		$secret  = Crypto::decrypt( $stored, $context );

		if ( '' === $secret ) {
			return '';
		}

		// Migrate legacy unbound v1 ciphertext to user-bound v2 on read.
		if ( 0 === strpos( $stored, 'v1:' ) ) {
			$upgraded = Crypto::encrypt( $secret, $context );

			if ( '' !== $upgraded ) {
				update_user_meta( $user_id, self::META_SECRET, $upgraded );
			}
		}

		return $secret;
	}

	/**
	 * Stores the TOTP secret encrypted. Returns false (and stores nothing)
	 * when encryption is unavailable: plaintext secrets are never written.
	 */
	public static function set_secret( int $user_id, string $secret ): bool {
		$cipher = Crypto::encrypt( $secret, 'secret:' . $user_id );

		if ( '' === $cipher ) {
			self::log_config_error( $user_id, array( 'totp' ), 'encrypt_failed' );

			return false;
		}

		update_user_meta( $user_id, self::META_SECRET, $cipher );
		delete_user_meta( $user_id, self::META_LAST );

		return true;
	}

	/**
	 * Pending enrollment secret with a creation timestamp, encrypted. Returns
	 * false when encryption fails; nothing is stored in plaintext.
	 */
	public static function set_pending_secret( int $user_id, string $secret ): bool {
		$payload = wp_json_encode(
			array(
				'secret'     => $secret,
				'created_at' => time(),
			)
		);

		if ( ! is_string( $payload ) ) {
			return false;
		}

		$cipher = Crypto::encrypt( $payload, 'pending:' . $user_id );

		if ( '' === $cipher ) {
			self::log_config_error( $user_id, array( 'totp' ), 'encrypt_failed' );

			return false;
		}

		update_user_meta( $user_id, self::META_PENDING, $cipher );

		return true;
	}

	public static function get_pending_secret( int $user_id ): string {
		self::flush_cache( $user_id );
		$stored = (string) get_user_meta( $user_id, self::META_PENDING, true );

		if ( '' === $stored ) {
			return '';
		}

		$plain = Crypto::decrypt( $stored, 'pending:' . $user_id );

		if ( '' === $plain ) {
			self::clear_pending_secret( $user_id );

			return '';
		}

		$data = json_decode( $plain, true );

		if ( ! is_array( $data ) || ! isset( $data['secret'], $data['created_at'] ) || ! is_string( $data['secret'] ) ) {
			// Legacy pending secrets had no timestamp: expire them instead of
			// leaving an unbounded setup key in user meta.
			self::clear_pending_secret( $user_id );

			return '';
		}

		$created = (int) $data['created_at'];

		if ( $created <= 0 || ( time() - $created ) > self::PENDING_TTL ) {
			self::clear_pending_secret( $user_id );

			return '';
		}

		return $data['secret'];
	}

	public static function clear_pending_secret( int $user_id ): void {
		delete_user_meta( $user_id, self::META_PENDING );
	}

	/**
	 * Server-side trust epoch. It is part of the trusted-device MAC, so
	 * rotating it revokes every trusted browser for the user at once.
	 */
	public static function get_trust_epoch( int $user_id ): string {
		return (string) get_user_meta( $user_id, self::META_TRUST_EPOCH, true );
	}

	public static function rotate_trust_epoch( int $user_id ): string {
		return Atomic::run(
			'state',
			static function () use ( $user_id ): string {
				$epoch = bin2hex( random_bytes( 16 ) );
				update_user_meta( $user_id, self::META_TRUST_EPOCH, $epoch );

				return $epoch;
			}
		);
	}

	public static function ensure_trust_epoch( int $user_id ): string {
		return Atomic::run(
			'state',
			static function () use ( $user_id ): string {
				$epoch = self::get_trust_epoch( $user_id );

				return '' === $epoch ? self::rotate_trust_epoch( $user_id ) : $epoch;
			}
		);
	}

	public static function remaining_backup_codes( int $user_id ): int {
		$hashes = get_user_meta( $user_id, self::META_BACKUP, true );

		return is_array( $hashes ) ? count( $hashes ) : 0;
	}

	/**
	 * Codes are high-entropy random strings, then HMAC-hashed with the site
	 * salt and the owning user ID: bcrypt would cost ~10x on every failed
	 * login for no real gain.
	 *
	 * @return string[] Plaintext codes, for one-time display only (never stored plaintext).
	 */
	public static function generate_backup_codes( int $user_id ): array {
		return Atomic::run(
			'state',
			static function () use ( $user_id ): array {
				$codes  = array();
				$hashes = array();

				for ( $i = 0; $i < self::BACKUP_COUNT; $i++ ) {
					$raw     = Totp::base32_encode( random_bytes( 5 ) );
					$code    = substr( $raw, 0, 4 ) . '-' . substr( $raw, 4, 4 );
					$codes[] = $code;

					$hashes[] = self::hash_code( $user_id, $code );
				}

				update_user_meta( $user_id, self::META_BACKUP, $hashes );

				return $codes;
			}
		);
	}

	/**
	 * Stores the one-time display list encrypted in the transient. Never
	 * writes plaintext codes to wp_options/object cache.
	 *
	 * @param string[] $codes Plaintext codes to show once.
	 */
	public static function store_display_codes( int $user_id, array $codes ): bool {
		$json = wp_json_encode( array_values( array_map( 'strval', $codes ) ) );

		if ( ! is_string( $json ) ) {
			return false;
		}

		$cipher = Crypto::encrypt( $json, 'backup:' . $user_id );

		if ( '' === $cipher ) {
			self::log_config_error( $user_id, array( 'backup' ), 'encrypt_failed' );

			return false;
		}

		return set_transient( 'twofactor_wp_backup_' . $user_id, $cipher, self::BACKUP_TRANSIENT_TTL );
	}

	/**
	 * Returns and immediately deletes the encrypted one-time backup display.
	 *
	 * @return string[]
	 */
	public static function pull_display_codes( int $user_id ): array {
		$key      = 'twofactor_wp_backup_' . $user_id;
		$released = Atomic::run(
			'state',
			static function () use ( $key ): string {
				$value = Atomic::fresh_transient( $key );
				delete_transient( $key );

				return is_string( $value ) ? $value : '';
			}
		);

		if ( '' === $released ) {
			return array();
		}

		$json = Crypto::decrypt( $released, 'backup:' . $user_id );
		$list = '' === $json ? null : json_decode( $json, true );

		if ( ! is_array( $list ) ) {
			return array();
		}

		return array_values( array_filter( $list, 'is_string' ) );
	}

	public static function clear_display_codes( int $user_id ): void {
		delete_transient( 'twofactor_wp_backup_' . $user_id );
	}

	/**
	 * Atomically consumes a backup code. The whole read/remove/write cycle is
	 * serialized so two concurrent requests cannot both spend one code.
	 */
	public static function consume_backup_code( int $user_id, string $code ): bool {
		$normalized = self::normalize_code( $code );

		if ( strlen( $normalized ) < 8 ) {
			return false;
		}

		try {
			return (bool) Atomic::run(
				'state',
				static function () use ( $user_id, $normalized ): bool {
					self::flush_cache( $user_id );
					$hashes = get_user_meta( $user_id, self::META_BACKUP, true );

					if ( ! is_array( $hashes ) || array() === $hashes ) {
						return false;
					}

					$target = self::hash_code( $user_id, $normalized );

					foreach ( $hashes as $index => $hash ) {
						if ( is_string( $hash ) && hash_equals( $hash, $target ) ) {
							unset( $hashes[ $index ] );
							update_user_meta( $user_id, self::META_BACKUP, array_values( $hashes ) );

							return true;
						}
					}

					return false;
				}
			);
		} catch ( \Throwable $e ) {
			return false;
		}
	}

	/**
	 * Atomically records a used TOTP time-slice if it is newer than the last
	 * consumed one. Returns true only for the single winning request.
	 */
	public static function consume_totp_slice( int $user_id, int $slice ): bool {
		try {
			return (bool) Atomic::run(
				'state',
				static function () use ( $user_id, $slice ): bool {
					self::flush_cache( $user_id );
					$last = (int) get_user_meta( $user_id, self::META_LAST, true );

					if ( $slice <= $last ) {
						return false;
					}

					update_user_meta( $user_id, self::META_LAST, (string) $slice );

					return true;
				}
			);
		} catch ( \Throwable $e ) {
			return false;
		}
	}

	public static function normalize_code( string $code ): string {
		return strtoupper( (string) preg_replace( '/[^A-Za-z0-9]/', '', $code ) );
	}

	private static function hash_code( int $user_id, string $code ): string {
		return hash_hmac( 'sha256', $user_id . '|' . self::normalize_code( $code ), wp_salt( 'auth' ) . '|secondseal-backup' );
	}
}
