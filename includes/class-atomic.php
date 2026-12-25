<?php
/**
 * Cross-request mutex for security-critical state.
 *
 * WordPress transients and user meta are read-modify-write APIs: two PHP
 * workers can read the same value and overwrite each other. All one-time-code
 * consumption, pending-login state and rate-limit counters run inside this
 * short-lived advisory lock, backed by MySQL/MariaDB GET_LOCK() so the
 * critical section is serialized across HTTP workers and CLI processes.
 *
 * @package SecondSeal
 */

declare( strict_types=1 );

namespace SecondSeal;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Atomic {

	private static int $depth = 0;
	private static string $lock = '';
	private static bool $shutdown_registered = false;

	/**
	 * Runs a callback while holding the named lock. Nested calls reuse the
	 * outermost lock, so MySQL 5.7 (one named lock per connection) is safe.
	 *
	 * @template T
	 * @param string   $name     Lock domain, e.g. "state" or "mail:42".
	 * @param callable $callback Critical section.
	 * @return T
	 * @throws \RuntimeException When the lock cannot be acquired.
	 */
	public static function run( string $name, callable $callback ) {
		if ( self::$depth > 0 ) {
			++self::$depth;

			try {
				return $callback();
			} finally {
				--self::$depth;
			}
		}

		$lock = self::lock_name( $name );

		if ( ! self::acquire( $lock ) ) {
			throw new \RuntimeException( 'SecondSeal lock unavailable.' );
		}

		self::$lock             = $lock;
		self::$depth            = 1;

		if ( ! self::$shutdown_registered ) {
			self::$shutdown_registered = true;
			register_shutdown_function( array( self::class, 'release_on_shutdown' ) );
		}

		try {
			return $callback();
		} finally {
			self::$depth = 0;
			self::$lock  = '';
			self::release( $lock );
		}
	}

	public static function release_on_shutdown(): void {
		if ( '' !== self::$lock ) {
			self::release( self::$lock );
			self::$lock  = '';
			self::$depth = 0;
		}
	}

	/**
	 * Reads a transient bypassing this process's option cache, so a value
	 * written/deleted by another worker while waiting for the lock is seen.
	 *
	 * @return mixed
	 */
	public static function fresh_transient( string $key ) {
		self::flush_transient( $key );

		return get_transient( $key );
	}

	public static function flush_transient( string $key ): void {
		if ( ! function_exists( 'wp_cache_delete' ) ) {
			return;
		}

		wp_cache_delete( $key, 'options' );
		wp_cache_delete( '_transient_' . $key, 'options' );
		wp_cache_delete( '_transient_timeout_' . $key, 'options' );
		wp_cache_delete( 'notoptions', 'options' );
	}

	private static function lock_name( string $name ): string {
		global $wpdb;

		$db    = isset( $wpdb ) && is_object( $wpdb ) ? (string) ( $wpdb->dbname ?? '' ) : '';
		$scope = $db . '|' . ( isset( $wpdb ) && is_object( $wpdb ) ? (string) $wpdb->base_prefix : '' ) . '|' . $name;

		return 'ss_' . substr( hash( 'sha256', $scope ), 0, 40 );
	}

	private static function acquire( string $lock ): bool {
		global $wpdb;

		if ( ! isset( $wpdb ) || ! is_object( $wpdb ) || ! method_exists( $wpdb, 'get_var' ) ) {
			return false;
		}

		$result = $wpdb->get_var( $wpdb->prepare( 'SELECT GET_LOCK(%s, %d)', $lock, 10 ) );

		return '1' === (string) $result;
	}

	private static function release( string $lock ): void {
		global $wpdb;

		if ( ! isset( $wpdb ) || ! is_object( $wpdb ) || ! method_exists( $wpdb, 'get_var' ) ) {
			return;
		}

		$wpdb->get_var( $wpdb->prepare( 'SELECT RELEASE_LOCK(%s)', $lock ) );
	}
}
