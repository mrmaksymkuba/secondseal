<?php
/**
 * Provider registry.
 *
 * @package SecondSeal
 */

declare( strict_types=1 );

namespace SecondSeal;

use SecondSeal\Providers\Email_Provider;
use SecondSeal\Providers\Provider;
use SecondSeal\Providers\Static_Provider;
use SecondSeal\Providers\Totp_Provider;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Providers {

	/**
	 * @var array<string, Provider>|null
	 */
	private static ?array $instances = null;

	/**
	 * @return array<string, Provider>
	 */
	public static function all(): array {
		if ( null === self::$instances ) {
			$providers = array(
				new Totp_Provider(),
				new Email_Provider(),
				new Static_Provider(),
			);

			/** Allows integrations to register a custom second factor. */
			$providers = (array) apply_filters( 'secondseal_providers', $providers );

			self::$instances = array();

			foreach ( $providers as $provider ) {
				if ( $provider instanceof Provider && $provider->is_available() ) {
					self::$instances[ $provider->slug() ] = $provider;
				}
			}
		}

		return self::$instances;
	}

	public static function get( string $slug ): ?Provider {
		$all = self::all();

		return $all[ $slug ] ?? null;
	}

	/**
	 * Methods the user has enabled and that are ready to verify a code.
	 *
	 * @return array<string, Provider>
	 */
	public static function enabled_for( int $user_id ): array {
		$user = get_user_by( 'id', $user_id );

		if ( ! $user instanceof \WP_User || ! Plugin::is_2fa_enforced_for_user( $user ) ) {
			return array();
		}

		$enabled = array();

		foreach ( self::all() as $slug => $provider ) {
			if ( $provider->is_enabled( $user_id ) ) {
				$enabled[ $slug ] = $provider;
			}
		}

		return $enabled;
	}

	/**
	 * @return string[]
	 */
	public static function labels_for( int $user_id ): array {
		return array_map(
			static function ( Provider $provider ): string {
				return $provider->label();
			},
			self::enabled_for( $user_id )
		);
	}
}
