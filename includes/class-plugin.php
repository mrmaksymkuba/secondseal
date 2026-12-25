<?php
/**
 * Main plugin class.
 *
 * @package SecondSeal
 */

declare( strict_types=1 );

namespace SecondSeal;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Plugin {

	public const OPTION = 'twofactor_wp_settings';

	/**
	 * Registers everything. Runs on `plugins_loaded`.
	 */
	public static function boot(): void {
		Auth::hooks();
		Github_Updater::hooks();

		add_action( 'update_option_' . self::OPTION, array( self::class, 'on_option_updated' ), 10, 2 );

		if ( is_admin() ) {
			( new Admin\Admin() )->hooks();
			( new Admin\Manager() )->hooks();
			( new Admin\Profile() )->hooks();
		}
	}

	/**
	 * When the enforced-role scope changes, rotate the trust epoch of every
	 * browser that was remembered so an old trusted cookie cannot survive a
	 * role being excluded and later re-enabled.
	 *
	 * @param mixed $old_value Previous option value.
	 * @param mixed $new_value New option value.
	 */
	public static function on_option_updated( $old_value, $new_value ): void {
		$old = is_array( $old_value ) ? ( $old_value['enforce_roles'] ?? null ) : null;
		$new = is_array( $new_value ) ? ( $new_value['enforce_roles'] ?? null ) : null;

		$normalize = static function ( $roles ): array {
			if ( ! is_array( $roles ) ) {
				return array();
			}

			$clean = array_values( array_map( 'strval', array_filter( $roles, 'is_string' ) ) );
			sort( $clean );

			return $clean;
		};

		if ( $normalize( $old ) === $normalize( $new ) ) {
			return;
		}

		global $wpdb;

		try {
			$ids = $wpdb->get_col(
				$wpdb->prepare(
					"SELECT DISTINCT user_id FROM {$wpdb->usermeta} WHERE meta_key = %s",
					User::META_TRUST_EPOCH
				)
			);
		} catch ( \Throwable $e ) {
			return;
		}

		foreach ( (array) $ids as $id ) {
			$id = (int) $id;

			if ( $id > 0 ) {
				User::rotate_trust_epoch( $id );
			}
		}
	}

	/**
	 * @param string $key     Setting key.
	 * @param mixed  $default Fallback when the key is missing.
	 * @return mixed
	 */
	public static function option( string $key, $default = null ) {
		$options = get_option( self::OPTION, array() );

		if ( ! is_array( $options ) || ! array_key_exists( $key, $options ) ) {
			return $default;
		}

		return $options[ $key ];
	}

	/**
	 * Role slugs for which 2FA is enforced. When the enforce_roles option is
	 * missing (the safe default) every registered role is included. An empty
	 * array explicitly disables 2FA for all roles.
	 *
	 * @return string[]
	 */
	public static function enforced_roles(): array {
		$configured = self::option( 'enforce_roles', null );

		if ( ! is_array( $configured ) ) {
			$roles = array_keys( wp_roles()->get_names() );
		} else {
			$roles = $configured;
		}

		/**
		 * Filters the role slugs for which 2FA is enforced. Return an empty
		 * array to disable 2FA enforcement for everyone regardless of the
		 * stored option.
		 *
		 * @param string[]    $roles      Role slugs before filtering.
		 * @param array|null  $configured Stored option (null means default all).
		 */
		$roles = apply_filters( 'secondseal_enforce_roles', $roles, $configured );

		if ( ! is_array( $roles ) ) {
			return array();
		}

		$clean = array();

		foreach ( $roles as $role ) {
			if ( is_string( $role ) ) {
				$role = sanitize_key( $role );

				if ( '' !== $role ) {
					$clean[] = $role;
				}
			}
		}

		return array_values( array_unique( $clean ) );
	}

	/**
	 * True when the user's roles are inside the configured enforcement scope.
	 * Default (option absent, no filter): all users are in scope.
	 */
	public static function is_2fa_enforced_for_user( \WP_User $user ): bool {
		$configured = self::option( 'enforce_roles', null );
		$roles      = self::enforced_roles();

		if ( null === $configured && ! has_filter( 'secondseal_enforce_roles' ) ) {
			$enforced = true;
		} else {
			$user_roles = array();

			foreach ( (array) $user->roles as $role ) {
				if ( is_string( $role ) ) {
					$user_roles[] = sanitize_key( $role );
				}
			}

			$enforced = (bool) array_intersect( $user_roles, $roles );
		}

		/**
		 * Filters whether 2FA is enforced for one specific user. Runs after
		 * the role-based check (which already includes secondseal_enforce_roles).
		 *
		 * @param bool     $enforced Whether 2FA is enforced for the user.
		 * @param \WP_User $user     User object.
		 * @param string[] $roles    Effective enforced roles.
		 */
		return (bool) apply_filters( 'secondseal_enforce_for_user', $enforced, $user, $roles );
	}
}
