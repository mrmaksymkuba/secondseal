<?php
/**
 * One handler for every method action, one shared UI for profile and admin.
 *
 * @package SecondSeal
 */

declare( strict_types=1 );

namespace SecondSeal\Admin;

use SecondSeal\Atomic;
use SecondSeal\Auth;
use SecondSeal\Plugin;
use SecondSeal\Providers;
use SecondSeal\Providers\Provider;
use SecondSeal\Providers\Static_Provider;
use SecondSeal\Rate_Limiter;
use SecondSeal\Totp;
use SecondSeal\User;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// Every $_POST read in this class happens inside handle(), after
// check_admin_referer() with a dynamic action name the sniff cannot follow.
// phpcs:disable WordPress.Security.NonceVerification.Missing

final class Manager {

	public const NONCE = 'twofactor_manage';

	/**
	 * Actions that need the acting user's current password (re-auth) in
	 * addition to a valid session and nonce.
	 */
	public const REAUTH_ACTIONS = array( 'enable', 'confirm_totp', 'disable', 'backup', 'reset' );

	public function hooks(): void {
		add_action( 'admin_post_twofactor_manage', array( $this, 'handle' ) );
	}

	public function handle(): void {
		$target_id = isset( $_POST['user_id'] ) ? absint( wp_unslash( $_POST['user_id'] ) ) : 0;

		check_admin_referer( self::NONCE . '_' . $target_id );

		$target = get_user_by( 'id', $target_id );

		if ( ! $target instanceof \WP_User ) {
			wp_die( esc_html__( 'User not found.', 'secondseal' ), 404 );
		}

		if ( ! self::can_manage_user( $target_id ) ) {
			wp_die( esc_html__( 'You are not allowed to do that.', 'secondseal' ), 403 );
		}

		$action  = isset( $_POST['twofactor_action'] ) ? sanitize_key( wp_unslash( $_POST['twofactor_action'] ) ) : '';
		$method  = isset( $_POST['method'] ) ? sanitize_key( wp_unslash( $_POST['method'] ) ) : '';
		$context = isset( $_POST['twofactor_context'] ) && 'admin' === $_POST['twofactor_context'] ? 'admin' : 'profile';

		$flag = $this->process( $target, $action, $method, $context, (array) $_POST );

		if ( 'enabled' === $flag ) {
			/** Fires when a method is turned on for a user. */
			do_action( 'secondseal_user_enabled', (int) $target->ID, $method );
		} elseif ( 'disabled' === $flag ) {
			/** Fires when a method is turned off for a user. */
			do_action( 'secondseal_user_disabled', (int) $target->ID, $method );
		} elseif ( 'reset' === $flag ) {
			/** Fires when every method is removed for a user. */
			do_action( 'secondseal_user_disabled', (int) $target->ID, 'all' );
		}

		$this->redirect( $context, (int) $target->ID, $flag );
	}

	/**
	 * Whether the current actor may manage 2FA for a target. Uses the
	 * per-target edit_user meta capability (which WordPress core also uses
	 * to protect super admins) and refuses targets with higher privileges
	 * than the actor.
	 */
	public static function can_manage_user( int $target_id ): bool {
		$actor_id = get_current_user_id();

		if ( $target_id <= 0 ) {
			return false;
		}

		if ( $actor_id === $target_id ) {
			return true;
		}

		if ( ! current_user_can( 'edit_user', $target_id ) ) {
			return false;
		}

		if ( user_can( $target_id, 'manage_options' ) && ! current_user_can( 'manage_options' ) ) {
			return false;
		}

		if ( is_multisite() ) {
			if ( is_super_admin( $target_id ) && ! is_super_admin( $actor_id ) ) {
				return false;
			}

			if ( ! is_super_admin( $actor_id ) && ! user_can( $actor_id, 'manage_network_users' ) && ! is_user_member_of_blog( $target_id, get_current_blog_id() ) ) {
				return false;
			}
		}

		return true;
	}

	/**
	 * @param string $action Submitted action.
	 */
	public static function requires_reauth( string $action ): bool {
		return in_array( $action, self::REAUTH_ACTIONS, true );
	}

	/**
	 * Checks the acting user's current account password.
	 */
	public static function check_reauth( int $user_id, string $password ): bool {
		if ( $user_id <= 0 || '' === $password ) {
			return false;
		}

		$user = get_user_by( 'id', $user_id );

		if ( ! $user instanceof \WP_User ) {
			return false;
		}

		return wp_check_password( $password, (string) $user->user_pass, $user_id );
	}

	/**
	 * Re-authenticates when needed and runs one management action.
	 *
	 * @param \WP_User $target  Target account.
	 * @param string   $action  Action slug.
	 * @param string   $method  Method slug where relevant.
	 * @param string   $context 'admin' or 'profile'.
	 * @param array    $post    Submitted fields.
	 */
	private function process( \WP_User $target, string $action, string $method, string $context, array $post = array() ): string {
		if ( self::requires_reauth( $action ) ) {
			$password = isset( $post['twofactor_password'] ) && is_string( $post['twofactor_password'] )
				? (string) wp_unslash( $post['twofactor_password'] )
				: '';

			if ( ! self::check_reauth( get_current_user_id(), $password ) ) {
				return 'reauth_failed';
			}
		}

		try {
			return (string) Atomic::run(
				'state',
				function () use ( $target, $action, $method, $post ): string {
					User::flush_cache( (int) $target->ID );

					switch ( $action ) {
						case 'enable':
							return $this->enable( $target, $method, $post );

						case 'confirm_totp':
							return $this->confirm_totp( $target, $post );

						case 'disable':
							return $this->disable( $target, $method );

						case 'cancel_totp':
							User::clear_pending_secret( (int) $target->ID );

							return 'cancelled';

						case 'backup':
							return $this->new_backup_codes( $target );

						case 'reset':
							return $this->reset( $target, $post );

						case 'forget_device':
							Auth::forget_trusted( (int) $target->ID );

							return 'device_forgotten';

						default:
							return 'unknown';
					}
				}
			);
		} catch ( \Throwable $e ) {
			return 'config_error';
		}
	}

	/**
	 * Renders the shared management block.
	 */
	public static function render_methods( \WP_User $target, string $context ): void {
		$enabled   = Providers::enabled_for( (int) $target->ID );
		$all       = Providers::all();
		$pending   = User::get_pending_secret( (int) $target->ID );
		$remaining = User::remaining_backup_codes( (int) $target->ID );
		$codes     = User::pull_display_codes( (int) $target->ID );
		$broken    = User::broken_methods( (int) $target->ID );

		$notice = isset( $_GET['twofactor'] ) && is_string( $_GET['twofactor'] ) // phpcs:ignore WordPress.Security.NonceVerification.Recommended
			? sanitize_key( wp_unslash( $_GET['twofactor'] ) ) // phpcs:ignore WordPress.Security.NonceVerification.Recommended
			: '';

		require SECONDSEAL_DIR . 'admin/views/methods.php';
	}

	/**
	 * Reads a submitted field from the passed array, falling back to $_POST
	 * for internal callers/tests.
	 */
	private static function field( array $post, string $key ): string {
		if ( array_key_exists( $key, $post ) ) {
			$value = $post[ $key ];
		} elseif ( isset( $_POST[ $key ] ) ) {
			$value = $_POST[ $key ];
		} else {
			return '';
		}

		return is_string( $value ) ? (string) wp_unslash( $value ) : '';
	}

	private function enable( \WP_User $target, string $method, array $post = array() ): string {
		$provider = Providers::get( $method );

		if ( ! $provider instanceof Provider ) {
			return 'unknown';
		}

		if ( ! Plugin::is_2fa_enforced_for_user( $target ) ) {
			return 'role_disabled';
		}

		if ( 'totp' === $method ) {
			if ( ! User::set_pending_secret( (int) $target->ID, Totp::generate_secret() ) ) {
				return 'config_error';
			}

			return 'totp_setup';
		}

		if ( 'email' === $method ) {
			if ( ! is_email( $target->user_email ) ) {
				return 'no_email';
			}

			User::add_method( (int) $target->ID, $method );
			Auth::forget_trusted( (int) $target->ID );

			return 'enabled';
		}

		if ( 'static' === $method ) {
			$password = self::field( $post, 'twofactor_static' );
			$error    = Static_Provider::validate_password( $password, $target );

			if ( '' !== $error ) {
				return $error;
			}

			$hash = wp_hash_password( $password );

			if ( ! is_string( $hash ) || '' === $hash ) {
				return 'config_error';
			}

			update_user_meta( (int) $target->ID, User::META_STATIC, $hash );
			User::add_method( (int) $target->ID, $method );
			Auth::forget_trusted( (int) $target->ID );

			return 'enabled';
		}

		return 'unknown';
	}

	private function confirm_totp( \WP_User $target, array $post = array() ): string {
		if ( ! Plugin::is_2fa_enforced_for_user( $target ) ) {
			return 'role_disabled';
		}

		$user_id = (int) $target->ID;

		return (string) Atomic::run(
			'state',
			static function () use ( $target, $post, $user_id ): string {
				$secret = User::get_pending_secret( $user_id );
				$code   = trim( sanitize_text_field( self::field( $post, 'twofactor_code' ) ) );

				if ( '' === $secret ) {
					return 'expired';
				}

				$slice = Totp::verify( $secret, $code );

				if ( false === $slice ) {
					return 'bad_code';
				}

				if ( ! User::set_secret( $user_id, $secret ) ) {
					return 'config_error';
				}

				User::add_method( $user_id, 'totp' );
				User::clear_pending_secret( $user_id );

				// Consume the enrollment code's time-slice so the same code
				// cannot immediately be replayed to sign in.
				if ( ! User::consume_totp_slice( $user_id, (int) $slice ) ) {
					User::log_config_error( $user_id, array( 'totp' ), 'enrollment_slice' );

					return 'config_error';
				}

				Auth::forget_trusted( $user_id );
				self::ensure_backup_codes( $user_id );

				return 'enabled';
			}
		);
	}

	private function disable( \WP_User $target, string $method ): string {
		$provider = Providers::get( $method );

		if ( ! $provider instanceof Provider ) {
			return 'unknown';
		}

		$user_id = (int) $target->ID;

		return (string) Atomic::run(
			'state',
			static function () use ( $provider, $user_id, $method ): string {
				$provider->forget( $user_id );
				User::remove_method( $user_id, $method );
				User::clear_display_codes( $user_id );
				Auth::forget_trusted( $user_id );

				if ( ! User::is_enabled( $user_id ) || array() === User::methods( $user_id ) ) {
					User::clear_pending_secret( $user_id );
					User::clear_display_codes( $user_id );
					delete_user_meta( $user_id, User::META_BACKUP );
					Auth::clear_user_pending( $user_id );
					Rate_Limiter::reset_user( $user_id );
				}

				return 'disabled';
			}
		);
	}

	private function new_backup_codes( \WP_User $target ): string {
		$user_id = (int) $target->ID;

		if ( ! Plugin::is_2fa_enforced_for_user( $target ) ) {
			return 'role_disabled';
		}

		if ( ! User::is_enabled( $user_id ) ) {
			return 'not_enabled';
		}

		return (string) Atomic::run(
			'state',
			static function () use ( $user_id ): string {
				$codes = User::generate_backup_codes( $user_id );

				if ( ! User::store_display_codes( $user_id, $codes ) ) {
					return 'config_error';
				}

				return 'backup_ready';
			}
		);
	}

	private function reset( \WP_User $target, array $post = array() ): string {
		$confirm = self::field( $post, 'twofactor_confirm' );

		if ( '' === $confirm ) {
			return 'confirm_reset';
		}

		$user_id = (int) $target->ID;

		return (string) Atomic::run(
			'state',
			static function () use ( $user_id ): string {
				foreach ( Providers::all() as $provider ) {
					$provider->forget( $user_id );
				}

				delete_user_meta( $user_id, User::META_METHODS );
				delete_user_meta( $user_id, User::META_BACKUP );
				delete_user_meta( $user_id, User::META_LAST );
				User::clear_pending_secret( $user_id );
				User::clear_display_codes( $user_id );
				delete_transient( 'twofactor_wp_email_' . $user_id );
				delete_transient( 'twofactor_wp_email_sends_' . $user_id );
				Auth::clear_user_pending( $user_id );
				Rate_Limiter::reset_user( $user_id );
				Auth::forget_trusted( $user_id );

				return 'reset';
			}
		);
	}

	/**
	 * Re-enrollment rotates backup codes: old ones never survive a new key.
	 */
	private static function ensure_backup_codes( int $user_id ): void {
		$codes = User::generate_backup_codes( $user_id );

		if ( ! User::store_display_codes( $user_id, $codes ) ) {
			User::log_config_error( $user_id, array( 'backup' ), 'encrypt_failed' );
		}
	}

	private function redirect( string $context, int $user_id, string $flag ): void {
		if ( 'admin' === $context ) {
			$url = add_query_arg(
				array(
					'page'      => 'secondseal',
					'user'      => $user_id,
					'twofactor' => $flag,
				),
				admin_url( 'admin.php' )
			);
		} else {
			$url = add_query_arg(
				array(
					'page'      => 'secondseal-profile',
					'twofactor' => $flag,
				),
				admin_url( 'profile.php' )
			) . '#twofactor';
		}

		wp_safe_redirect( $url );
		exit;
	}
}
