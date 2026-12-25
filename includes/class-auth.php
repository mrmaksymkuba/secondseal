<?php
/**
 * Login gate: password first, then a separate verification step.
 *
 * The pending login lives in a short-lived transient + HttpOnly cookie.
 * No secret ever travels in a URL, and the step expires after 5 minutes.
 *
 * @package SecondSeal
 */

declare( strict_types=1 );

namespace SecondSeal;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Auth {

	public const COOKIE = 'twofactor_wp_pending';

	/**
	 * Remembers a browser that already passed the second factor.
	 */
	public const TRUST_COOKIE = 'secondseal_trusted';

	private const TTL         = 300;
	private const MAX_TRIES   = 5;
	private const TRUST_DAYS  = 30;

	/**
	 * Set by core when the current request authenticated with an application
	 * password. Those are machine credentials and must not be blocked. We keep
	 * the user ID, not a bare flag: one request may authenticate more than one
	 * account (system.multicall), and the exemption must not leak to others.
	 */
	private static $app_password_user_id = 0;

	/**
	 * User who already passed a second-factor check earlier in this request
	 * through secondseal_check_code(). Custom forms can call the public API
	 * and then run wp_signon()/wp_authenticate() again in the same request.
	 */
	private static $verified_user_id = 0;

	public static function hooks(): void {
		add_filter( 'authenticate', array( self::class, 'reset_app_password_marker' ), 19, 3 );
		add_filter( 'authenticate', array( self::class, 'intercept' ), 30, 3 );
		add_filter( 'authenticate', array( self::class, 'block_xmlrpc_auth' ), 31, 3 );
		add_action( 'application_password_did_authenticate', array( self::class, 'mark_app_password' ), 10, 2 );
		add_action( 'wp_set_password', array( self::class, 'rotate_epoch_on_password_set' ), 10, 3 );
		add_action( 'after_password_reset', array( self::class, 'rotate_epoch_on_password_reset' ), 10, 1 );
		add_action( 'login_init', array( self::class, 'maybe_render_step' ) );
		add_action( 'login_enqueue_scripts', array( self::class, 'login_styles' ) );
		add_filter( 'login_message', array( self::class, 'login_notice' ) );
		add_action( 'wp_logout', array( self::class, 'clear_trust_cookie' ) );
	}

	/**
	 * Runs before core's application-password callback (priority 20) on every
	 * wp_authenticate() call, so a marker from an earlier call in the same
	 * request cannot exempt the next one.
	 *
	 * @param \WP_User|\WP_Error|null $user       Incoming value.
	 * @param string                  $username   Submitted login.
	 * @param string                  $password   Submitted password.
	 * @return \WP_User|\WP_Error|null
	 */
	public static function reset_app_password_marker( $user, $username = '', $password = '' ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter
		self::$app_password_user_id = 0;

		return $user;
	}

	/**
	 * Core fires this from its own authenticate callback (priority 20), before
	 * our XML-RPC guard runs.
	 *
	 * @param \WP_User $user Authenticated user.
	 * @param array    $item Application password row.
	 */
	public static function mark_app_password( $user, $item ): void { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter
		if ( $user instanceof \WP_User ) {
			self::$app_password_user_id = (int) $user->ID;
		}
	}

	/**
	 * The trust MAC already includes the password hash, so a password change
	 * invalidates old cookies. Rotating the epoch as well makes the state
	 * change explicit and testable.
	 *
	 * @param string         $password      New password (unused).
	 * @param int            $user_id       User ID.
	 * @param \WP_User|mixed $old_user_data Previous user object, when provided.
	 */
	public static function rotate_epoch_on_password_set( $password = '', $user_id = 0, $old_user_data = null ): void { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter
		$user_id = (int) $user_id;

		if ( $user_id > 0 ) {
			User::rotate_trust_epoch( $user_id );
		}
	}

	/**
	 * @param \WP_User|mixed $user User object from after_password_reset.
	 */
	public static function rotate_epoch_on_password_reset( $user ): void {
		if ( $user instanceof \WP_User ) {
			User::rotate_trust_epoch( (int) $user->ID );
		}
	}

	/**
	 * XML-RPC has no login screen, so a valid password there must not skip the
	 * second factor. Application passwords keep working.
	 *
	 * @param \WP_User|\WP_Error|null $user     Result of the password check.
	 * @param string                  $username Submitted login.
	 * @param string                  $password Submitted password.
	 * @return \WP_User|\WP_Error|null
	 */
	public static function block_xmlrpc_auth( $user, $username, $password ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter
		if ( ! $user instanceof \WP_User ) {
			// Wrong password: leave the original error untouched, so the
			// response does not reveal that the account uses 2FA.
			return $user;
		}

		if ( ! defined( 'XMLRPC_REQUEST' ) || ! XMLRPC_REQUEST ) {
			return $user;
		}

		if ( self::$app_password_user_id === (int) $user->ID ) {
			return $user;
		}

		if ( ! Plugin::is_2fa_enforced_for_user( $user ) || array() === User::methods( (int) $user->ID ) ) {
			return $user;
		}

		if ( ! User::is_enabled( (int) $user->ID ) ) {
			self::report_config_error( (int) $user->ID );

			return self::config_error();
		}

		return new \WP_Error(
			'secondseal_xmlrpc_2fa',
			__( 'This account uses two-factor authentication. Sign in through the login form, or use an application password.', 'secondseal' ),
			array( 'status' => 403 )
		);
	}

	/**
	 * Explains why the user is back on the password form (expired step,
	 * too many wrong codes).
	 */
	public static function login_notice( string $message ): string {
		if ( ! isset( $_GET['twofactor'] ) || ! is_string( $_GET['twofactor'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended
			return $message;
		}

		$flag = sanitize_key( wp_unslash( $_GET['twofactor'] ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended

		$notices = array(
			'expired'      => __( 'The two-factor step expired. Sign in again.', 'secondseal' ),
			'too_many'     => __( 'Too many incorrect codes. Sign in again.', 'secondseal' ),
			'locked'       => __( 'Too many verification attempts. Please wait a few minutes and try again.', 'secondseal' ),
			'config_error' => __( 'Two-factor authentication is configured for this account but its data could not be loaded. Sign-in is blocked until an administrator resets or repairs it.', 'secondseal' ),
		);

		if ( ! isset( $notices[ $flag ] ) ) {
			return $message;
		}

		return $message . '<p class="message">' . esc_html( $notices[ $flag ] ) . '</p>';
	}

	public static function login_styles(): void {
		if ( ! isset( $_GET['step'] ) || 'verify' !== $_GET['step'] ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended
			return;
		}

		wp_enqueue_style(
			'secondseal-login',
			SECONDSEAL_URL . 'assets/login.css',
			array(),
			SECONDSEAL_VERSION
		);
	}

	/**
	 * @param \WP_User|\WP_Error|null $user     Result of the password check.
	 * @param string                  $username Submitted login.
	 * @param string                  $password Submitted password.
	 * @return \WP_User|\WP_Error|null
	 */
	public static function intercept( $user, $username, $password ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter
		if ( ! $user instanceof \WP_User ) {
			return $user;
		}

		// Cookie-only authentication (empty credentials) is not a password login.
		if ( '' === (string) $username || '' === (string) $password ) {
			return $user;
		}

		// Application passwords are machine credentials and stay exempt.
		if ( self::$app_password_user_id === (int) $user->ID ) {
			return $user;
		}

		if ( ! Plugin::is_2fa_enforced_for_user( $user ) ) {
			return $user;
		}

		$user_id = (int) $user->ID;
		$methods = User::methods( $user_id );

		if ( array() === $methods ) {
			return $user;
		}

		// XML-RPC has no way to ask for a code; block_xmlrpc_auth() (priority
		// 31) keeps the explicit policy and leaves application passwords alone.
		if ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) {
			return $user;
		}

		// WP-CLI, cron and explicitly marked system requests are not
		// interactive logins.
		if ( self::is_system_request() ) {
			return $user;
		}

		$context = self::request_context();

		// Fail closed: stored methods that cannot be configured/decrypted
		// (bad salt, corrupt ciphertext, missing OpenSSL, invalid email) must
		// never silently drop the second factor.
		if ( ! User::is_enabled( $user_id ) ) {
			self::report_config_error( $user_id );

			if ( self::is_login_request() ) {
				wp_safe_redirect( add_query_arg( 'twofactor', 'config_error', wp_login_url() ) );
				exit;
			}

			return self::config_error();
		}

		if ( self::$verified_user_id === $user_id ) {
			return $user;
		}

		/**
		 * Filters whether an integration has already enforced 2FA for this
		 * request. Return true only after secondseal_check_code() succeeded
		 * for this user or when the integration handles the challenge itself.
		 */
		if ( (bool) apply_filters( 'secondseal_bypass_2fa_gate', false, $user, $context ) ) {
			return $user;
		}

		// This browser already passed the check within the trust window.
		if ( self::is_trusted( $user ) ) {
			return $user;
		}

		if ( self::is_login_request() ) {
			$ip   = Rate_Limiter::client_ip();
			$lock = Rate_Limiter::is_locked( $user_id, $ip );

			if ( $lock['locked'] ) {
				wp_safe_redirect( add_query_arg( 'twofactor', 'locked', wp_login_url() ) );
				exit;
			}

			$token = self::start_challenge( $user );

			if ( is_wp_error( $token ) ) {
				$code = $token->get_error_code();

				if ( in_array( $code, array( 'secondseal_locked', 'secondseal_rate_limited' ), true ) ) {
					wp_safe_redirect( add_query_arg( 'twofactor', 'locked', wp_login_url() ) );
					exit;
				}

				if ( 'secondseal_config_error' === $code ) {
					wp_safe_redirect( add_query_arg( 'twofactor', 'config_error', wp_login_url() ) );
					exit;
				}

				return $token;
			}

			wp_safe_redirect( add_query_arg( 'step', 'verify', wp_login_url() ) );
			exit;
		}

		/** Fires when a password login is stopped until a second factor is verified. */
		do_action( 'secondseal_2fa_required', $user, $context );

		$error = new \WP_Error(
			'secondseal_2fa_required',
			__( 'Two-factor authentication is required. Verify a code to finish signing in.', 'secondseal' ),
			array(
				'status'  => 403,
				'user_id' => $user_id,
				'context' => $context,
			)
		);

		/**
		 * Filters the challenge/error returned outside wp-login.php. Custom
		 * forms, WooCommerce handlers and REST endpoints can inspect it and
		 * either start the built-in challenge or verify a code inline.
		 */
		return apply_filters( 'secondseal_2fa_required_error', $error, $user, $context );
	}

	/**
	 * Logs and fires an action for unreadable configured 2FA methods.
	 */
	private static function report_config_error( int $user_id ): void {
		$broken = User::broken_methods( $user_id );

		User::log_config_error( $user_id, array() === $broken ? User::methods( $user_id ) : $broken, 'unreadable' );
	}

	/**
	 * Safe fail-closed error returned when configured 2FA data cannot load.
	 */
	private static function config_error(): \WP_Error {
		return new \WP_Error(
			'secondseal_config_error',
			__( 'Two-factor authentication is configured for this account but its data could not be loaded. Sign-in is blocked until an administrator resets or repairs it.', 'secondseal' ),
			array( 'status' => 503 )
		);
	}

	/**
	 * Starts a pending login challenge for a custom login form and sets the
	 * HttpOnly pending cookie. The caller can then redirect to the built-in
	 * verification screen (wp_login_url() + ?step=verify) or treat the return
	 * value as success. Returns the pending token or a WP_Error.
	 *
	 * @param \WP_User $user Target user whose password was already verified.
	 * @param array    $args Optional 'redirect' (URL), 'remember' (bool) and 'trust' (bool).
	 * @return string|\WP_Error
	 */
	public static function start_challenge( \WP_User $user, array $args = array() ) {
		$user_id = (int) $user->ID;

		if ( ! Plugin::is_2fa_enforced_for_user( $user ) ) {
			return new \WP_Error(
				'secondseal_not_enabled',
				__( 'Two-factor authentication is not enabled for this account.', 'secondseal' ),
				array( 'status' => 400 )
			);
		}

		if ( ! User::is_enabled( $user_id ) ) {
			if ( array() !== User::methods( $user_id ) ) {
				self::report_config_error( $user_id );

				return self::config_error();
			}

			return new \WP_Error(
				'secondseal_not_enabled',
				__( 'Two-factor authentication is not enabled for this account.', 'secondseal' ),
				array( 'status' => 400 )
			);
		}

		try {
			return Atomic::run(
				'state',
				static function () use ( $user, $user_id, $args ) {
					User::flush_cache( $user_id );
					$ip   = Rate_Limiter::client_ip();
					$lock = Rate_Limiter::is_locked( $user_id, $ip );

					if ( $lock['locked'] ) {
						return new \WP_Error(
							'secondseal_locked',
							__( 'Too many verification attempts. Please try again later.', 'secondseal' ),
							array(
								'status'      => 429,
								'retry_after' => (int) $lock['retry_after'],
							)
						);
					}

					$limit = Rate_Limiter::check_challenge_limit( $user_id, $ip );

					if ( ! $limit['allowed'] ) {
						return new \WP_Error(
							'secondseal_rate_limited',
							__( 'Too many sign-in attempts. Please try again later.', 'secondseal' ),
							array(
								'status'      => 429,
								'retry_after' => (int) $limit['retry_after'],
							)
						);
					}

					$token = self::create_pending( $user, $args );

					if ( '' === $token ) {
						return new \WP_Error( 'twofactor_error', __( 'Could not start the two-factor check. Please try again.', 'secondseal' ) );
					}

					self::set_cookie( $token );
					Rate_Limiter::record_challenge_start( $user_id, $ip );

					return $token;
				}
			);
		} catch ( \Throwable $e ) {
			return new \WP_Error(
				'secondseal_locked',
				__( 'Too many verification attempts. Please try again later.', 'secondseal' ),
				array( 'status' => 429, 'retry_after' => 60 )
			);
		}
	}

	private static function is_system_request(): bool {
		if ( defined( 'WP_CLI' ) && WP_CLI ) {
			return true;
		}

		if ( function_exists( 'wp_doing_cron' ) && wp_doing_cron() ) {
			return true;
		}

		if ( defined( 'DOING_CRON' ) && DOING_CRON ) {
			return true;
		}

		/** Filters whether the current request is a non-interactive system request. */
		return (bool) apply_filters( 'secondseal_is_system_request', false );
	}

	private static function request_context(): string {
		if ( defined( 'WP_CLI' ) && WP_CLI ) {
			return 'cli';
		}

		if ( ( function_exists( 'wp_doing_cron' ) && wp_doing_cron() ) || ( defined( 'DOING_CRON' ) && DOING_CRON ) ) {
			return 'cron';
		}

		if ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) {
			return 'xmlrpc';
		}

		if ( ( function_exists( 'wp_is_serving_rest_request' ) && wp_is_serving_rest_request() ) || ( defined( 'REST_REQUEST' ) && REST_REQUEST ) ) {
			return 'rest';
		}

		if ( isset( $GLOBALS['pagenow'] ) && 'wp-login.php' === $GLOBALS['pagenow'] ) {
			return 'login';
		}

		return 'web';
	}

	/**
	 * Renders and processes the code form. Runs at the very start of
	 * wp-login.php, before any output.
	 */
	public static function maybe_render_step(): void {
		if ( ! isset( $_GET['step'] ) || 'verify' !== $_GET['step'] ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended
			return;
		}

		$token   = self::get_cookie_token();
		$pending = self::get_pending( $token );

		if ( ! is_array( $pending ) ) {
			self::clear_cookie();
			wp_safe_redirect( add_query_arg( 'twofactor', 'expired', wp_login_url() ) );
			exit;
		}

		$user = get_user_by( 'id', (int) $pending['user_id'] );

		if ( ! $user instanceof \WP_User ) {
			self::destroy_pending( $token );
			self::clear_cookie();
			wp_safe_redirect( add_query_arg( 'twofactor', 'expired', wp_login_url() ) );
			exit;
		}

		if ( ! User::is_enabled( (int) $user->ID ) ) {
			self::destroy_pending( $token, (int) $user->ID );
			self::clear_cookie();

			$flag = array() !== User::methods( (int) $user->ID ) ? 'config_error' : 'expired';
			wp_safe_redirect( add_query_arg( 'twofactor', $flag, wp_login_url() ) );
			exit;
		}

		$ip   = Rate_Limiter::client_ip();
		$lock = Rate_Limiter::is_locked( (int) $user->ID, $ip );

		if ( $lock['locked'] ) {
			self::destroy_pending( $token );
			self::clear_cookie();
			wp_safe_redirect( add_query_arg( 'twofactor', 'locked', wp_login_url() ) );
			exit;
		}

		$email_note = self::maybe_send_email_code( $user );

		$error    = '';
		$redirect = '';

		if ( self::is_post() ) {
			$code = isset( $_POST['twofactor_code'] ) && is_string( $_POST['twofactor_code'] ) // phpcs:ignore WordPress.Security.NonceVerification.Missing -- login step, no form nonce exists.
				? (string) wp_unslash( $_POST['twofactor_code'] ) // phpcs:ignore WordPress.Security.NonceVerification.Missing,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- codes are compared verbatim.
				: '';

			try {
				$result = Atomic::run(
					'state',
					static function () use ( $user, $token, $code ): array {
						User::flush_cache( (int) $user->ID );
						$current = self::get_pending( $token );

						if ( ! is_array( $current ) || (int) ( $current['user_id'] ?? 0 ) !== (int) $user->ID ) {
							return array( 'redirect' => 'expired' );
						}

						if ( self::verify_code( (int) $user->ID, $code, 'wp-login' ) ) {
							self::finish( $user, $current, $token );

							return array( 'redirect' => 'expired' );
						}

						$tries = (int) ( $current['tries'] ?? 0 ) + 1;

						if ( $tries >= self::MAX_TRIES ) {
							self::destroy_pending( $token, (int) $user->ID );

							return array( 'redirect' => 'too_many' );
						}

						$lock = Rate_Limiter::is_locked( (int) $user->ID, Rate_Limiter::client_ip() );

						if ( $lock['locked'] ) {
							self::destroy_pending( $token, (int) $user->ID );

							return array( 'redirect' => 'locked' );
						}

						$expires = (int) ( $current['expires'] ?? ( time() + self::TTL ) );
						$ttl     = $expires - time();

						if ( $ttl <= 0 ) {
							self::destroy_pending( $token, (int) $user->ID );

							return array( 'redirect' => 'expired' );
						}

						$current['tries'] = $tries;
						set_transient( self::pending_key( $token ), $current, $ttl );

						return array( 'error' => __( 'That code did not work. Try again.', 'secondseal' ) );
					}
				);
			} catch ( \Throwable $e ) {
				$result = array( 'redirect' => 'locked' );
			}

			if ( isset( $result['redirect'] ) ) {
				self::clear_cookie();
				wp_safe_redirect( add_query_arg( 'twofactor', (string) $result['redirect'], wp_login_url() ) );
				exit;
			}

			$error = (string) ( $result['error'] ?? '' );
		}

		self::render_page( $user, $error, $email_note );
	}

	/**
	 * Any enabled method, then a backup code. Failed attempts feed the
	 * per-user/per-IP limiter; a successful check clears the user's failures
	 * and marks the user as verified for the rest of this request.
	 */
	public static function verify_code( int $user_id, string $code, string $context = 'api' ): bool {
		$user = get_user_by( 'id', $user_id );

		if ( ! $user instanceof \WP_User || ! Plugin::is_2fa_enforced_for_user( $user ) ) {
			return false;
		}

		try {
			return (bool) Atomic::run(
				'state',
				static function () use ( $user_id, $code, $context ): bool {
					// Re-read storage fresh: while we waited for the lock another
					// request may have enabled/disabled a method or spent a code.
					User::flush_cache( $user_id );
					$methods = User::methods( $user_id );
					$enabled = Providers::enabled_for( $user_id );

					if ( array() === $enabled ) {
						if ( array() !== $methods ) {
							User::log_config_error( $user_id, User::broken_methods( $user_id ), 'unreadable' );
						}

						return false;
					}

					$ip   = Rate_Limiter::client_ip();
					$lock = Rate_Limiter::is_locked( $user_id, $ip );

					if ( $lock['locked'] ) {
						return false;
					}

					$code = trim( $code );
					$ok   = false;
					$slug = '';

					if ( '' !== $code ) {
						foreach ( $enabled as $provider ) {
							if ( $provider->accepts( $code ) && $provider->verify( $user_id, $code ) ) {
								$ok   = true;
								$slug = $provider->slug();
								break;
							}
						}

						// Backup codes only exist alongside at least one enabled
						// method; a user with 2FA effectively off cannot use them.
						if ( ! $ok && User::consume_backup_code( $user_id, $code ) ) {
							$ok   = true;
							$slug = 'backup';
						}
					}

					if ( $ok ) {
						Rate_Limiter::clear( $user_id, $ip );
						self::$verified_user_id = $user_id;

						/** Fires after a successful second-factor check. */
						do_action( 'secondseal_verified', $user_id, $slug );

						return true;
					}

					Rate_Limiter::record_failure( $user_id, $ip, $context );

					return false;
				}
			);
		} catch ( \Throwable $e ) {
			return false;
		}
	}

	/**
	 * Sends a code on entering the step, or a new one on the resend link.
	 * Returns a human note for the form.
	 */
	private static function maybe_send_email_code( \WP_User $user ): string {
		$provider = Providers::get( 'email' );

		if ( ! $provider instanceof Providers\Provider || ! $provider->is_enabled( (int) $user->ID ) ) {
			return '';
		}

		$resend = isset( $_GET['resend'] ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended

		$sent = Mailer::send( $user, $resend );

		if ( ! $sent ) {
			$reason = Mailer::last_error();

			if ( in_array( $reason, array( 'cooldown', 'limit' ), true ) ) {
				return Mailer::error_message( $reason );
			}

			return __( 'The email code could not be sent. Use another method.', 'secondseal' );
		}

		return sprintf(
			/* translators: %s: masked email address. */
			__( 'We emailed a code to %s.', 'secondseal' ),
			Mailer::mask_email( (string) $user->user_email )
		);
	}

	private static function finish( \WP_User $user, array $pending, string $token ): bool {
		$current = self::get_pending( $token );

		if ( ! is_array( $current ) || (int) ( $current['user_id'] ?? 0 ) !== (int) $user->ID ) {
			return false;
		}

		self::destroy_pending( $token, (int) $user->ID );
		self::clear_cookie();

		wp_set_auth_cookie( (int) $user->ID, ! empty( $current['remember'] ), is_ssl() );

		/** This action is documented in wp-includes/user.php */
		do_action( 'wp_login', $user->user_login, $user );

		// Trust is explicit opt-in: a "remember this browser" checkbox on the
		// verification form, or the trust arg/filter in an integration. Never
		// issued implicitly just because a code was entered.
		$trust = ! empty( $current['trust'] ) || ! empty( $_POST['twofactor_remember'] ); // phpcs:ignore WordPress.Security.NonceVerification.Missing

		if ( $trust ) {
			self::remember_device( $user );
		}

		$redirect = ! empty( $current['redirect'] ) ? $current['redirect'] : admin_url();

		wp_safe_redirect( $redirect );
		exit;
	}

	/**
	 * @param \WP_User $user Target user.
	 * @param array    $args Optional 'redirect', 'remember' and 'trust' overrides.
	 */
	private static function create_pending( \WP_User $user, array $args = array() ): string {
		$user_id = (int) $user->ID;

		// Keep at most one pending login per user: prevents option bloat from
		// repeated password POSTs and invalidates older pending tokens.
		$previous = Atomic::fresh_transient( self::active_pending_key( $user_id ) );

		if ( is_string( $previous ) && '' !== $previous ) {
			delete_transient( 'twofactor_wp_pending_' . $previous );
		}

		$redirect = '';

		if ( array_key_exists( 'redirect', $args ) ) {
			$redirect = esc_url_raw( (string) $args['redirect'] );
		} elseif ( array_key_exists( 'redirect_to', $args ) ) {
			$redirect = esc_url_raw( (string) $args['redirect_to'] );
		} elseif ( isset( $_REQUEST['redirect_to'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended
			$redirect = esc_url_raw( wp_unslash( (string) $_REQUEST['redirect_to'] ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended
		}

		if ( array_key_exists( 'remember', $args ) ) {
			$remember = ! empty( $args['remember'] );
		} else {
			$remember = ! empty( $_POST['rememberme'] ); // phpcs:ignore WordPress.Security.NonceVerification.Missing
		}

		$trust = ! empty( $args['trust'] );

		$token = bin2hex( random_bytes( 32 ) );

		$data = array(
			'user_id'  => $user_id,
			'remember' => $remember,
			'trust'    => $trust,
			'redirect' => $redirect,
			'tries'    => 0,
			'expires'  => time() + self::TTL,
		);

		if ( ! set_transient( self::pending_key( $token ), $data, self::TTL ) ) {
			return '';
		}

		set_transient( self::active_pending_key( $user_id ), hash( 'sha256', $token ), self::TTL );

		return $token;
	}

	/**
	 * Invalidates any active pending login for a user (admin reset/disable).
	 */
	public static function clear_user_pending( int $user_id ): void {
		try {
			Atomic::run(
				'state',
				static function () use ( $user_id ): void {
					$active = Atomic::fresh_transient( self::active_pending_key( $user_id ) );

					if ( is_string( $active ) && '' !== $active ) {
						delete_transient( 'twofactor_wp_pending_' . $active );
					}

					delete_transient( self::active_pending_key( $user_id ) );
				}
			);
		} catch ( \Throwable $e ) {
			return;
		}
	}

	private static function pending_key( string $token ): string {
		return 'twofactor_wp_pending_' . hash( 'sha256', $token );
	}

	private static function active_pending_key( int $user_id ): string {
		return 'twofactor_wp_pending_active_' . $user_id;
	}

	/**
	 * @return array<string, mixed>|false
	 */
	private static function get_pending( string $token ) {
		if ( '' === $token ) {
			return false;
		}

		return Atomic::fresh_transient( self::pending_key( $token ) );
	}

	private static function destroy_pending( string $token, int $user_id = 0 ): void {
		if ( '' === $token ) {
			return;
		}

		$hash = hash( 'sha256', $token );
		delete_transient( 'twofactor_wp_pending_' . $hash );

		if ( $user_id > 0 ) {
			$active = Atomic::fresh_transient( self::active_pending_key( $user_id ) );

			if ( $active === $hash ) {
				delete_transient( self::active_pending_key( $user_id ) );
			}
		}
	}

	/**
	 * Only the real login form triggers the second step: XML-RPC, REST and
	 * WP-CLI authenticate without cookies and would break otherwise.
	 */
	private static function is_login_request(): bool {
		return isset( $GLOBALS['pagenow'] )
			&& 'wp-login.php' === $GLOBALS['pagenow']
			&& self::is_post()
			&& ! defined( 'XMLRPC_REQUEST' )
			&& ! defined( 'REST_REQUEST' )
			&& ! defined( 'WP_CLI' );
	}

	/**
	 * Kept as one helper so the request method is sanitized in a single place.
	 */
	private static function is_post(): bool {
		return isset( $_SERVER['REQUEST_METHOD'] )
			&& 'POST' === strtoupper( sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) );
	}

	private static function get_cookie_token(): string {
		if ( empty( $_COOKIE[ self::COOKIE ] ) || ! is_string( $_COOKIE[ self::COOKIE ] ) ) {
			return '';
		}

		$raw   = sanitize_text_field( wp_unslash( $_COOKIE[ self::COOKIE ] ) );
		$token = (string) preg_replace( '/[^a-f0-9]/', '', $raw );

		return strlen( $token ) >= 32 ? $token : '';
	}

	/**
	 * True when this browser holds a valid, unexpired, correctly signed
	 * trust cookie for the user. The signature includes the password hash
	 * and the server-side trust epoch, so a password change, reset, disable
	 * or re-enrollment invalidates every trusted device at once.
	 */
	public static function is_trusted( \WP_User $user ): bool {
		if ( self::trust_days() <= 0 ) {
			return false;
		}

		$raw = self::get_trust_cookie();

		if ( '' === $raw ) {
			return false;
		}

		$parts = explode( '|', $raw );

		if ( 3 !== count( $parts ) ) {
			return false;
		}

		list( $user_id, $expires, $mac ) = $parts;

		if ( (int) $user_id !== (int) $user->ID || (int) $expires < time() ) {
			return false;
		}

		$epoch = User::get_trust_epoch( (int) $user->ID );

		return hash_equals(
			self::trust_mac( (int) $user->ID, (int) $expires, (string) $user->user_pass, $epoch ),
			(string) $mac
		);
	}

	/**
	 * Revokes trusted devices for a user by rotating the trust epoch. When
	 * called with no user ID (or the current user), the current browser's
	 * cookie is also cleared; targeting another user never touches the
	 * current browser's cookie.
	 */
	public static function forget_trusted( int $user_id = 0 ): void {
		if ( $user_id <= 0 ) {
			$user_id = get_current_user_id();
		}

		if ( $user_id > 0 ) {
			User::rotate_trust_epoch( $user_id );
		}

		$raw           = self::get_trust_cookie();
		$cookie_user   = 0;

		if ( '' !== $raw ) {
			$parts = explode( '|', $raw );

			if ( 3 === count( $parts ) ) {
				$cookie_user = (int) $parts[0];
			}
		}

		if ( $user_id <= 0 || $cookie_user === $user_id || ( 0 === $cookie_user && get_current_user_id() === $user_id ) ) {
			self::cookie( self::TRUST_COOKIE, '', time() - 3600 );
		}
	}

	/**
	 * Trusted-device window in days. The secondseal_trust_days filter can
	 * shorten it or return 0 to disable browser trust entirely.
	 */
	public static function trust_days(): int {
		return (int) apply_filters( 'secondseal_trust_days', self::TRUST_DAYS );
	}

	/**
	 * Clears the current browser's trust cookie on logout without rotating
	 * the server-side epoch, so other devices remain trusted.
	 */
	public static function clear_trust_cookie( $user_id = 0 ): void { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter
		self::cookie( self::TRUST_COOKIE, '', time() - 3600 );
	}

	private static function remember_device( \WP_User $user ): void {
		$days = self::trust_days();

		if ( $days <= 0 ) {
			self::cookie( self::TRUST_COOKIE, '', time() - 3600 );

			return;
		}

		$user_id = (int) $user->ID;
		$epoch   = User::ensure_trust_epoch( $user_id );
		$expires = time() + $days * DAY_IN_SECONDS;
		$value   = $user_id . '|' . $expires . '|' . self::trust_mac( $user_id, $expires, (string) $user->user_pass, $epoch );

		self::cookie( self::TRUST_COOKIE, $value, $expires );

		/** Fires when a browser is remembered for the trust period. */
		do_action( 'secondseal_device_trusted', $user_id, $expires );
	}

	/**
	 * Public wrapper: lets integrations mark the browser after their own check.
	 */
	public static function trust_device( \WP_User $user ): void {
		self::remember_device( $user );
	}

	private static function trust_mac( int $user_id, int $expires, string $password_hash, string $epoch ): string {
		return hash_hmac(
			'sha256',
			$user_id . '|' . $expires,
			wp_salt( 'auth' ) . '|secondseal-trust|' . $epoch . '|' . $password_hash
		);
	}

	private static function get_trust_cookie(): string {
		if ( empty( $_COOKIE[ self::TRUST_COOKIE ] ) || ! is_string( $_COOKIE[ self::TRUST_COOKIE ] ) ) {
			return '';
		}

		return sanitize_text_field( wp_unslash( $_COOKIE[ self::TRUST_COOKIE ] ) );
	}

	private static function set_cookie( string $token ): void {
		self::cookie( self::COOKIE, $token, time() + self::TTL );
	}

	private static function clear_cookie(): void {
		self::cookie( self::COOKIE, '', time() - 3600 );
	}

	private static function cookie( string $name, string $value, int $expires ): void {
		$path = defined( 'COOKIEPATH' ) && COOKIEPATH ? COOKIEPATH : '/';

		if ( PHP_VERSION_ID >= 70300 ) {
			setcookie(
				$name,
				$value,
				array(
					'expires'  => $expires,
					'path'     => $path,
					'secure'   => is_ssl(),
					'httponly' => true,
					'samesite' => 'Lax',
				)
			);

			return;
		}

		setcookie( $name, $value, $expires, $path . '; samesite=Lax', '', is_ssl(), true );
	}

	private static function render_page( \WP_User $user, string $error = '', string $email_note = '' ): void {
		$endpoint = add_query_arg( 'step', 'verify', wp_login_url() );
		$wp_error = '' === $error ? null : new \WP_Error( 'twofactor_failed', $error );

		login_header( __( 'Two-factor verification', 'secondseal' ), '', $wp_error );

		?>
		<form name="twofactorform" id="loginform" method="post" action="<?php echo esc_url( $endpoint ); ?>">
			<p class="twofactor-intro"><?php esc_html_e( 'Finish signing in with one of these:', 'secondseal' ); ?></p>

			<?php if ( array() !== Providers::enabled_for( (int) $user->ID ) ) : ?>
				<ul class="twofactor-methods">
					<?php foreach ( Providers::enabled_for( (int) $user->ID ) as $provider ) : ?>
						<li><?php echo esc_html( $provider->hint() ); ?></li>
					<?php endforeach; ?>
					<li><?php esc_html_e( 'a backup code', 'secondseal' ); ?></li>
				</ul>
			<?php endif; ?>

			<?php $trust_days = self::trust_days(); ?>

			<?php if ( $trust_days > 0 ) : ?>
				<p class="twofactor-note">
					<label>
						<input type="checkbox" name="twofactor_remember" value="1" />
						<?php
						printf(
							/* translators: %d: number of days. */
							esc_html__( 'Trust this browser for %d days (skips the code on this device).', 'secondseal' ),
							(int) $trust_days
						);
						?>
					</label>
				</p>
			<?php endif; ?>

			<p>
				<label for="twofactor_code"><?php esc_html_e( 'Verification code', 'secondseal' ); ?></label>
				<input type="text" name="twofactor_code" id="twofactor_code" class="input" value="" size="20" autocomplete="one-time-code" inputmode="text" autofocus />
			</p>

			<?php if ( '' !== $email_note ) : ?>
				<p class="twofactor-note"><?php echo esc_html( $email_note ); ?></p>
			<?php endif; ?>

			<p class="submit">
				<input type="submit" name="wp-submit" id="wp-submit" class="button button-primary button-large" value="<?php esc_attr_e( 'Verify', 'secondseal' ); ?>" />
			</p>
		</form>

		<p id="nav">
			<a href="<?php echo esc_url( wp_login_url() ); ?>"><?php esc_html_e( 'Back to log in', 'secondseal' ); ?></a>
			<?php if ( '' !== $email_note && false !== strpos( $email_note, '@' ) ) : ?>
				|
				<a href="<?php echo esc_url( add_query_arg( array( 'step' => 'verify', 'resend' => '1' ), wp_login_url() ) ); ?>">
					<?php esc_html_e( 'Send a new email code', 'secondseal' ); ?>
				</a>
			<?php endif; ?>
		</p>
		<?php

		login_footer();

		// login_footer() does not stop the request: without this exit
		// wp-login.php renders the regular login form right below our page.
		exit;
	}
}
