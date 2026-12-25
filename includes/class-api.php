<?php
/**
 * Public API for themes and plugins.
 *
 * Every function is guarded with function_exists(), so a second copy of the
 * plugin cannot fatally redeclare them. Docs: 2FA with WP → For Developers.
 *
 * @package SecondSeal
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

if ( ! function_exists( 'secondseal_is_enabled' ) ) {
	/**
	 * True when the user has at least one second factor ready to verify.
	 */
	function secondseal_is_enabled( int $user_id ): bool {
		return \SecondSeal\User::is_enabled( $user_id );
	}
}

if ( ! function_exists( 'secondseal_methods' ) ) {
	/**
	 * Human labels of the user's enabled methods.
	 *
	 * @return string[]
	 */
	function secondseal_methods( int $user_id ): array {
		return \SecondSeal\Providers::labels_for( $user_id );
	}
}

if ( ! function_exists( 'secondseal_check_code' ) ) {
	/**
	 * Verifies a code from any enabled method (TOTP, email, static password)
	 * and consumes a backup code if that is what was submitted. Use it after
	 * your own password check to gate a custom login form.
	 *
	 * Replay protection, per-user/per-IP failure rate limits and the
	 * secondseal_verified action are applied. On success the same request may
	 * call wp_signon()/wp_authenticate() again for this user.
	 */
	function secondseal_check_code( int $user_id, string $code ): bool {
		return \SecondSeal\Auth::verify_code( $user_id, $code, 'api' );
	}
}

if ( ! function_exists( 'secondseal_start_challenge' ) ) {
	/**
	 * Starts the built-in pending challenge (HttpOnly cookie + transient,
	 * 5 minutes, 5 attempts, rate limited) after your custom form has checked
	 * the password. Returns a pending token on success or WP_Error.
	 *
	 * Typical use: redirect the browser to add_query_arg( 'step', 'verify', wp_login_url() ).
	 *
	 * @param \WP_User $user Target user.
	 * @param array    $args Optional 'redirect' URL and 'remember' bool.
	 * @return string|\WP_Error
	 */
	function secondseal_start_challenge( \WP_User $user, array $args = array() ) {
		return \SecondSeal\Auth::start_challenge( $user, $args );
	}
}

if ( ! function_exists( 'secondseal_is_trusted' ) ) {
	/**
	 * True when the current browser holds a valid trusted-device cookie for
	 * this user (epoch and password hash are verified server-side).
	 */
	function secondseal_is_trusted( \WP_User $user ): bool {
		return \SecondSeal\Auth::is_trusted( $user );
	}
}

if ( ! function_exists( 'secondseal_retry_after' ) ) {
	/**
	 * Seconds until a locked-out user/IP may retry second-factor checks, or 0.
	 */
	function secondseal_retry_after( int $user_id ): int {
		$lock = \SecondSeal\Rate_Limiter::is_locked( $user_id );

		return (int) $lock['retry_after'];
	}
}

if ( ! function_exists( 'secondseal_send_email_code' ) ) {
	/**
	 * Sends a fresh email one-time code, still respecting the per-user
	 * cooldown and the per-window send cap (a burst is throttled).
	 */
	function secondseal_send_email_code( \WP_User $user ): bool {
		return \SecondSeal\Mailer::send( $user, true );
	}
}

if ( ! function_exists( 'secondseal_trust_device' ) ) {
	/**
	 * Marks the current browser as trusted for the configured period
	 * (30 days by default; secondseal_trust_days can shorten it or return 0
	 * to disable browser trust). Call it only after a successful code check.
	 */
	function secondseal_trust_device( \WP_User $user ): void {
		\SecondSeal\Auth::trust_device( $user );
	}
}

if ( ! function_exists( 'secondseal_forget_device' ) ) {
	/**
	 * Revokes trusted devices. Without an argument it revokes trust for the
	 * current user (or clears the current browser cookie when logged out);
	 * with a user ID it revokes that user's devices without touching the
	 * current browser's cookie.
	 */
	function secondseal_forget_device( int $user_id = 0 ): void {
		\SecondSeal\Auth::forget_trusted( $user_id );
	}
}
