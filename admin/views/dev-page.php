<?php
/**
 * For Developers page: public API and hooks.
 *
 * @package SecondSeal
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

$check_code = <<<'CODE'
if ( secondseal_is_enabled( $user_id ) ) {
	// The user has at least one method ready to verify.
}

$labels = secondseal_methods( $user_id );
// array( 'Authenticator app (TOTP)', 'Static password' )
CODE;

$custom_login = <<<'CODE'
// Preferred: let WordPress check the password, then handle the 2FA gate.
$result = wp_signon( array( 'user_login' => $username, 'user_password' => $password ) );

if ( is_wp_error( $result ) && 'secondseal_2fa_required' === $result->get_error_code() ) {
	$data    = $result->get_error_data();
	$user    = get_user_by( 'id', (int) ( $data['user_id'] ?? 0 ) );
	$started = secondseal_start_challenge( $user, array( 'redirect' => $redirect ) );

	if ( ! is_wp_error( $started ) ) {
		wp_safe_redirect( add_query_arg( 'step', 'verify', wp_login_url() ) );
		exit;
	}
}
CODE;

$inline_login = <<<'CODE'
// Or verify the code inline after your own password check.
if ( $user instanceof WP_User && secondseal_is_enabled( $user->ID ) ) {
	if ( secondseal_retry_after( $user->ID ) > 0 ) {
		return new WP_Error( 'two_factor_locked', 'Too many attempts. Try again later.' );
	}

	if ( ! secondseal_check_code( $user->ID, $code ) ) {
		return new WP_Error( 'two_factor', 'Enter a valid code.' );
	}
}

// On success the current request may call wp_signon()/wp_authenticate() again
// for this user, or create the session with wp_set_auth_cookie()/wp_login.
// Then, optionally, remember this browser:
secondseal_trust_device( $user );
CODE;

$trust = <<<'CODE'
// Stop trusting the current browser (e.g. from a "sign out everywhere" action).
secondseal_forget_device();

// Shorten the opt-in browser-trust window from the 30-day default
// (return 0 to disable browser trust entirely):
add_filter( 'secondseal_trust_days', function () {
	return 14;
} );
CODE;

$email = <<<'CODE'
// Send a fresh email code (the cooldown and per-window send cap still apply).
secondseal_send_email_code( $user );
CODE;

$prompt = <<<'PROMPT'
You are integrating the WordPress plugin "SecondSeal – TOTP, Email OTP, Static OTP" (slug secondseal) into a theme, a plugin, or a custom login flow.

Public API (safe to call after plugins_loaded; guard with function_exists if the plugin is optional):

- secondseal_is_enabled( int $user_id ): bool — the user has at least one second factor ready.
- secondseal_methods( int $user_id ): string[] — human labels of the enabled methods.
- secondseal_is_trusted( WP_User $user ): bool — the current browser holds a valid trusted-device cookie for this user.
- secondseal_start_challenge( WP_User $user, array $args = array() ): string|WP_Error — starts the built-in pending challenge (rate limited); args: redirect, remember, trust (opt-in browser trust). Then redirect to add_query_arg( 'step', 'verify', wp_login_url() ).
- secondseal_check_code( int $user_id, string $code ): bool — verifies a TOTP code, an email code, the static password, or an unused backup code. Atomic replay protection and rate limits included. On success the same request may call wp_signon()/wp_authenticate() again for this user.
- secondseal_retry_after( int $user_id ): int — seconds until a lockout expires, or 0.
- secondseal_send_email_code( WP_User $user ): bool — sends a fresh email code; the per-user cooldown and per-window send cap still apply.
- secondseal_trust_device( WP_User $user ): void — marks the current browser trusted (opt-in, 30 days by default; filter secondseal_trust_days changes or disables it).
- secondseal_forget_device( int $user_id = 0 ): void — revokes trusted devices (current user/browser when 0, or that user without touching the current browser cookie).

Gate behaviour outside wp-login.php:
- wp_signon()/wp_authenticate() with a password for a 2FA account returns WP_Error code secondseal_2fa_required (status 403, data user_id/context) and no session is created.
- Application passwords and XML-RPC application passwords stay exempt; plain password over XML-RPC is refused for 2FA accounts; WP-CLI/cron are exempt.
- Template override is UI only, not enforcement. Never create a session with wp_set_auth_cookie() after only wp_check_password() without secondseal_start_challenge() or secondseal_check_code().
- Integrations that already enforce 2FA server-side may use filter secondseal_bypass_2fa_gate (return true only after successful verification).

Actions:
- secondseal_verified( int $user_id, string $method )
- secondseal_user_enabled( int $user_id, string $method )
- secondseal_user_disabled( int $user_id, string $method )
- secondseal_device_trusted( int $user_id, int $expires )
- secondseal_2fa_required( WP_User $user, string $context )
- secondseal_2fa_failed( int $user_id, string $ip, string $context )
- secondseal_2fa_locked( int $user_id, string $ip, int $retry_after, string $context )

Filters:
- secondseal_providers — array of \SecondSeal\Providers\Provider instances; add your own second factor by extending that class.
- secondseal_trust_days — trusted-device window in days.
- secondseal_enforce_roles — role slugs for which 2FA is enforced (default all roles; empty array disables enforcement); secondseal_enforce_for_user adjusts one user. The require option is only a wp-admin reminder and never hard-locks unenrolled users.
- secondseal_bypass_2fa_gate — explicit integration opt-out; only after server-side 2FA verification.
- secondseal_2fa_required_error — adjust the WP_Error returned outside wp-login.php.
- secondseal_client_ip / secondseal_rate_limit_* / secondseal_challenge_* / secondseal_email_* — proxy-aware IP and limit tuning.

Rules you must follow while writing the code:

1. Sanitize every input (sanitize_text_field, absint), verify a nonce on every form or AJAX request, and escape every output (esc_html, esc_attr, esc_url).
2. Never log, store or email a verification code in plain text.
3. Do not add a second competing rate limiter that would reveal account existence; rely on SecondSeal's limits and show generic errors.
4. Call secondseal_check_code() only after the password (or another primary credential) has been verified, and use secondseal_start_challenge() or secondseal_check_code() before wp_set_auth_cookie().
5. Keep the code compatible with PHP 7.4+ and WordPress coding standards; prefix your own functions.
6. Do not modify plugin files, do not copy their internals, use only the public API above.

My task: <describe what you are building here — e.g. "gate the AJAX login of my members area", "require 2FA before a WooCommerce checkout", "add an SMS provider", "show 2FA status in my custom account page">.

Return: a complete, copy-pasteable snippet; list of hooks used; and a short note about the risks you handled (nonce, escaping, rate limiting).
PROMPT;

$provider = <<<'CODE'
class My_Sms_Provider extends \SecondSeal\Providers\Provider {

	public function slug(): string {
		return 'sms';
	}

	public function label(): string {
		return 'SMS code';
	}

	public function hint(): string {
		return 'the code we texted you';
	}

	public function is_configured( int $user_id ): bool {
		return '' !== (string) get_user_meta( $user_id, 'my_sms_number', true );
	}

	public function verify( int $user_id, string $code ): bool {
		// Check the code your SMS gateway sent for this user.
		return my_sms_gateway_verify( $user_id, $code );
	}

	public function forget( int $user_id ): void {
		delete_user_meta( $user_id, 'my_sms_number' );
	}
}

add_filter( 'secondseal_providers', function ( array $providers ): array {
	$providers[] = new My_Sms_Provider();
	return $providers;
} );
CODE;

wp_enqueue_script( 'secondseal-dev', SECONDSEAL_URL . 'assets/dev.js', array(), SECONDSEAL_VERSION, true );
?>
<div class="wrap twofactor-dev">
	<h1><?php esc_html_e( 'For Developers', 'secondseal' ); ?></h1>

	<p class="twofactor-lead">
		<?php esc_html_e( 'SecondSeal is not a closed box: the second-factor check can be reused by a theme, a membership plugin, a custom login form or an API endpoint. Everything below is part of the plugin\'s public API and keeps working across updates.', 'secondseal' ); ?>
	</p>

	<h2><?php esc_html_e( 'Check a user', 'secondseal' ); ?></h2>
	<p><?php esc_html_e( 'Two helpers read the state without touching meta keys directly.', 'secondseal' ); ?></p>
	<pre class="twofactor-code"><code><?php echo esc_html( $check_code ); ?></code></pre>

	<h2><?php esc_html_e( 'Gate your own login form', 'secondseal' ); ?></h2>
	<p>
		<?php esc_html_e( 'Password logins through wp_signon()/wp_authenticate() outside wp-login.php are gated: a 2FA account gets WP_Error secondseal_2fa_required instead of a session. Start the built-in challenge and redirect to its verification screen.', 'secondseal' ); ?>
	</p>
	<pre class="twofactor-code"><code><?php echo esc_html( $custom_login ); ?></code></pre>
	<h2><?php esc_html_e( 'Verify a code inline', 'secondseal' ); ?></h2>
	<p>
		<?php esc_html_e( 'After your own password check, secondseal_check_code() accepts any enabled method or an unused backup code, applies replay protection and rate limits, and reports remaining lockout through secondseal_retry_after().', 'secondseal' ); ?>
	</p>
	<pre class="twofactor-code"><code><?php echo esc_html( $inline_login ); ?></code></pre>
	<p class="description">
		<?php esc_html_e( 'Sanitize the submitted code, verify a nonce on your form, and show generic errors. A theme template only changes the UI; the security boundary is this server-side check or the built-in challenge.', 'secondseal' ); ?>
	</p>

	<h2><?php esc_html_e( 'Trusted devices', 'secondseal' ); ?></h2>
	<p>
		<?php esc_html_e( 'Browser trust is opt-in (a “Trust this browser” checkbox or the trust arg) and lasts 30 days by default. Logout clears the current browser cookie; mark and drop that trust from your own flow.', 'secondseal' ); ?>
	</p>
	<pre class="twofactor-code"><code><?php echo esc_html( $trust ); ?></code></pre>

	<h2><?php esc_html_e( 'Email codes', 'secondseal' ); ?></h2>
	<pre class="twofactor-code"><code><?php echo esc_html( $email ); ?></code></pre>

	<h2><?php esc_html_e( 'Add a second factor of your own', 'secondseal' ); ?></h2>
	<p>
		<?php esc_html_e( 'Extend the provider class and register it with the secondseal_providers filter. Your method then appears in the profile screen, the admin user screen, the login step and the API.', 'secondseal' ); ?>
	</p>
	<pre class="twofactor-code"><code><?php echo esc_html( $provider ); ?></code></pre>

	<h2><?php esc_html_e( 'Prompt for an AI assistant', 'secondseal' ); ?></h2>
	<p>
		<?php esc_html_e( 'Paste this into ChatGPT, Claude or any coding assistant, add your task at the end, and it can write an integration without guessing at the API. The prompt already contains the functions, the hooks and the security rules.', 'secondseal' ); ?>
	</p>
	<textarea id="secondseal-prompt" class="twofactor-prompt" rows="18" readonly><?php echo esc_textarea( $prompt ); ?></textarea>
	<p>
		<button type="button" class="button" data-copy-target="secondseal-prompt" data-copied="<?php esc_attr_e( 'Copied', 'secondseal' ); ?>">
			<?php esc_html_e( 'Copy prompt', 'secondseal' ); ?>
		</button>
	</p>

	<h2><?php esc_html_e( 'Actions and filters', 'secondseal' ); ?></h2>
	<ul class="twofactor-dev-list">
		<li><code>secondseal_verified</code> — <code>( int $user_id, string $method )</code> <?php esc_html_e( 'after a successful code check.', 'secondseal' ); ?></li>
		<li><code>secondseal_user_enabled</code> — <code>( int $user_id, string $method )</code> <?php esc_html_e( 'when a method is turned on.', 'secondseal' ); ?></li>
		<li><code>secondseal_user_disabled</code> — <code>( int $user_id, string $method )</code> <?php esc_html_e( 'when a method is turned off, or "all".', 'secondseal' ); ?></li>
		<li><code>secondseal_device_trusted</code> — <code>( int $user_id, int $expires )</code> <?php esc_html_e( 'when a browser is remembered.', 'secondseal' ); ?></li>
		<li><code>secondseal_2fa_required</code> — <code>( WP_User $user, string $context )</code> <?php esc_html_e( 'when the gate stops a password login outside wp-login.php.', 'secondseal' ); ?></li>
		<li><code>secondseal_2fa_failed</code> — <code>( int $user_id, string $ip, string $context )</code> <?php esc_html_e( 'after a failed code check (no code is passed).', 'secondseal' ); ?></li>
		<li><code>secondseal_2fa_locked</code> — <code>( int $user_id, string $ip, int $retry_after, string $context )</code> <?php esc_html_e( 'when the rate limiter locks out after a failure.', 'secondseal' ); ?></li>
		<li><code>secondseal_providers</code> — <?php esc_html_e( 'filter the list of second-factor providers.', 'secondseal' ); ?></li>
		<li><code>secondseal_trust_days</code> — <?php esc_html_e( 'filter the trusted-device window in days.', 'secondseal' ); ?></li>
		<li><code>secondseal_bypass_2fa_gate</code> — <?php esc_html_e( 'explicit filter for integrations that already enforced 2FA server-side.', 'secondseal' ); ?></li>
		<li><code>secondseal_2fa_required_error</code> — <?php esc_html_e( 'filter the WP_Error returned outside wp-login.php.', 'secondseal' ); ?></li>
		<li><code>secondseal_client_ip</code> — <?php esc_html_e( 'filter the client IP used for per-IP limits.', 'secondseal' ); ?></li>
	</ul>

	<p class="description">
		<?php esc_html_e( 'Functions live in includes/class-api.php and are guarded with function_exists(), so they are safe to call conditionally. Full examples, WooCommerce/REST notes and the template-vs-enforcement boundary are in docs/INTEGRATION.md.', 'secondseal' ); ?>
	</p>
</div>
