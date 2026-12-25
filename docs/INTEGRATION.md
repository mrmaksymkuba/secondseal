# 2FA integration guide

SecondSeal is built around one rule: **the second factor is enforced where
authentication happens, not in the login template.** A theme can restyle the
form, and a custom form must still go through SecondSeal's challenge or check
before it creates a session.

## Template override vs. security enforcement

- **Template override = UI.** Overriding `wp-login.php` markup, styling the
  form, replacing it with a page template, or adding a “code” field to HTML
  does not protect anything. A request can still call `wp_authenticate()` /
  `wp_signon()` directly.
- **Gate = enforcement.** SecondSeal hooks the late `authenticate` filter
  (priority 30). When the password check succeeds for a user with 2FA enabled,
  and the request is an interactive password login outside `wp-login.php`, the
  gate returns a `WP_Error` with code `secondseal_2fa_required` (HTTP status
  403). No cookies are created, and `wp_login` does not fire. The same gate
  already drives the normal `wp-login.php` flow.
- **Direct `wp_set_auth_cookie()` is your responsibility.** If your code
  checks the password with `wp_check_password()` and then calls
  `wp_set_auth_cookie()` itself, WordPress never runs the gate. Call
  `secondseal_start_challenge()` or `secondseal_check_code()` first. Do not
  rely on hiding the form or on JavaScript.

The normal `wp-login.php` screen works unchanged: password → built-in
verification step (5 minutes, 5 attempts) → session, plus an opt-in
trusted-device cookie only when "Trust this browser" is ticked.

Stored methods that cannot be loaded (changed salts, corrupt ciphertext,
missing OpenSSL, invalid email) fail closed: password sign-in returns
`WP_Error` `secondseal_config_error` (status 503) and the `secondseal_config_error`
action fires, without bypassing 2FA.

## What is enforced automatically

| Flow | Result for a user with 2FA enabled |
| --- | --- |
| `wp-login.php` form | Password POST redirects to `wp-login.php?step=verify`; session is created only after the code check. |
| `wp_login_form()` | Supported by default: it posts to `wp-login.php`, so the normal flow applies. |
| Custom form using `wp_signon()` / `wp_authenticate()` | Password check returns `WP_Error` code `secondseal_2fa_required`; no session is issued. Handle the error with the snippet below. |
| Application passwords (REST API, XML-RPC) | Exempt; machine credentials keep working. |
| XML-RPC with the user's normal password | Refused with `WP_Error` code `secondseal_xmlrpc_2fa` (status 403), because XML-RPC cannot ask for a code. |
| REST endpoint calling `wp_authenticate()` with a password | Gated with `secondseal_2fa_required`; application passwords are not affected. |
| Cookie-only authentication | Not a password login; not blocked. |
| Valid trusted-device cookie | Skips the gate for that user until it expires or is revoked. |
| WP-CLI, cron, explicitly marked system requests | Exempt (not interactive logins). |

> If a custom integration truly handles enforcement itself, it can opt out with
> the `secondseal_bypass_2fa_gate` filter. Only return `true` after
> `secondseal_check_code()` succeeded for that user or when your code performs
> an equivalent server-side check. Never return `true` unconditionally.

## Default client snippet for a custom login form

Recommended pattern: let WordPress check the password, then use the built-in
verification screen (so TOTP, email codes, static password, backup codes,
replay protection, rate limits and trusted devices all stay in one place).

```php
// In your theme's functions.php or a small site-specific plugin.
add_action( 'admin_post_nopriv_mytheme_login', 'mytheme_handle_login' );
add_action( 'admin_post_mytheme_login', 'mytheme_handle_login' );

function mytheme_handle_login(): void {
	check_admin_referer( 'mytheme_login' );

	$user_login = isset( $_POST['log'] ) ? sanitize_user( wp_unslash( $_POST['log'] ) ) : '';
	$password   = isset( $_POST['pwd'] ) ? (string) wp_unslash( $_POST['pwd'] ) : '';
	$remember   = ! empty( $_POST['rememberme'] );
	$redirect   = isset( $_POST['redirect_to'] ) ? esc_url_raw( wp_unslash( $_POST['redirect_to'] ) ) : home_url( '/' );
	$fallback   = wp_get_referer() ? wp_get_referer() : home_url( '/my-login/' );

	$result = wp_signon(
		array(
			'user_login'    => $user_login,
			'user_password' => $password,
			'remember'      => $remember,
		),
		is_ssl()
	);

	// Password is correct, but the account has 2FA enabled.
	if ( is_wp_error( $result ) && 'secondseal_2fa_required' === $result->get_error_code() && function_exists( 'secondseal_start_challenge' ) ) {
		$data = $result->get_error_data();
		$user = get_user_by( 'id', (int) ( $data['user_id'] ?? 0 ) );

		if ( $user instanceof WP_User ) {
			$started = secondseal_start_challenge(
				$user,
				array(
					'redirect' => $redirect,
					'remember' => $remember,
				)
			);

			if ( ! is_wp_error( $started ) ) {
				// Reuse the core verification screen (code form, email resend, backup codes).
				wp_safe_redirect( add_query_arg( 'step', 'verify', wp_login_url() ) );
				exit;
			}
		}
	}

	// Show a generic error for a wrong password or a rejected challenge.
	wp_safe_redirect( add_query_arg( 'login', 'failed', $fallback ) );
	exit;
}

/**
 * Prints the login form. Put nonce and fields in a normal POST form.
 */
function mytheme_login_form(): void {
	?>
	<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
		<input type="hidden" name="action" value="mytheme_login" />
		<input type="hidden" name="redirect_to" value="<?php echo esc_attr( home_url( '/' ) ); ?>" />
		<?php wp_nonce_field( 'mytheme_login' ); ?>
		<p>
			<label for="mytheme-log"><?php esc_html_e( 'Username or email' ); ?></label>
			<input type="text" id="mytheme-log" name="log" autocomplete="username" required />
		</p>
		<p>
			<label for="mytheme-pwd"><?php esc_html_e( 'Password' ); ?></label>
			<input type="password" id="mytheme-pwd" name="pwd" autocomplete="current-password" required />
		</p>
		<p>
			<label><input type="checkbox" name="rememberme" value="1" /> <?php esc_html_e( 'Remember me' ); ?></label>
		</p>
		<p><button type="submit"><?php esc_html_e( 'Log In' ); ?></button></p>
	</form>
	<?php
}
```

`secondseal_start_challenge()` creates the short-lived pending transient and
HttpOnly cookie, applies the per-user/per-IP limits, and returns a token (or
`WP_Error`). Redirecting to `wp-login.php?step=verify` is enough; after a
successful check the built-in handler redirects to the `redirect` you passed.

### Inline code form (custom UI, no redirect to `wp-login.php`)

If your form renders the code field itself, call `secondseal_check_code()`
after the password has been verified:

```php
// Handle a submitted code. $user_id comes from your server-side pending state
// for the username whose password you already checked.
if ( function_exists( 'secondseal_is_enabled' ) && secondseal_is_enabled( $user_id ) ) {
	if ( secondseal_retry_after( $user_id ) > 0 ) {
		return new WP_Error( 'two_factor_locked', 'Too many attempts. Try again later.' );
	}

	if ( ! secondseal_check_code( $user_id, $code ) ) {
		return new WP_Error( 'two_factor_invalid', 'That code did not work.' );
	}
}

// The code check succeeded. Either:
// 1) call wp_signon()/wp_authenticate() again in this request for the same
//    user (SecondSeal marks the user verified for this request), or
// 2) create the session with core APIs:
//    wp_set_auth_cookie( $user_id, $remember, is_ssl() );
//    do_action( 'wp_login', $user->user_login, $user );
//    secondseal_trust_device( $user ); // optional: remember this browser
```

`secondseal_check_code()` accepts any enabled method or a backup code, enforces
replay protection and the server-side rate limit, and returns `bool`. Lockout
information is available through `secondseal_retry_after( $user_id )` (seconds,
`0` when not locked) or the `WP_Error` data from `secondseal_start_challenge()`.

## `wp_login_form()`

`wp_login_form()` always posts to `wp-login.php` (WordPress does not expose a
custom form action argument), so it works with SecondSeal without changes. A
theme only needs a custom handler when it replaces the form with its own POST
endpoint; in that case use the snippet above. Styling the form is UI only.

## WooCommerce

WooCommerce's default my-account login form calls `wp_signon()`. SecondSeal
does **not** ship a WooCommerce-specific UI or redirect on the WooCommerce
page: the gate stops the login with `secondseal_2fa_required` and no session
is created for a 2FA account (this is the safe default; non-2FA customers are
unaffected). To offer the second step inside WooCommerce, extend/replace the
login handler with the custom-form pattern above — after the password check,
call `secondseal_start_challenge()` and redirect to the built-in verification
step, or verify the code inline with `secondseal_check_code()`. Treat
WooCommerce's built-in form as **not officially integrated** until you add
that handler and test it on your WooCommerce version.

## REST API

- **Application passwords:** unchanged and exempt. Core authenticates them
  through `wp_validate_application_password()` and fires
  `application_password_did_authenticate`; SecondSeal marks that user ID and
  lets the request through. Do not use application passwords as a substitute
  for a user's interactive login.
- **Custom REST endpoints doing password auth:** `wp_authenticate()` returns
  `WP_Error` `secondseal_2fa_required` (data: `status`, `user_id`, `context`).
  Accept an optional `code` field and verify it after the password check:

```php
$auth = wp_authenticate( $username, $password );

if ( is_wp_error( $auth ) && 'secondseal_2fa_required' === $auth->get_error_code() ) {
	$data = $auth->get_error_data();
	$user = get_user_by( 'id', (int) ( $data['user_id'] ?? 0 ) );

	if ( ! $user instanceof WP_User || ! secondseal_check_code( $user->ID, (string) $code ) ) {
		return new WP_Error(
			'secondseal_invalid_code',
			__( 'A valid second-factor code is required.', 'secondseal' ),
			array( 'status' => 403 )
		);
	}

	$auth = $user; // Password and second factor are both verified.
}

if ( is_wp_error( $auth ) ) {
	return $auth;
}

// Use $auth as the authenticated user. For cookie-based REST sessions call
// wp_set_auth_cookie() only after the checks above.
```

If your endpoint uses `wp_signon()` and wants a cookie session, call
`wp_signon()` again after `secondseal_check_code()` succeeded in the same
request, or handle the challenge with `secondseal_start_challenge()`.

## Admin switches: reminders, role scope and forbidding 2FA

SecondSeal has two separate admin controls, both under **SecondSeal →
Settings**:

1. **Who should be reminded to set up 2FA** — option `require`:
   `none` (default), `administrators` or `all`. This is **only a wp-admin
   reminder**. It never hard-locks users who have not set up 2FA and never
   turns 2FA on for them automatically. Users who turn on 2FA themselves are
   still asked for a code at sign-in, regardless of this reminder setting.
2. **Require 2FA for roles** — option `enforce_roles`: checkboxes for every
   registered role. The safe default is **all roles checked**, so any user
   who enables 2FA (including administrators) is challenged and the opt-in
   for admins keeps working.
   - Checked role: users with at least one checked role are inside 2FA.
     Existing enabled methods are enforced and can be managed.
   - Unchecked role (forbidding 2FA for that role): if **all** of a user's
     roles are unchecked, 2FA is disabled for them. They sign in with a
     password only at `wp-login.php` and through `wp_signon()` /
     `wp_authenticate()`; `secondseal_is_enabled()` and
     `secondseal_methods()` report off, stored methods are ignored, new
     codes are not accepted, and admins cannot enable methods or generate
     backup codes for them. A user with several roles stays covered if any
     of their roles is checked.
   - To completely forbid 2FA for a role: uncheck that role and save. Existing
     users' stored secrets are ignored (not deleted) so re-checking restores
     them; if you want them removed, reset those users first (SecondSeal →
     Users → Reset) or use the `secondseal_user_disabled` hook/cleanup before
     excluding the role. Unchecking `Administrators` disables 2FA for admins
     too — that is allowed but not recommended; the default keeps admins
     covered and preserves their opt-in.
   - Code-level overrides: filter `secondseal_enforce_roles` receives the
     array of role slugs (default all roles) and returns the effective list;
     return an empty array to disable enforcement for everyone. Filter
     `secondseal_enforce_for_user( $enforced, $user, $roles )` receives the
     role-based result and can adjust one user. Both must be used carefully:
     they affect `wp-login.php` too, not only the outside gate.

Example — exclude subscribers from 2FA in code (instead of/or in addition to
the settings checkboxes):

```php
add_filter(
	'secondseal_enforce_roles',
	function ( array $roles ): array {
		return array_values( array_diff( $roles, array( 'subscriber' ) ) );
	}
);
```

## Functions

| Function | Description |
| --- | --- |
| `secondseal_is_enabled( int $user_id ): bool` | User has at least one ready second factor. |
| `secondseal_methods( int $user_id ): string[]` | Labels of enabled methods. |
| `secondseal_is_trusted( WP_User $user ): bool` | Current browser holds a valid trusted-device cookie for this user. |
| `secondseal_start_challenge( WP_User $user, array $args = [] ): string\|WP_Error` | Start the pending login (args: `redirect`, `remember`, `trust` opt-in). Rate limited and atomic. |
| `secondseal_check_code( int $user_id, string $code ): bool` | Verify TOTP/email/static/backup code. Atomic one-time consumption + rate limit; marks the user verified for this request on success. |
| `secondseal_retry_after( int $user_id ): int` | Seconds until the user/IP may retry, or `0`. |
| `secondseal_send_email_code( WP_User $user ): bool` | Send a fresh email code; still respects the per-user cooldown and the per-window send cap (a burst is throttled). |
| `secondseal_trust_device( WP_User $user ): void` | Mark the current browser trusted after your own successful check (opt-in, 30 days by default). |
| `secondseal_forget_device( int $user_id = 0 ): void` | Revoke trusted devices. No argument: current user/browser; with a user ID: that user only (does not touch the current browser cookie). |

## Hooks and filters

**Actions**

- `secondseal_verified( $user_id, $method )` — after a successful code check.
- `secondseal_user_enabled( $user_id, $method )`
- `secondseal_user_disabled( $user_id, $method )` / `all` on reset.
- `secondseal_device_trusted( $user_id, $expires )`
- `secondseal_2fa_required( $user, $context )` — a password login outside
  `wp-login.php` was stopped by the gate.
- `secondseal_2fa_failed( $user_id, $ip, $context )` — failed second-factor
  check; no code or secret is passed, safe for audit logging.
- `secondseal_config_error( $user_id, $methods, $reason )` — stored 2FA data
  could not be loaded; sign-in is blocked (no secrets are passed).
- `secondseal_2fa_locked( $user_id, $ip, $retry_after, $context )` — the
  limiter is active after a failure.

**Filters**

- `secondseal_providers` — register a custom provider.
- `secondseal_trust_days` — trusted-device window in days (default 30; return
  `0` to disable browser trust).
- `secondseal_enforce_roles( $roles, $configured )` — role slugs for which 2FA
  is enforced (default all roles; empty array disables enforcement).
- `secondseal_enforce_for_user( $enforced, $user, $roles )` — per-user
  override after the role check.
- `secondseal_bypass_2fa_gate( $bypass, $user, $context )` — explicit
  integration opt-out; use only after server-side verification.
- `secondseal_2fa_required_error( $error, $user, $context )` — adjust the
  `WP_Error` returned outside `wp-login.php`.
- `secondseal_is_system_request( $is_system )` — mark a non-interactive
  request as exempt in addition to WP-CLI/cron.
- `secondseal_client_ip` — client IP used for per-IP limits (default
  `REMOTE_ADDR`; set this behind a trusted reverse proxy). Never return a raw
  `X-Forwarded-For` header; use a fixed allowlist of proxy addresses and take
  the last untrusted hop, then validate with `filter_var( ..., FILTER_VALIDATE_IP )`.
- `secondseal_rate_limit_window` (900 s),
  `secondseal_rate_limit_user_attempts` (5),
  `secondseal_rate_limit_ip_attempts` (10; return `0` to disable IP counters
  entirely on shared NAT/proxy deployments where the proxy IP is not known),
  `secondseal_rate_limit_lock_seconds` (300, doubles, max 3600).
- `secondseal_challenge_window` (600 s),
  `secondseal_challenge_user_attempts` (10),
  `secondseal_challenge_ip_attempts` (20).
- `secondseal_email_cooldown` (60 s), `secondseal_email_send_window` (900 s),
  `secondseal_email_max_sends` (5 per window).
- `secondseal_github_updates_enabled` (default `false`; the
  `SECONDSEAL_GITHUB_UPDATES` constant enables it too),
  `secondseal_github_repository` (array `owner`/`repo` or `"owner/repo"`,
  default `mrmaksymkuba/secondseal`), `secondseal_github_updates_cache_ttl`
  (43200 s), `secondseal_github_updates_error_cache_ttl` (900 s). The updater
  is off by default so WordPress.org installs keep updating from the
  directory; see the Updates section in README.md. Action:
  `secondseal_github_updater_log( $message )` fires on update-loop
  suppression (logged without secrets).

## Trusted devices and revocation

Browser trust is explicit opt-in: the verification screen shows a "Trust this
browser" checkbox (or pass `trust => true` to `secondseal_start_challenge()`,
or call `secondseal_trust_device()` after your own check). Nothing is trusted
implicitly. The default window is 30 days; `secondseal_trust_days` can shorten
it, or return `0` to disable browser trust completely.

A trusted-device cookie is `user_id|expires|mac`. The HMAC uses
`wp_salt( 'auth' )`, the current password hash and a per-user server-side
**trust epoch** stored in user meta (`_twofactor_wp_trust_epoch`). The epoch is
rotated on password change, reset, disabling a method, enabling/re-enrolling a
method, changing the enforced role scope (`enforce_roles`) and an explicit
“Forget trusted devices” action. Rotating the epoch revokes every trusted
browser for that user immediately; the old cookie fails signature verification
even if it has not expired. Logging out clears the current browser's trust
cookie without rotating the epoch, so other devices stay trusted.

`secondseal_forget_device( $target_user_id )` rotates the target user's epoch
but only clears the current browser's cookie when that browser belongs to the
target user, so an administrator resetting another account does not lose their
own trusted browser.

## Rate limits (defaults)

- Failed second-factor checks: 5 per user per 15 minutes, 10 per IP per 15
  minutes. The first lockout is 5 minutes and doubles on further failures in
  the window, capped at 60 minutes.
- Pending logins: at most 10 per user per 10 minutes and 20 per IP per 10
  minutes; only one active pending transient is kept per user.
- The normal pending step still allows 5 attempts in 5 minutes. After the fifth
  failure the global limiter blocks a fresh password POST from creating a new
  pending token until the lockout expires.
- Email codes: 60-second resend cooldown (stored outside the code transient so
  deleting the code does not reset it), 5 sends per user per 15 minutes.

Limits are stored in site transients with TTLs and never contain submitted
codes. Every counter update, pending-login state change and one-time-code
consumption runs inside a cross-request lock (`GET_LOCK()` via `Atomic`) and
re-reads fresh state, so parallel HTTP/PHP requests cannot lose increments or
spend one code twice. A successful check clears both the user and IP failure
counters; an admin reset or disabling the last method clears user rate-limit,
challenge and pending state. For object-cache-backed sites the transients live
in the object cache; for database-backed sites they are ordinary TTL rows in
`wp_options`.
