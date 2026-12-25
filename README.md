<h1 align="center">SecondSeal</h1>

<p align="center"><em>TOTP · Email OTP · Static OTP</em></p>

<p align="center">
Free two-factor authentication for WordPress.<br>
No external services. No telemetry. No pro tier.
</p>

<p align="center">
  <a href="https://wordpress.org/"><img alt="WordPress 6.5+" src="https://img.shields.io/badge/WordPress-6.5%2B-21759b?logo=wordpress&logoColor=white"></a>
  <a href="https://www.php.net/"><img alt="PHP 7.4+" src="https://img.shields.io/badge/PHP-7.4%2B-777bb4?logo=php&logoColor=white"></a>
  <a href="LICENSE"><img alt="GPL-2.0-or-later" src="https://img.shields.io/badge/license-GPL--2.0--or--later-blue"></a>
  <a href="https://github.com/mrmaksymkuba/secondseal/commits/main"><img alt="Last commit" src="https://img.shields.io/github/last-commit/mrmaksymkuba/secondseal"></a>
</p>

A second login step that actually fits the site: three interchangeable methods, backup codes, encrypted secrets, and a small public API so a theme or another plugin can reuse the check.

> **Status:** submitted to the WordPress.org plugin directory and awaiting review. The SVN version will appear at `wordpress.org/plugins/secondseal/` once approved.

## Why another 2FA plugin?

- **No upsell machinery.** No pro tier, no "upgrade to unlock", no dashboard ads.
- **Three methods, not one.** Authenticator app, email code, or a static password — any combination per user.
- **Nothing leaves the server by default.** The QR code is drawn locally; there is no QR API, no telemetry, no account. The optional GitHub Releases updater is opt-in.
- **Readable code.** Small codebase, no framework, no build step; the TOTP core passes the RFC 6238 vectors.

## Features

- **Three methods, any combination per user** — authenticator app (TOTP), email code, static password. Any enabled method works at sign-in.
- **Backup codes** — ten single-use codes, shown once, stored as HMAC hashes.
- **Encrypted at rest** — the TOTP secret is sealed with AES-256-GCM using a key derived from the site salts.
- **Replay protection, race-safe** — a used TOTP code, email code or backup code is consumed atomically, so parallel requests cannot spend the same code twice; the TOTP code that confirms enrollment is consumed too.
- **Separate verification step** — the second factor gets its own screen after the password, with a five-minute pending login and five attempts. Pending state and per-user/per-IP failure counters update atomically across concurrent requests; repeated failures are rate-limited per user and per IP with exponential backoff, and fresh login attempts are blocked while a lockout is active. Only one pending login per user can finish.
- **Trusted device (opt-in)** — after a successful check the browser is remembered only when “Trust this browser” is ticked, for 30 days by default. The cookie is bound to the server-side trust epoch and the current password hash, so reset, disable, re-enrollment, a password change, a role-scope change or “Forget trusted devices” revokes every trusted browser for that user. Logout clears the current browser's trust cookie without revoking other devices. Administrators can also revoke a specific user without touching their own trusted browser.
- **Admin screen** — searchable user list with each account's state, per-user method management, and a one-click reset for a lost phone. Sensitive changes (enable, confirm, disable, reset, backup codes, static password) require the acting user's current password again.
- **No external calls by default** — nothing leaves the server unless the optional GitHub Releases updater is enabled. The manual Base32 key and `otpauth://` link always work; QR rendering uses a local bundled script (`assets/qr.js`).
- **Translations** — English source; translations are handled through translate.wordpress.org.

## Admin controls

- **Reminders only (`require`):** SecondSeal → Settings → “Who should be reminded to set up 2FA” (`none`, `administrators`, `all`; default `none`) only controls the wp-admin reminder. It never locks out users who have not set up 2FA. Anyone who turns on 2FA themselves is still asked for a code at sign-in.
- **Role scope (`enforce_roles`):** SecondSeal → Settings → “Require 2FA for roles” has every role checked by default (safe default, including administrators, so opt-in works). Unchecking a role completely disables 2FA for users whose roles are all unchecked: the login gate does not challenge them, their stored methods are ignored (`secondseal_is_enabled()` reports off), and admins cannot enable new methods for them. A user with several roles stays covered if any of their roles is checked. To forbid 2FA for a role, uncheck it; reset existing users first if you also want their stored secrets removed. Re-checking the role restores stored data; unchecking `Administrators` disables 2FA for admins too and is not recommended.
- Code-level control: filter `secondseal_enforce_roles` (array of role slugs; empty array disables enforcement) overrides the stored role list, and `secondseal_enforce_for_user` can adjust the decision for one user. See [docs/INTEGRATION.md](docs/INTEGRATION.md#admin-switches-reminders-role-scope-and-forbidding-2fa).

## Methods

| Method | What the user enters | Notes |
| --- | --- | --- |
| Authenticator app (TOTP) | 6-digit code, changes every 30 s | Strongest; scan a QR or type the Base32 key |
| Email code | 6 digits from an email | 10-minute lifetime, one resend per minute, five attempts |
| Static password | A second password set once | Weakest: can be phished and never expires, but needs no app and no email |
| Backup codes | One of ten codes | Always available as a fallback, single use |

## Installation

**From the WordPress admin**

1. Plugins → Add New → Upload Plugin, choose the ZIP.
2. Activate.
3. Profile → Two-factor authentication → pick a method.

**Manual**

```bash
git clone https://github.com/mrmaksymkuba/secondseal.git wp-content/plugins/secondseal
```

Then activate the plugin and open **SecondSeal → Users** to see every account at a glance.

## Updates

The WordPress.org distribution updates through the WordPress.org plugin directory. Its build keeps the optional GitHub Releases updater **disabled by default**, and the plugin does **not** ship an `Update URI` header, so the WordPress.org update flow is never hijacked.

For GitHub-distributed installs, enable the updater in `wp-config.php`:

```php
define( 'SECONDSEAL_GITHUB_UPDATES', true );
```

or with a filter (for example in a mu-plugin):

```php
add_filter( 'secondseal_github_updates_enabled', '__return_true' );
```

When enabled, WordPress checks `https://api.github.com/repos/mrmaksymkuba/secondseal/releases/latest` (public API, no token, no account) and offers an update only when:

- `tag_name` is semver (`vX.Y.Z` or `X.Y.Z`) and is newer than the installed plugin version;
- the release has a `.zip` asset (preferring `secondseal.zip`) whose `browser_download_url` is HTTPS on `github.com` or `githubusercontent.com`.

Releases without a valid asset (including the legacy `Release` / `1.0.2` release) are ignored. There is no zipball fallback: a GitHub zipball unpacks to `secondseal-<tag>/`, not `secondseal/`, which would break `Plugin_Upgrader`. The release response is cached for 12 hours (failures for 15 minutes), and a failed version bump suppresses repeat offers for that same version so an update loop cannot start. If a WordPress.org update is already newer, the updater leaves it alone. Filters: `secondseal_github_repository`, `secondseal_github_updates_cache_ttl`, `secondseal_github_updates_error_cache_ttl`.

To publish a release, bump `Version` / `SECONDSEAL_VERSION` / `Stable tag`, commit, then push a `vX.Y.Z` tag (for example `v0.1.5`). `.github/workflows/release.yml` validates that the tag matches the plugin version, runs the checks, builds `secondseal.zip` with `tools/package.ps1` (root folder `secondseal/`), and creates the GitHub Release with the ZIP asset. Do not reuse the old `Release` tag and never ship a release without `secondseal.zip`.

## For developers

The check is reusable — a custom login form, a membership area, a REST endpoint or a WooCommerce gate. Password logins outside `wp-login.php` that go through `wp_signon()`/`wp_authenticate()` are gated centrally: a 2FA account gets `WP_Error` code `secondseal_2fa_required` instead of a session. Application passwords stay exempt, and XML-RPC password authentication is refused for 2FA accounts.

```php
// Handle WordPress's gate first (custom form or REST endpoint calling wp_signon/wp_authenticate):
if ( is_wp_error( $result ) && 'secondseal_2fa_required' === $result->get_error_code() ) {
	$data    = $result->get_error_data();
	$user    = get_user_by( 'id', (int) ( $data['user_id'] ?? 0 ) );
	$started = secondseal_start_challenge( $user, array( 'redirect' => $redirect ) );

	if ( ! is_wp_error( $started ) ) {
		wp_safe_redirect( add_query_arg( 'step', 'verify', wp_login_url() ) );
		exit;
	}
}

// Or verify a code inline after your own password check:
if ( secondseal_is_enabled( $user->ID ) && ! secondseal_check_code( $user->ID, $code ) ) {
	return new WP_Error( 'two_factor', 'Enter a valid code.' );
}
```

| Function | Purpose |
| --- | --- |
| `secondseal_is_enabled( $user_id )` | Does the user have a ready second factor |
| `secondseal_methods( $user_id )` | Labels of the enabled methods |
| `secondseal_is_trusted( $user )` | Does this browser hold a valid trusted-device cookie |
| `secondseal_start_challenge( $user, $args = array() )` | Start the pending login/challenge (rate-limited; optional `trust` opt-in) |
| `secondseal_check_code( $user_id, $code )` | Verify TOTP, email code, static password or a backup code (atomic, rate-limited) |
| `secondseal_retry_after( $user_id )` | Seconds until a lockout expires, or `0` |
| `secondseal_send_email_code( $user )` | Send a fresh email code (still respects the cooldown and per-window cap) |
| `secondseal_trust_device( $user )` / `secondseal_forget_device( $user_id = 0 )` | Manage/revoke the opt-in browser trust (30 days by default) |

**Hooks**

- `secondseal_verified( $user_id, $method )`
- `secondseal_user_enabled( $user_id, $method )`
- `secondseal_user_disabled( $user_id, $method )`
- `secondseal_device_trusted( $user_id, $expires )`
- `secondseal_2fa_required( $user, $context )`
- `secondseal_2fa_failed( $user_id, $ip, $context )`
- `secondseal_2fa_locked( $user_id, $ip, $retry_after, $context )`

**Filters**

- `secondseal_providers` — register your own second factor by extending `SecondSeal\Providers\Provider`.
- `secondseal_trust_days` — trusted-device window in days (default 30; `0` disables browser trust).
- `secondseal_enforce_roles` / `secondseal_enforce_for_user` — control which roles/users are inside 2FA enforcement (default: all roles).
- `secondseal_bypass_2fa_gate` — explicit integration opt-out (only after server-side verification).
- `secondseal_2fa_required_error` — adjust the `WP_Error` returned outside `wp-login.php`.
- `secondseal_client_ip` and the `secondseal_rate_limit_*` / `secondseal_challenge_*` / `secondseal_email_*` filters — tune limits and trusted-proxy IP detection (never trust a raw `X-Forwarded-For`; `secondseal_rate_limit_ip_attempts` = 0 disables IP counters for shared NAT).
- `secondseal_github_updates_enabled` / `secondseal_github_repository` — opt in to GitHub Releases updates for GitHub-distributed installs and optionally override the `owner/repo` source (off by default; see [Updates](#updates)).

The full guide with copy-paste custom form, `wp_login_form()`, WooCommerce and REST examples, plus the template-vs-enforcement boundary, is in [docs/INTEGRATION.md](docs/INTEGRATION.md). The admin page **SecondSeal → For Developers** also contains snippets, a provider skeleton, and a prompt you can hand to an AI coding assistant. More detail in [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md).

## Security model

- The second factor is checked after the password, never instead of it. The gate covers `wp-login.php`, `wp_signon()` and `wp_authenticate()` password logins: outside `wp-login.php` a 2FA account receives `secondseal_2fa_required` and no session. Custom forms must call `secondseal_start_challenge()` or `secondseal_check_code()` before creating a session directly with `wp_set_auth_cookie()`.
- The `require` setting is only a reminder policy and never hard-locks unenforced users; the role-scope setting (`enforce_roles`) defaults to all roles and can fully disable 2FA for excluded roles. Users who opted in still get 2FA under the default.
- Application passwords keep REST and XML-RPC integrations working; plain password authentication over XML-RPC is refused for accounts with 2FA, because that endpoint has no place to ask for the code. WP-CLI and cron are exempt as non-interactive system requests.
- The TOTP secret is encrypted with AES-256-GCM (v2 payload, AAD bound to user ID and purpose) derived with HKDF from the site salts and an HKDF domain; a database dump alone does not produce working codes provided `AUTH_KEY`/`AUTH_SALT` are unique and kept in `wp-config.php`, not in the database. Encryption is fail-closed: without OpenSSL or when encryption/decryption fails nothing is stored in plaintext and sign-in is blocked with `secondseal_config_error` instead of silently dropping 2FA. Legacy v1 ciphertext is migrated to v2 on read; `plain:` values are rejected. An optional `SECONDSEAL_KEY` constant can hold a dedicated master key.
- Stored methods that cannot be loaded (changed salt, corrupt ciphertext, missing OpenSSL, invalid email) block password sign-in with `secondseal_config_error`; the failure is logged without secrets and fires `secondseal_config_error`.
- Static passwords use `wp_hash_password()` and must be at least 12 characters, at most 72 bytes, contain no whitespace and differ from the account password. Backup codes are stored as HMAC-SHA256 hashes bound to the owning user ID; their one-time display list is encrypted (never stored plaintext).
- The pending login lives in a transient plus an HttpOnly cookie: five minutes, five attempts, no secret in the URL. All one-time-code consumption (TOTP slice, backup, email), pending-login state and failure counters run under a cross-request lock and re-read fresh state, so parallel requests cannot replay a code or lose increments. Repeated failures lock the user/IP with exponential backoff (5 failures per user / 10 per IP per 15 minutes by default); fresh pending logins are capped and only one pending login per user is kept and can finish, and email resends have a persistent cooldown plus a per-window send cap. A successful check clears both the user and IP counters; admin reset/disable-last clears rate-limit, challenge, pending and code state.
- Trusted-device cookies are opt-in (checkbox on the verification screen, default 30 days, `secondseal_trust_days` can shorten or return `0` to disable), signed with `wp_salt( 'auth' )`, the current password hash and a per-user server-side trust epoch; reset, disable, re-enrollment, password change, changing `enforce_roles` and “Forget trusted devices” rotate the epoch and revoke old cookies. Logout clears the current browser's trust cookie.
- Multisite: per-user management uses the `edit_user` meta capability plus explicit super-admin/higher-privilege/site-membership checks; `uninstall.php` removes settings/transients/options across all sites and user meta network-wide.
- Updates: the optional GitHub updater is off by default, uses only the public GitHub API, validates HTTPS GitHub download hosts and release asset ZIPs, and does not override a newer WordPress.org update. No secrets or tokens are stored or sent.

## Requirements

- WordPress 6.5+
- PHP 7.4+
- No extensions beyond what WordPress already requires; `openssl` is **required** for TOTP/secret encryption and one-time backup-code display (the plugin fails closed rather than writing plaintext; manual Base32 keys and static/email methods still work without storing plaintext)

## Support

The plugin is free — no pro version, no locked features. If it saved you time:

- Card — [Whop checkout](https://whop.com/checkout/plan_N4x038yVlNJHg)
- Crypto — [Paymento](https://app.paymento.io/payment-link/56d52dd8b871423ca7d33ea99f957b64)

## License

GPL-2.0-or-later. See [LICENSE](LICENSE).
