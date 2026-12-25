=== SecondSeal – Two-Factor Authentication ===
Contributors: mrmaksymkuba
Tags: two-factor authentication, 2fa, totp, login security, email code
Requires at least: 6.5
Tested up to: 7.2
Requires PHP: 7.4
Stable tag: 0.1.5
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Two-factor authentication for WordPress with three methods: authenticator app, email code, static password. No accounts, no external services.

== Description ==

SecondSeal adds a second login step. Each user can turn on one or several methods, and any enabled method works at sign-in; backup codes always work as a fallback.

= Methods =

* **Authenticator app (TOTP)** — 6-digit code from Google Authenticator, Aegis, 1Password, Bitwarden or any TOTP app. Changes every 30 seconds.
* **Email code** — 6-digit code sent to the user's email, 10-minute lifetime, one resend per minute, five attempts.
* **Static password** — a second password the user sets once. The weakest option: it can be phished and never expires, but it needs no app and no email delivery.
* **Backup codes** — ten single-use codes, shown once.

= Security =

* The TOTP secret is encrypted at rest with AES-256-GCM (v2, AAD bound to user ID and purpose, key derived from your site salts with a dedicated HKDF domain). Requires OpenSSL: encryption/decryption fails closed and blocks sign-in instead of storing plaintext; legacy v1 ciphertext migrates on read and `plain:` values are rejected.
* Stored methods that cannot be loaded (bad salt, corrupt ciphertext, missing OpenSSL, invalid email) block password sign-in with `secondseal_config_error` and are logged without secrets.
* The static password is stored as a bcrypt hash; its policy is 12+ characters, max 72 bytes, no whitespace, and different from the account password. Backup codes are stored as HMAC-SHA256 hashes bound to the owning user id; the one-time display list is encrypted, never plaintext.
* One-time codes are consumed atomically across parallel requests: a used TOTP code (including the enrollment confirmation code), backup code or email code cannot be replayed, pending login attempts are serialized and only one session can finish from one pending token.
* Five verification attempts per login, then the pending login is destroyed. Repeated failures trigger server-side per-user and per-IP lockouts with exponential backoff (counters update atomically); pending logins are capped, email resends have a persistent cooldown and send cap.
* Password logins outside wp-login.php through wp_signon()/wp_authenticate() are gated too: a 2FA account gets a `secondseal_2fa_required` error instead of a session. Application passwords stay exempt; XML-RPC password authentication is refused for 2FA accounts.
* Trusted-device cookies are opt-in ("Trust this browser", 30 days by default) and bound to a server-side trust epoch and the password hash; reset, disable, re-enrollment, password change, changing role scope or "Forget trusted devices" revokes every trusted browser for the user. Logout clears the current browser's trust cookie.
* Sensitive management actions (enable, confirm, disable, reset, backup codes, static password) require the acting user's current password again.
* No outbound requests by default: manual setup key and otpauth:// link always work, and no third-party service or telemetry is used. The optional GitHub Releases updater is off by default and, when enabled, only contacts the public GitHub API to check releases and downloads the release ZIP (no account, no token). QR rendering uses a local bundled asset.

= Admin =

SecondSeal → Users is a searchable list of every account with its current 2FA state, method and backup-code count. Click a user to open their screen: enable or reset any method, regenerate codes, or wipe everything when a phone is lost.

Settings → who should be reminded to set up 2FA (nobody, administrators, everyone). That only controls a reminder; nobody is locked out for not having set 2FA up, and users who turned on 2FA themselves are still asked for a code.

Settings → Require 2FA for roles (all roles checked by default) controls who is inside 2FA. Unchecking a role completely disables 2FA for users whose roles are all unchecked: they sign in with a password only, stored methods are ignored and admins cannot enable new methods for them. Multi-role users stay covered if any role is checked. Keep Administrators checked to preserve admin opt-in. Code-level control: filters `secondseal_enforce_roles` and `secondseal_enforce_for_user`.

= Support =

The plugin is free with no pro version and no locked features. If it saved you time, SecondSeal → Support shows two buttons: Card (Whop checkout) and Crypto (Paymento payment link). Both are plain links to the provider; no card data or wallet keys ever touch the site.

It then appears in exactly two quiet places: a single dismissible bar on this plugin's own screens, and a "Support" link in the plugin row. One click on × hides the bar for 90 days. No popups, no dashboard widgets, and nothing anywhere else in wp-admin.

The bar links to a Support page (SecondSeal → Support) with two options: Whop for card payments and Paymento for crypto. Both are plain links to the provider's checkout, so no card data ever touches the site.

== Installation ==

1. Upload the plugin folder to `/wp-content/plugins/`.
2. Activate it in the Plugins screen.
3. Open Profile → Two-factor authentication and turn on at least one method.

= For developers =

The second-factor check is reusable in your own theme, plugin, custom login form or REST endpoint. Password logins through `wp_signon()`/`wp_authenticate()` outside wp-login.php are gated centrally and return `WP_Error` code `secondseal_2fa_required` (no session) for accounts with 2FA; application passwords remain exempt.

* `secondseal_is_enabled( $user_id )` — does the user have a ready method.
* `secondseal_methods( $user_id )` — labels of the enabled methods.
* `secondseal_is_trusted( $user )` — does this browser hold a valid trusted-device cookie.
* `secondseal_start_challenge( $user, $args = array() )` - starts the pending login/challenge (rate-limited; optional `trust` arg opts into browser trust).
* `secondseal_check_code( $user_id, $code )` - verifies TOTP, email code, static password or a backup code, with atomic replay protection and rate limits.
* `secondseal_retry_after( $user_id )` - seconds until a lockout expires.
* `secondseal_send_email_code( $user )` - sends a fresh email code (still respects the cooldown and per-window cap).
* `secondseal_trust_device( $user )` / `secondseal_forget_device( $user_id = 0 )` - manage/revoke opt-in browser trust (30 days by default; `secondseal_trust_days` shortens it or 0 disables).

Hooks: `secondseal_verified`, `secondseal_user_enabled`, `secondseal_user_disabled`, `secondseal_device_trusted`, `secondseal_2fa_required`, `secondseal_2fa_failed`, `secondseal_2fa_locked`. Filters: `secondseal_providers` (add your own second factor), `secondseal_trust_days`, `secondseal_enforce_roles`, `secondseal_enforce_for_user`, `secondseal_bypass_2fa_gate`, `secondseal_2fa_required_error`, `secondseal_github_updates_enabled`, `secondseal_github_repository`, and the rate-limit/email filters documented in docs/INTEGRATION.md.

Full snippets and the template-vs-enforcement guide live in docs/INTEGRATION.md, 2FA with WP → For Developers, and README.md.

== Frequently Asked Questions ==

= What if I lose my phone? =

Use a backup code. If those are gone too, an administrator can reset the account in SecondSeal → Users.

= How do I disable 2FA for users or a role? =

The reminder setting (“Who should be reminded to set up 2FA”: none/administrators/everyone) never forces or locks out users; with none, users without 2FA sign in normally, while users who enabled 2FA themselves still get the code step. To turn 2FA off for a whole role, uncheck it under “Require 2FA for roles” (all roles are checked by default, so admin opt-in keeps working) or use the `secondseal_enforce_roles` / `secondseal_enforce_for_user` filters. Unchecking a role makes 2FA inactive for users whose roles are all unchecked, ignores stored methods and blocks new enrollment; keep Administrators checked unless you really want to disable 2FA for admins too. See docs/INTEGRATION.md for details.

= Is it translatable? =

Yes. Every string goes through the standard translation functions. Translations are handled through translate.wordpress.org.

= Does it support XML-RPC and the REST API? =

Application passwords keep working: the REST API and XML-RPC integrations that use them are not affected. Password authentication over XML-RPC is refused for any account with 2FA enabled, because XML-RPC has nowhere to ask for the code. Password logins made through `wp_signon()`/`wp_authenticate()` outside wp-login.php are also gated for 2FA accounts (they return `secondseal_2fa_required` instead of a session); custom forms can call `secondseal_start_challenge()` or `secondseal_check_code()` — see docs/INTEGRATION.md. If your site does not need XML-RPC, disable it entirely — it is the widest password surface WordPress has.

= Is the secret stored in plain text? =

No. The TOTP secret is encrypted before it is written to user meta (AES-256-GCM v2 with user-bound AAD). OpenSSL is required; if encryption or decryption fails the plugin fails closed and blocks sign-in rather than storing or accepting plaintext.

= Why offer a static password at all? =

Some sites have no reliable email and users without phones. It is opt-in per user, and the UI states plainly that it is the weakest method.

= Does the plugin make outbound requests? =

By default no: nothing leaves the server. WordPress.org installs update through the WordPress.org plugin directory. For GitHub-distributed installs there is an optional GitHub Releases updater, disabled by default. Enable it with `define( 'SECONDSEAL_GITHUB_UPDATES', true );` in wp-config.php or the `secondseal_github_updates_enabled` filter; it queries the public GitHub API for the latest release, accepts only semver tags (`vX.Y.Z`) with a `secondseal.zip` asset on HTTPS GitHub hosts, caches the response for 12 hours, and sends no account, token or site data.

== Changelog ==

= 0.1.5 =
* Feature: optional opt-in GitHub Releases updater (`SECONDSEAL_GITHUB_UPDATES` / `secondseal_github_updates_enabled`, off by default). It reads semver `vX.Y.Z` tags, requires a `.zip` release asset (preferring `secondseal.zip`) on HTTPS `github.com`/`githubusercontent.com`, caches the release for 12 hours (failures 15 minutes), ignores non-semver or asset-less releases, validates `plugins_api` details, has an update-loop guard, and leaves WordPress.org updates untouched when disabled. No `Update URI` header is added.
* Release process: `.github/workflows/release.yml` validates that a pushed `vX.Y.Z` tag matches `Version`/`SECONDSEAL_VERSION`/`Stable tag`, runs lint/unit checks, builds `secondseal.zip` with root `secondseal/` via `tools/package.ps1`, and publishes the GitHub Release asset. The legacy `Release` / `1.0.2` release without an asset is ignored.
* Tests: unit 28/28 and WordPress integration 189/189 including new updater checks (newer/same/older versions, non-semver `Release`, missing/untrusted asset, 500/429/timeout/invalid JSON, cache, loop guard, enable/disable filter, `plugins_api`).

= 0.1.4 =
* Security (atomic codes and rate limits): atomic cross-request locking for one-time code consumption (TOTP replay slice, backup codes, email OTP), pending-login state, pending tries and rate-limit counters; a code/pending can only be spent once under parallel HTTP/PHP requests, and parallel wrong attempts trigger lockout. Successful checks clear both user and IP counters; reset/disable clears rate-limit, challenge, pending and code state.
* Security (fail-closed encryption): secret encryption is fail-closed with v2 AES-256-GCM, HKDF key domains and user/purpose AAD; `plain:` fallback removed, legacy v1 ciphertext migrates on read, corrupt/missing data returns `secondseal_config_error` and blocks password sign-in instead of skipping 2FA; failures are logged without secrets.
* Security (enrollment, backup, re-auth, permissions): enrollment TOTP code is consumed; backup display is encrypted and rotated on re-enrollment, backup/email codes and transients are cleared on disable/reset; backup codes require an enabled method and HMAC includes user ID; sensitive actions require current-password re-auth; static password policy 12-72 bytes, no whitespace, not equal to account password; per-target `edit_user` capability plus super-admin/higher-privilege/site checks; `uninstall.php` removes options/transients across network sites.
* Security (trusted device, pending TTL, network uninstall): trusted browser is explicit opt-in, 30 days by default (filter can disable), logout clears the current trust cookie, role-scope changes rotate trust epochs; pending TOTP secret has a 30-minute TTL; trusted-proxy IP docs and IP-limit disable option.
* Tests: unit 17/17, lab integration 168/168 including barrier-synchronized 12-worker race tests and parallel HTTP pending tests; added `tests/run-all.php` for PHP lint + unit + lab runs.

= 0.1.3 =
* Admin controls: clarified that the `require` setting is only a wp-admin reminder (never hard-locks users without 2FA; enrolled users are still challenged); added the **Require 2FA for roles** setting (all roles checked by default, so admin opt-in is preserved) and `secondseal_enforce_roles` / `secondseal_enforce_for_user` filters to exclude or completely disable 2FA for roles.
* Security: centralized 2FA gate for password logins outside wp-login.php (`wp_signon()`/`wp_authenticate()` return `secondseal_2fa_required`, no session); custom form/REST/WooCommerce integration API and docs/INTEGRATION.md added. Application passwords and the XML-RPC policy are preserved.
* Security: trusted-device cookies now include a server-side per-user trust epoch rotated on reset, disable, re-enrollment and password change; targeted revocation no longer clears the administrator's own browser cookie.
* Security: server-side per-user and per-IP rate limits with exponential lockout for second-factor failures, capped pending-login starts (one active pending per user), persistent email resend cooldown and per-window send cap.
* Tests: self-contained unit checks and WordPress integration checks added (central gate, trusted devices, rate limits, TOTP/backup/email/static/XML-RPC/trusted/wp-login regression).
* Docs: integration guide, updated README/readme.txt security model and corrected translation notes.

= 0.1.2 =
* Renamed to SecondSeal.
* Removed the bundled translation files; translations are now handled through translate.wordpress.org.
* Removed the daily donation notice. The dismissible bar on the plugin's own screens remains.

= 0.1.1 =
* Security: password authentication over XML-RPC is now refused for accounts with 2FA enabled. Application passwords and the normal login form are unchanged.

= 0.1.0 =
* First release: TOTP, email codes and static password as interchangeable methods, backup codes, encrypted secrets, searchable admin screen.
