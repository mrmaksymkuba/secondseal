<?php
/**
 * Shared management UI for the profile screen and the admin user screen.
 *
 * @package SecondSeal
 *
 * @var array<string, \SecondSeal\Providers\Provider> $enabled
 * @var array<string, \SecondSeal\Providers\Provider> $all
 * @var \WP_User $target
 * @var string   $pending
 * @var int      $remaining
 * @var string[] $codes
 * @var string[] $broken
 * @var string   $notice
 * @var string   $context
 */

use SecondSeal\Admin\Manager;
use SecondSeal\Auth;
use SecondSeal\Providers\Static_Provider;
use SecondSeal\Totp;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

$descriptions = array(
	'totp'   => __( 'A 6-digit code from Google Authenticator, Aegis, 1Password, Bitwarden or any TOTP app. Changes every 30 seconds — the strongest option.', 'secondseal' ),
	'email'  => __( 'A 6-digit code sent to this email address. Works everywhere, but depends on email delivery.', 'secondseal' ),
	'static' => __( 'A second password set once. The weakest option — it can be phished and never expires — but needs no app and no email.', 'secondseal' ),
);

$role_disabled = ! \SecondSeal\Plugin::is_2fa_enforced_for_user( $target );
$trust_days    = Auth::trust_days();

$messages = array(
	'enabled'             => array( 'success', __( 'Saved. The method works from the next sign-in.', 'secondseal' ) ),
	'disabled'            => array( 'success', __( 'Method turned off.', 'secondseal' ) ),
	'reset'               => array( 'success', __( 'All two-factor methods were removed for this user.', 'secondseal' ) ),
	'backup_ready'        => array( 'success', __( 'New backup codes generated. The old ones no longer work.', 'secondseal' ) ),
	'totp_setup'          => array( 'info', __( 'Add the key to an authenticator app, then confirm with a code it shows.', 'secondseal' ) ),
	'cancelled'           => array( 'info', __( 'Setup cancelled. Nothing was changed.', 'secondseal' ) ),
	'bad_code'            => array( 'error', __( 'That code did not match. Check the time on the phone and try again.', 'secondseal' ) ),
	'weak_password'       => array( 'error', sprintf( __( 'The static password must be at least %d characters long.', 'secondseal' ), Static_Provider::MIN_LENGTH ) ),
	'long_password'       => array( 'error', sprintf( __( 'The static password must be at most %d bytes long.', 'secondseal' ), Static_Provider::MAX_BYTES ) ),
	'whitespace_password' => array( 'error', __( 'The static password cannot contain spaces or whitespace.', 'secondseal' ) ),
	'static_equals_account' => array( 'error', __( 'The static password must be different from the account password.', 'secondseal' ) ),
	'reauth_failed'       => array( 'error', __( 'Your current password is incorrect. Enter it to confirm this change.', 'secondseal' ) ),
	'no_email'            => array( 'error', __( 'This user has no valid email address.', 'secondseal' ) ),
	'expired'             => array( 'error', __( 'The setup key expired or was not found. Start again.', 'secondseal' ) ),
	'confirm_reset'       => array( 'error', __( 'Tick the confirmation box before removing everything.', 'secondseal' ) ),
	'role_disabled'       => array( 'error', __( '2FA is disabled for this user’s roles in SecondSeal → Settings → Require 2FA for roles.', 'secondseal' ) ),
	'not_enabled'         => array( 'error', __( 'Turn on at least one working method before generating backup codes.', 'secondseal' ) ),
	'config_error'        => array( 'error', __( 'Security data could not be encrypted, decrypted or loaded. Nothing was stored in plaintext; check that OpenSSL is available and the site salts are unchanged.', 'secondseal' ) ),
	'device_forgotten'    => array( 'success', __( 'Trusted devices for this user were forgotten. The next sign-in will ask for a code.', 'secondseal' ) ),
	'unknown'             => array( 'error', __( 'Unknown action.', 'secondseal' ) ),
);

$account  = '' !== (string) $target->user_email ? (string) $target->user_email : (string) $target->user_login;
$issuer   = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );
$form_seq = 0;

if ( '' === $issuer ) {
	$issuer = 'WordPress';
}

$form = static function ( string $action, string $method = '', bool $reauth = false ) use ( $target, $context, &$form_seq ): void {
	++$form_seq;
	printf( '<form method="post" action="%s" class="twofactor-form">', esc_url( admin_url( 'admin-post.php' ) ) );
	wp_nonce_field( Manager::NONCE . '_' . $target->ID );
	echo '<input type="hidden" name="action" value="twofactor_manage" />';
	printf( '<input type="hidden" name="user_id" value="%d" />', (int) $target->ID );
	printf( '<input type="hidden" name="twofactor_context" value="%s" />', esc_attr( $context ) );
	printf( '<input type="hidden" name="twofactor_action" value="%s" />', esc_attr( $action ) );

	if ( '' !== $method ) {
		printf( '<input type="hidden" name="method" value="%s" />', esc_attr( $method ) );
	}

	if ( $reauth ) {
		$field_id = 'twofactor-password-' . $form_seq;
		printf(
			'<p class="twofactor-reauth"><label for="%1$s">%2$s</label><br /><input type="password" name="twofactor_password" id="%1$s" class="regular-text" autocomplete="current-password" required /></p>',
			esc_attr( $field_id ),
			esc_html__( 'Confirm with your current password', 'secondseal' )
		);
	}
};

$badge = static function ( bool $on ): string {
	return $on
		? '<span class="twofactor-badge is-on">' . esc_html__( 'On', 'secondseal' ) . '</span>'
		: '<span class="twofactor-badge">' . esc_html__( 'Off', 'secondseal' ) . '</span>';
};
?>
<div class="secondseal" id="twofactor">
	<h2><?php esc_html_e( 'Two-factor authentication', 'secondseal' ); ?></h2>

	<?php if ( isset( $messages[ $notice ] ) ) : ?>
		<div class="notice notice-<?php echo esc_attr( $messages[ $notice ][0] ); ?> inline">
			<p><?php echo esc_html( $messages[ $notice ][1] ); ?></p>
		</div>
	<?php endif; ?>

	<?php if ( $role_disabled ) : ?>
		<div class="notice notice-warning inline">
			<p><?php esc_html_e( '2FA is disabled for this user’s roles in SecondSeal → Settings → Require 2FA for roles. Stored methods are ignored and new ones cannot be enabled until a role is checked again.', 'secondseal' ); ?></p>
		</div>
	<?php endif; ?>

	<?php if ( ! empty( $broken ) ) : ?>
		<div class="notice notice-error inline">
			<p>
				<?php
				printf(
					/* translators: %s: comma-separated method slugs. */
					esc_html__( 'Stored 2FA data for %s cannot be loaded (changed salt, corrupt ciphertext, missing OpenSSL or invalid email). Sign-in for this account is blocked until you reset it or repair the data.', 'secondseal' ),
					esc_html( implode( ', ', $broken ) )
				);
				?>
			</p>
		</div>
	<?php endif; ?>

	<?php if ( $codes ) : ?>
		<div class="notice notice-warning inline">
			<p><strong><?php esc_html_e( 'Backup codes', 'secondseal' ); ?></strong> — <?php esc_html_e( 'each works once, keep them offline. They are shown only now.', 'secondseal' ); ?></p>
			<p class="twofactor-codes">
				<?php foreach ( $codes as $code ) : ?>
					<code><?php echo esc_html( $code ); ?></code>
				<?php endforeach; ?>
			</p>
		</div>
	<?php endif; ?>

	<?php if ( 'profile' === $context && $trust_days > 0 && Auth::is_trusted( $target ) ) : ?>
		<div class="notice notice-info inline">
			<p>
				<?php
				printf(
					/* translators: %d: trust window in days. */
					esc_html__( 'This browser is trusted and skips the code for up to %d days after an opt-in check.', 'secondseal' ),
					(int) $trust_days
				);
				?>
			</p>
			<?php $form( 'forget_device' ); ?>
			<?php submit_button( __( 'Forget trusted devices', 'secondseal' ), 'secondary', 'submit', false ); ?>
			</form>
		</div>
	<?php endif; ?>

	<div class="twofactor-methods">
		<?php foreach ( $all as $slug => $provider ) : ?>
			<?php $is_on = isset( $enabled[ $slug ] ); ?>
			<div class="twofactor-method">
				<h2>
					<?php echo esc_html( $provider->label() ); ?>
					<?php echo $badge( $is_on ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?>
				</h2>
				<p class="description"><?php echo esc_html( $descriptions[ $slug ] ?? '' ); ?></p>

				<?php if ( 'totp' === $slug ) : ?>
					<?php if ( $is_on ) : ?>
						<?php $form( 'disable', 'totp', true ); ?>
						<?php submit_button( __( 'Turn off', 'secondseal' ), 'secondary', 'submit', false ); ?>
						</form>
					<?php elseif ( '' !== $pending ) : ?>
						<?php
						$setup_uri = Totp::uri( $pending, $account, $issuer );
						$form( 'confirm_totp', 'totp', true );
						?>
						<div
							class="twofactor-qr"
							data-twofactor-qr="<?php echo esc_attr( $setup_uri ); ?>"
							data-alt="<?php esc_attr_e( 'QR code with the setup key', 'secondseal' ); ?>"
						></div>
						<p><?php esc_html_e( 'Scan it with the app, or enter the key manually:', 'secondseal' ); ?></p>
						<p><code class="twofactor-key"><?php echo esc_html( trim( chunk_split( $pending, 4, ' ' ) ) ); ?></code></p>
						<p>
							<a href="<?php echo esc_url( $setup_uri ); ?>">
								<?php esc_html_e( 'Open in authenticator app', 'secondseal' ); ?>
							</a>
						</p>
						<p>
							<label for="twofactor-code" class="screen-reader-text"><?php esc_html_e( '6-digit code', 'secondseal' ); ?></label>
							<input type="text" name="twofactor_code" id="twofactor-code" class="regular-text" inputmode="numeric" autocomplete="one-time-code" maxlength="6" placeholder="<?php esc_attr_e( '6-digit code', 'secondseal' ); ?>" required />
							<?php submit_button( __( 'Confirm', 'secondseal' ), 'primary', 'submit', false ); ?>
						</p>
						</form>
						<?php $form( 'cancel_totp', 'totp' ); ?>
						<?php submit_button( __( 'Cancel setup', 'secondseal' ), 'link-delete', 'submit', false ); ?>
						</form>
					<?php else : ?>
						<?php $form( 'enable', 'totp', true ); ?>
						<?php submit_button( __( 'Set up authenticator app', 'secondseal' ), 'primary', 'submit', false ); ?>
						</form>
					<?php endif; ?>
				<?php endif; ?>

				<?php if ( 'email' === $slug ) : ?>
					<?php if ( $is_on ) : ?>
						<p>
							<?php
							printf(
								/* translators: %s: email address. */
								esc_html__( 'Codes go to %s.', 'secondseal' ),
								esc_html( (string) $target->user_email )
							);
							?>
						</p>
						<?php $form( 'disable', 'email', true ); ?>
						<?php submit_button( __( 'Turn off', 'secondseal' ), 'secondary', 'submit', false ); ?>
						</form>
					<?php else : ?>
						<?php $form( 'enable', 'email', true ); ?>
						<?php submit_button( __( 'Use email codes', 'secondseal' ), 'secondary', 'submit', false ); ?>
						</form>
					<?php endif; ?>
				<?php endif; ?>

				<?php if ( 'static' === $slug ) : ?>
					<?php $form( 'enable', 'static', true ); ?>
					<p>
						<label for="twofactor-static"><?php esc_html_e( 'Static password', 'secondseal' ); ?></label><br />
						<input type="password" name="twofactor_static" id="twofactor-static" class="regular-text" autocomplete="new-password" minlength="<?php echo (int) Static_Provider::MIN_LENGTH; ?>" maxlength="<?php echo (int) Static_Provider::MAX_BYTES; ?>" required />
					</p>
					<p class="description">
						<?php
						printf(
							/* translators: 1: minimum characters, 2: maximum bytes. */
							esc_html__( 'At least %1$d characters, at most %2$d bytes, no spaces, and different from your account password.', 'secondseal' ),
							(int) Static_Provider::MIN_LENGTH,
							(int) Static_Provider::MAX_BYTES
						);
						?>
					</p>
					<?php submit_button( $is_on ? __( 'Replace password', 'secondseal' ) : __( 'Use static password', 'secondseal' ), 'secondary', 'submit', false ); ?>
					</form>
					<?php if ( $is_on ) : ?>
						<?php $form( 'disable', 'static', true ); ?>
						<?php submit_button( __( 'Turn off', 'secondseal' ), 'secondary', 'submit', false ); ?>
						</form>
					<?php endif; ?>
				<?php endif; ?>
			</div>
		<?php endforeach; ?>

		<div class="twofactor-method">
			<h2><?php esc_html_e( 'Backup codes', 'secondseal' ); ?></h2>
			<p class="description">
				<?php
				printf(
					/* translators: %d: number of unused backup codes. */
					esc_html( _n( '%d code left.', '%d codes left.', $remaining, 'secondseal' ) ),
					(int) $remaining
				);
				?>
			</p>
			<?php $form( 'backup', '', true ); ?>
			<?php submit_button( __( 'Generate new codes', 'secondseal' ), 'secondary', 'submit', false ); ?>
			</form>
		</div>

		<?php if ( array() !== $enabled || $remaining > 0 ) : ?>
			<div class="twofactor-method twofactor-danger">
				<h2><?php esc_html_e( 'Remove everything', 'secondseal' ); ?></h2>
				<p class="description"><?php esc_html_e( 'Turns 2FA off for this user and deletes backup codes. Use it when a phone is lost.', 'secondseal' ); ?></p>
				<?php $form( 'reset', '', true ); ?>
				<p>
					<label>
						<input type="checkbox" name="twofactor_confirm" value="1" required />
						<?php esc_html_e( 'Yes, remove all methods', 'secondseal' ); ?>
					</label>
				</p>
				<?php submit_button( __( 'Turn off 2FA and clear data', 'secondseal' ), 'delete', 'submit', false ); ?>
				</form>
			</div>
		<?php endif; ?>
	</div>
</div>
