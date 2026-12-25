<?php
/**
 * Email one-time code provider.
 *
 * @package SecondSeal
 */

declare( strict_types=1 );

namespace SecondSeal\Providers;

use SecondSeal\Mailer;
use SecondSeal\User;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Email_Provider extends Provider {

	public function slug(): string {
		return 'email';
	}

	public function label(): string {
		return __( 'Email code', 'secondseal' );
	}

	public function hint(): string {
		return __( 'the code we emailed you', 'secondseal' );
	}

	public function accepts( string $code ): bool {
		return (bool) preg_match( '/^\d{6}$/', $code );
	}

	public function is_available(): bool {
		return true;
	}

	public function is_configured( int $user_id ): bool {
		$user = get_user_by( 'id', $user_id );

		return $user instanceof \WP_User && is_email( $user->user_email );
	}

	public function verify( int $user_id, string $code ): bool {
		return Mailer::verify( $user_id, $code );
	}

	public function forget( int $user_id ): void {
		delete_transient( 'twofactor_wp_email_' . $user_id );
		delete_transient( 'twofactor_wp_email_sends_' . $user_id );
	}
}
