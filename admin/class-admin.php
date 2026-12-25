<?php
/**
 * Menu, settings screen, user list and per-user screen.
 *
 * @package SecondSeal
 */

declare( strict_types=1 );

namespace SecondSeal\Admin;

use SecondSeal\Donate;
use SecondSeal\Plugin;
use SecondSeal\Providers;
use SecondSeal\User;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Admin {

	private const PER_PAGE = 20;

	/**
	 * Per-user, per-site "not now" for the support bar: 90 days.
	 */
	private const META_DONATE_HIDDEN = '_twofactor_wp_donate_hidden';

	public function hooks(): void {
		add_action( 'admin_menu', array( $this, 'menu' ) );
		add_action( 'admin_init', array( $this, 'register_settings' ) );
		add_action( 'admin_enqueue_scripts', array( $this, 'assets' ) );
		add_action( 'admin_notices', array( $this, 'maybe_nudge' ) );
		add_action( 'admin_post_twofactor_donate_dismiss', array( $this, 'dismiss_donate' ) );
		add_filter( 'plugin_action_links_' . plugin_basename( SECONDSEAL_FILE ), array( $this, 'action_links' ) );
		add_filter( 'plugin_row_meta', array( $this, 'row_meta' ), 10, 2 );
		add_filter( 'user_row_actions', array( $this, 'user_row_actions' ), 10, 2 );
	}

	/**
	 * "2FA Settings" next to "Edit" on the WordPress Users screen.
	 *
	 * @param string[] $actions Row action links.
	 * @param \WP_User $user    Row user.
	 * @return string[]
	 */
	public function user_row_actions( array $actions, \WP_User $user ): array {
		if ( ! Manager::can_manage_user( (int) $user->ID ) ) {
			return $actions;
		}

		$link = sprintf(
			'<a href="%1$s">%2$s</a>',
			esc_url(
				add_query_arg(
					array(
						'page' => 'secondseal',
						'user' => (int) $user->ID,
					),
					admin_url( 'admin.php' )
				)
			),
			esc_html__( '2FA Settings', 'secondseal' )
		);

		$result = array();

		foreach ( $actions as $key => $action ) {
			$result[ $key ] = $action;

			if ( 'edit' === $key ) {
				$result['twofactor_wp'] = $link;
			}
		}

		if ( ! isset( $result['twofactor_wp'] ) ) {
			$result['twofactor_wp'] = $link;
		}

		return $result;
	}

	public function menu(): void {
		add_menu_page(
			__( 'SecondSeal', 'secondseal' ),
			__( 'SecondSeal', 'secondseal' ),
			'edit_users',
			'secondseal',
			array( $this, 'render' ),
			'dashicons-shield',
			71
		);

		add_submenu_page(
			'secondseal',
			__( 'Users', 'secondseal' ),
			__( 'Users', 'secondseal' ),
			'edit_users',
			'secondseal',
			array( $this, 'render' )
		);

		add_submenu_page(
			'secondseal',
			__( 'Settings', 'secondseal' ),
			__( 'Settings', 'secondseal' ),
			'manage_options',
			'secondseal-settings',
			array( $this, 'render_settings' )
		);

		add_submenu_page(
			'secondseal',
			__( 'Support', 'secondseal' ),
			__( 'Support', 'secondseal' ),
			'manage_options',
			'secondseal-donate',
			array( $this, 'render_donate_page' )
		);

		add_submenu_page(
			'secondseal',
			__( 'For Developers', 'secondseal' ),
			__( 'For Developers', 'secondseal' ),
			'manage_options',
			'secondseal-dev',
			array( $this, 'render_dev_page' )
		);

		// Rendered under Profile, outside the profile form: our forms must not
		// be nested inside <form id="your-profile">, or browsers drop them.
		add_users_page(
			__( 'Two-factor authentication', 'secondseal' ),
			__( 'Two-factor authentication', 'secondseal' ),
			'read',
			'secondseal-profile',
			array( $this, 'render_profile_page' )
		);
	}

	public function assets( string $hook ): void {
		$ours = array( 'toplevel_page_secondseal', 'profile.php', 'user-edit.php' );

		if ( ! in_array( $hook, $ours, true ) && false === strpos( $hook, 'secondseal' ) ) {
			return;
		}

		wp_enqueue_style(
			'secondseal',
			SECONDSEAL_URL . 'assets/admin.css',
			array(),
			SECONDSEAL_VERSION
		);
	}

	public function register_settings(): void {
		register_setting(
			'twofactor_wp',
			Plugin::OPTION,
			array(
				'type'              => 'array',
				'sanitize_callback' => array( $this, 'sanitize' ),
				'default'           => array( 'require' => 'none' ),
				'show_in_rest'      => false,
			)
		);

		add_settings_section( 'twofactor_wp_main', '', '__return_null', 'secondseal-settings' );

		add_settings_field(
			'twofactor_wp_require',
			__( 'Who should be reminded to set up 2FA', 'secondseal' ),
			array( $this, 'field_require' ),
			'secondseal-settings',
			'twofactor_wp_main'
		);

		add_settings_field(
			'twofactor_wp_enforce_roles',
			__( 'Require 2FA for roles', 'secondseal' ),
			array( $this, 'field_enforce_roles' ),
			'secondseal-settings',
			'twofactor_wp_main'
		);
	}

	/**
	 * @param mixed $input Raw form value.
	 * @return array<string, mixed>
	 */
	public function sanitize( $input ): array {
		$input   = is_array( $input ) ? $input : array();
		$allowed = array( 'none', 'administrators', 'all' );
		$require = isset( $input['require'] ) ? sanitize_key( (string) $input['require'] ) : 'none';
		$clean   = array( 'require' => in_array( $require, $allowed, true ) ? $require : 'none' );

		if ( array_key_exists( 'enforce_roles_submitted', $input ) || array_key_exists( 'enforce_roles', $input ) ) {
			$available = array_keys( wp_roles()->get_names() );
			$selected  = isset( $input['enforce_roles'] ) && is_array( $input['enforce_roles'] ) ? $input['enforce_roles'] : array();
			$roles     = array();

			foreach ( $selected as $role ) {
				if ( is_string( $role ) ) {
					$role = sanitize_key( wp_unslash( $role ) );

					if ( in_array( $role, $available, true ) ) {
						$roles[] = $role;
					}
				}
			}

			$clean['enforce_roles'] = array_values( array_unique( $roles ) );
		} else {
			// Preserve the existing role scope when only `require` is updated
			// programmatically (update_option, tests, etc.).
			$existing = Plugin::option( 'enforce_roles', null );

			if ( is_array( $existing ) ) {
				$clean['enforce_roles'] = $existing;
			}
		}

		return $clean;
	}

	public function field_require(): void {
		$current = (string) Plugin::option( 'require', 'none' );
		$choices = array(
			'none'           => __( 'Nobody (users opt in themselves)', 'secondseal' ),
			'administrators' => __( 'Administrators', 'secondseal' ),
			'all'            => __( 'Everyone', 'secondseal' ),
		);

		printf( '<select name="%1$s[require]" id="secondseal-require">', esc_attr( Plugin::OPTION ) );

		foreach ( $choices as $value => $label ) {
			printf(
				'<option value="%1$s"%2$s>%3$s</option>',
				esc_attr( $value ),
				selected( $current, $value, false ),
				esc_html( $label )
			);
		}

		echo '</select>';

		printf(
			'<p class="description">%s</p>',
			esc_html__( 'This only controls the reminder in wp-admin. It never locks out users who have not set up 2FA; anyone who turns on 2FA themselves is still asked for a code at sign-in. To stop 2FA for a role entirely, uncheck it under “Require 2FA for roles” below.', 'secondseal' )
		);
	}

	public function field_enforce_roles(): void {
		$role_names = wp_roles()->get_names();
		$stored     = Plugin::option( 'enforce_roles', null );
		$enforced   = is_array( $stored )
			? array_values( array_filter( array_map( 'sanitize_key', array_filter( $stored, 'is_string' ) ) ) )
			: array_keys( $role_names );

		printf(
			'<input type="hidden" name="%1$s[enforce_roles_submitted]" value="1" />',
			esc_attr( Plugin::OPTION )
		);

		echo '<fieldset id="secondseal-enforce-roles">';

		foreach ( $role_names as $slug => $name ) {
			printf(
				'<label style="display:block;margin-bottom:4px;"><input type="checkbox" name="%1$s[enforce_roles][]" value="%2$s"%3$s /> %4$s</label>',
				esc_attr( Plugin::OPTION ),
				esc_attr( $slug ),
				checked( in_array( $slug, $enforced, true ), true, false ),
				esc_html( $name )
			);
		}

		echo '</fieldset>';

		printf(
			'<p class="description">%s</p>',
			esc_html__( 'Safe default: every role is checked, so any user who enables 2FA is asked for a code. Unchecking a role disables 2FA for users whose roles are all unchecked (they sign in with a password only, existing methods are ignored and new methods cannot be enabled); multi-role users stay covered if any of their roles is checked. To forbid 2FA for a role completely, uncheck it here and reset existing methods if you want the stored secrets removed. The secondseal_enforce_roles filter can override this list in code.', 'secondseal' )
		);

		printf(
			'<p class="description">%s</p>',
			esc_html__( 'Opt-in is preserved: administrators can still enable and use 2FA, and unchecking “Administrators” would disable 2FA for admins too (not recommended).', 'secondseal' )
		);
	}

	/**
	 * The support bar: only inside the plugin's screens, never on the rest of
	 * wp-admin, and a click on × hides it for 90 days.
	 */
	public static function render_donate(): void {
		if ( ! Donate::has_any() ) {
			return;
		}

		$hidden_until = (int) get_user_meta( get_current_user_id(), self::META_DONATE_HIDDEN, true );

		if ( time() < $hidden_until ) {
			return;
		}

		require SECONDSEAL_DIR . 'admin/views/donate-bar.php';
	}

	public function dismiss_donate(): void {
		check_admin_referer( 'twofactor_donate_dismiss' );

		update_user_meta(
			get_current_user_id(),
			self::META_DONATE_HIDDEN,
			(string) ( time() + 90 * DAY_IN_SECONDS )
		);

		$back = wp_get_referer();

		wp_safe_redirect( $back ? $back : admin_url( 'admin.php?page=secondseal' ) );
		exit;
	}

	/**
	 * One quiet reminder for people the admin asked to enrol.
	 */
	public function maybe_nudge(): void {
		if ( ! current_user_can( 'read' ) ) {
			return;
		}

		$require = (string) Plugin::option( 'require', 'none' );

		if ( 'none' === $require ) {
			return;
		}

		$user = wp_get_current_user();

		if ( ! $user instanceof \WP_User || User::is_enabled( (int) $user->ID ) || ! Plugin::is_2fa_enforced_for_user( $user ) ) {
			return;
		}

		if ( 'administrators' === $require && ! in_array( 'administrator', (array) $user->roles, true ) ) {
			return;
		}

		printf(
			'<div class="notice notice-info"><p>%1$s <a href="%2$s">%3$s</a></p></div>',
			esc_html__( 'Your site recommends two-factor authentication. It takes about a minute to set up.', 'secondseal' ),
			esc_url( admin_url( 'profile.php#twofactor' ) ),
			esc_html__( 'Set it up on your profile', 'secondseal' )
		);
	}

	/**
	 * @param string[] $links Action links.
	 * @return string[]
	 */
	public function action_links( array $links ): array {
		array_unshift(
			$links,
			sprintf(
				'<a href="%1$s">%2$s</a>',
				esc_url( admin_url( 'admin.php?page=secondseal-settings' ) ),
				esc_html__( 'Settings', 'secondseal' )
			)
		);

		return $links;
	}

	/**
	 * @param string[] $links Plugin row links.
	 * @param string   $file  Plugin basename.
	 * @return string[]
	 */
	public function row_meta( array $links, string $file ): array {
		if ( plugin_basename( SECONDSEAL_FILE ) !== $file || ! Donate::has_any() ) {
			return $links;
		}

		$links[] = sprintf(
			'<a href="%1$s">%2$s</a>',
			esc_url( admin_url( 'admin.php?page=secondseal-donate' ) ),
			esc_html__( 'Support', 'secondseal' )
		);

		return $links;
	}

	/**
	 * Users list, or one user's screen.
	 */
	public function render(): void {
		if ( ! current_user_can( 'edit_users' ) ) {
			return;
		}

		$user_id = isset( $_GET['user'] ) ? absint( wp_unslash( $_GET['user'] ) ) : 0; // phpcs:ignore WordPress.Security.NonceVerification.Recommended

		if ( $user_id ) {
			$target = get_user_by( 'id', $user_id );

			if ( ! $target instanceof \WP_User ) {
				wp_die( esc_html__( 'User not found.', 'secondseal' ), 404 );
			}

			if ( ! Manager::can_manage_user( $user_id ) ) {
				wp_die( esc_html__( 'You are not allowed to do that.', 'secondseal' ), 403 );
			}

			require SECONDSEAL_DIR . 'admin/views/user-detail.php';

			return;
		}

		$search = isset( $_GET['s'] ) && is_string( $_GET['s'] ) ? sanitize_text_field( wp_unslash( $_GET['s'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$paged  = isset( $_GET['paged'] ) ? max( 1, absint( wp_unslash( $_GET['paged'] ) ) ) : 1; // phpcs:ignore WordPress.Security.NonceVerification.Recommended

		$args = array(
			'number'  => self::PER_PAGE,
			'paged'   => $paged,
			'orderby' => 'login',
			'order'   => 'ASC',
		);

		if ( '' !== $search ) {
			$args['search']         = '*' . $search . '*';
			$args['search_columns'] = array( 'user_login', 'user_email', 'display_name' );
		}

		$query    = new \WP_User_Query( $args );
		$users    = $query->get_results();
		$total    = (int) $query->get_total();
		$per_page = self::PER_PAGE;

		require SECONDSEAL_DIR . 'admin/views/users-list.php';
	}

	public function render_settings(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}

		require SECONDSEAL_DIR . 'admin/views/settings-page.php';
	}

	public function render_donate_page(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}

		require SECONDSEAL_DIR . 'admin/views/donate-page.php';
	}

	public function render_dev_page(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}

		require SECONDSEAL_DIR . 'admin/views/dev-page.php';
	}

	/**
	 * Own screen for one's own methods — a submenu of Profile, so the forms
	 * are not nested inside the profile update form.
	 */
	public function render_profile_page(): void {
		if ( ! is_user_logged_in() ) {
			return;
		}

		$target = wp_get_current_user();

		if ( ! $target instanceof \WP_User ) {
			return;
		}

		Manager::render_methods( $target, 'profile' );
	}
}
