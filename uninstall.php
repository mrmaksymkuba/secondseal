<?php
/**
 * Runs when the plugin is deleted from the Plugins screen.
 *
 * Removes settings, every transient/option owned by the plugin on the
 * current site and (on multisite) on all sites of the network, plus all
 * per-user meta network-wide.
 *
 * @package SecondSeal
 */

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

$secondseal_delete_site_data = static function (): void {
	global $wpdb;

	delete_option( 'twofactor_wp_settings' );
	delete_option( 'secondseal_github_update_attempt' );
	delete_option( 'secondseal_github_update_blocked' );

	$like_transient  = $wpdb->esc_like( '_transient_twofactor_wp_' ) . '%';
	$like_timeout    = $wpdb->esc_like( '_transient_timeout_twofactor_wp_' ) . '%';
	$like_transient2 = $wpdb->esc_like( '_transient_secondseal_' ) . '%';
	$like_timeout2   = $wpdb->esc_like( '_transient_timeout_secondseal_' ) . '%';

	// Fetch names first, then delete through the option API so persistent
	// object caches are invalidated as well as the database rows.
	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
	$names = $wpdb->get_col(
		$wpdb->prepare(
			"SELECT option_name FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s OR option_name LIKE %s OR option_name LIKE %s",
			$like_transient,
			$like_timeout,
			$like_transient2,
			$like_timeout2
		)
	);

	foreach ( (array) $names as $name ) {
		$name = (string) $name;

		if ( 0 === strpos( $name, '_transient_timeout_' ) ) {
			delete_option( $name );
			continue;
		}

		if ( 0 === strpos( $name, '_transient_' ) ) {
			delete_transient( substr( $name, strlen( '_transient_' ) ) );
			continue;
		}

		delete_option( $name );
	}
};

if ( function_exists( 'is_multisite' ) && is_multisite() && function_exists( 'get_sites' ) ) {
	$secondseal_site_ids = get_sites(
		array(
			'fields' => 'ids',
			'number' => 0,
		)
	);

	foreach ( (array) $secondseal_site_ids as $secondseal_site_id ) {
		switch_to_blog( (int) $secondseal_site_id );
		$secondseal_delete_site_data();
		restore_current_blog();
	}
} else {
	$secondseal_delete_site_data();
}

$twofactor_wp_meta = array(
	'_twofactor_wp_methods',
	'_twofactor_wp_secret',
	'_twofactor_wp_static_hash',
	'_twofactor_wp_backup_codes',
	'_twofactor_wp_last_slice',
	'_twofactor_wp_pending_secret',
	'_twofactor_wp_trust_epoch',
	'_twofactor_wp_enabled',
	'_twofactor_wp_donate_hidden',
);

foreach ( $twofactor_wp_meta as $twofactor_wp_key ) {
	delete_metadata( 'user', 0, $twofactor_wp_key, '', true );
}
