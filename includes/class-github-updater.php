<?php
/**
 * Optional GitHub Releases updater.
 *
 * Disabled by default so WordPress.org installs keep using the directory
 * update flow. Enable it for GitHub-distributed installs with the
 * `SECONDSEAL_GITHUB_UPDATES` constant or the
 * `secondseal_github_updates_enabled` filter.
 *
 * @package SecondSeal
 */

declare( strict_types=1 );

namespace SecondSeal;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Github_Updater {

	public const CACHE_TTL       = 43200; // 12 hours.
	public const ERROR_CACHE_TTL = 900;   // 15 minutes.
	public const TIMEOUT         = 8;
	public const OPTION_ATTEMPT  = 'secondseal_github_update_attempt';
	public const OPTION_BLOCKED  = 'secondseal_github_update_blocked';
	public const PLUGIN_SLUG     = 'secondseal';
	public const PLUGIN_NAME     = 'SecondSeal – Two-Factor Authentication';

	/**
	 * Registers the update filters and cache invalidation hooks.
	 */
	public static function hooks(): void {
		add_filter( 'pre_set_site_transient_update_plugins', array( self::class, 'filter_update_plugins' ), 20 );
		add_filter( 'plugins_api', array( self::class, 'filter_plugins_api' ), 20, 3 );
		add_action( 'upgrader_process_complete', array( self::class, 'on_upgrade_complete' ), 10, 2 );
	}

	/**
	 * GitHub updates are opt-in. Default is off for the WordPress.org build.
	 */
	public static function is_enabled(): bool {
		$enabled = defined( 'SECONDSEAL_GITHUB_UPDATES' ) && (bool) SECONDSEAL_GITHUB_UPDATES;

		/**
		 * Filters whether GitHub Releases updates are enabled.
		 *
		 * @param bool $enabled Whether updates from GitHub Releases are enabled.
		 */
		return (bool) apply_filters( 'secondseal_github_updates_enabled', $enabled );
	}

	/**
	 * Repository queried for releases.
	 *
	 * @return array{owner:string,repo:string}
	 */
	public static function repository(): array {
		$default  = array(
			'owner' => 'mrmaksymkuba',
			'repo'  => 'secondseal',
		);
		$filtered = apply_filters( 'secondseal_github_repository', $default );

		if ( is_string( $filtered ) && false !== strpos( $filtered, '/' ) ) {
			$parts    = explode( '/', $filtered, 2 );
			$filtered = array(
				'owner' => $parts[0],
				'repo'  => $parts[1],
			);
		}

		$owner = is_array( $filtered ) && isset( $filtered['owner'] ) ? (string) $filtered['owner'] : $default['owner'];
		$repo  = is_array( $filtered ) && isset( $filtered['repo'] ) ? (string) $filtered['repo'] : $default['repo'];

		if ( 1 !== preg_match( '/^[A-Za-z0-9_.-]+$/', $owner ) ) {
			$owner = $default['owner'];
		}

		if ( 1 !== preg_match( '/^[A-Za-z0-9_.-]+$/', $repo ) ) {
			$repo = $default['repo'];
		}

		return array(
			'owner' => $owner,
			'repo'  => $repo,
		);
	}

	/**
	 * Plugin basename as WordPress stores it, e.g. secondseal/secondseal.php.
	 */
	public static function plugin_basename(): string {
		if ( defined( 'SECONDSEAL_FILE' ) && function_exists( 'plugin_basename' ) ) {
			return plugin_basename( SECONDSEAL_FILE );
		}

		return 'secondseal/secondseal.php';
	}

	/**
	 * Transient key for the cached release response.
	 */
	public static function cache_key(): string {
		$repo    = self::repository();
		$version = defined( 'SECONDSEAL_VERSION' ) ? (string) SECONDSEAL_VERSION : '0';

		return 'secondseal_github_release_' . md5( $repo['owner'] . '/' . $repo['repo'] . '|' . $version );
	}

	/**
	 * Deletes the cached release response.
	 */
	public static function clear_cache(): void {
		delete_site_transient( self::cache_key() );
	}

	/**
	 * Parses a v?X.Y.Z tag. Returns an empty string for non-semver tags.
	 */
	public static function parse_version( string $tag ): string {
		$tag = trim( $tag );

		if ( 1 === preg_match( '/^v?(\d+\.\d+\.\d+)$/', $tag, $matches ) ) {
			return $matches[1];
		}

		return '';
	}

	/**
	 * Whether the remote version is newer than the installed one.
	 */
	public static function is_newer( string $remote, string $current ): bool {
		if ( '' === $remote || '' === $current ) {
			return false;
		}

		return version_compare( $remote, $current, '>' );
	}

	/**
	 * Whether an installed version reached the update target.
	 */
	public static function is_version_reached( string $target, string $installed ): bool {
		if ( '' === $target || '' === $installed ) {
			return false;
		}

		return version_compare( $installed, $target, '>=' );
	}

	/**
	 * Release asset downloads must be HTTPS on GitHub-controlled hosts.
	 */
	public static function is_allowed_download_url( string $url ): bool {
		$parts = parse_url( $url ); // phpcs:ignore WordPress.WP.AlternativeFunctions.parse_url_parse_url

		if ( ! is_array( $parts ) || empty( $parts['scheme'] ) || empty( $parts['host'] ) ) {
			return false;
		}

		if ( 'https' !== strtolower( (string) $parts['scheme'] ) ) {
			return false;
		}

		if ( isset( $parts['user'] ) || isset( $parts['pass'] ) ) {
			return false;
		}

		if ( isset( $parts['port'] ) && 443 !== (int) $parts['port'] ) {
			return false;
		}

		$host = strtolower( (string) $parts['host'] );
		$ok   = false;

		foreach ( array( 'github.com', 'githubusercontent.com' ) as $domain ) {
			if ( $host === $domain || substr( $host, -strlen( '.' . $domain ) ) === '.' . $domain ) {
				$ok = true;
				break;
			}
		}

		if ( ! $ok ) {
			return false;
		}

		return ! empty( $parts['path'] ) && '/' !== $parts['path'];
	}

	/**
	 * Picks a release .zip asset, preferring secondseal.zip.
	 * No zipball fallback: a zipball unpacks to secondseal-<tag>/.
	 */
	public static function select_package( array $release ): string {
		$assets   = isset( $release['assets'] ) && is_array( $release['assets'] ) ? $release['assets'] : array();
		$best_url = '';
		$best     = 3;

		foreach ( $assets as $asset ) {
			if ( ! is_array( $asset ) ) {
				continue;
			}

			$name = isset( $asset['name'] ) && is_string( $asset['name'] ) ? trim( $asset['name'] ) : '';
			$url  = isset( $asset['browser_download_url'] ) && is_string( $asset['browser_download_url'] ) ? trim( $asset['browser_download_url'] ) : '';

			if ( '' === $name || '' === $url ) {
				continue;
			}

			if ( 'zip' !== strtolower( (string) pathinfo( $name, PATHINFO_EXTENSION ) ) ) {
				continue;
			}

			if ( ! self::is_allowed_download_url( $url ) ) {
				continue;
			}

			$lower = strtolower( $name );
			$rank  = 2;

			if ( 'secondseal.zip' === $lower ) {
				$rank = 0;
			} elseif ( 0 === strpos( $lower, 'secondseal-' ) || 0 === strpos( $lower, 'secondseal_' ) || 0 === strpos( $lower, 'secondseal.' ) ) {
				$rank = 1;
			}

			if ( $rank < $best ) {
				$best     = $rank;
				$best_url = $url;
			}
		}

		return $best_url;
	}

	/**
	 * Fetches the latest release from GitHub, cached in a site transient.
	 *
	 * @return array|null Normalized release or null on failure.
	 */
	public static function get_release(): ?array {
		$key    = self::cache_key();
		$cached = get_site_transient( $key );

		if ( is_array( $cached ) ) {
			if ( ! empty( $cached['ok'] ) && isset( $cached['release'] ) && is_array( $cached['release'] ) ) {
				return $cached['release'];
			}

			return null;
		}

		$repo = self::repository();
		$url  = sprintf(
			'https://api.github.com/repos/%s/%s/releases/latest',
			rawurlencode( $repo['owner'] ),
			rawurlencode( $repo['repo'] )
		);
		$args = array(
			'timeout'     => self::TIMEOUT,
			'redirection' => 2,
			'headers'     => array(
				'Accept'     => 'application/vnd.github+json',
				'User-Agent' => 'SecondSeal/' . ( defined( 'SECONDSEAL_VERSION' ) ? (string) SECONDSEAL_VERSION : '0' ) . '; +https://github.com/' . $repo['owner'] . '/' . $repo['repo'],
			),
		);

		$response = wp_remote_get( $url, $args );

		$ok_ttl    = max( 60, (int) apply_filters( 'secondseal_github_updates_cache_ttl', self::CACHE_TTL ) );
		$error_ttl = max( 60, (int) apply_filters( 'secondseal_github_updates_error_cache_ttl', self::ERROR_CACHE_TTL ) );

		if ( is_wp_error( $response ) ) {
			set_site_transient( $key, array( 'ok' => false ), $error_ttl );

			return null;
		}

		$code = (int) wp_remote_retrieve_response_code( $response );

		if ( 200 !== $code ) {
			set_site_transient(
				$key,
				array(
					'ok'     => false,
					'status' => $code,
				),
				$error_ttl
			);

			return null;
		}

		$body = (string) wp_remote_retrieve_body( $response );
		$data = json_decode( $body, true );

		if ( ! is_array( $data ) ) {
			set_site_transient( $key, array( 'ok' => false ), $error_ttl );

			return null;
		}

		$release = self::normalize_release( $data );

		if ( null === $release ) {
			set_site_transient( $key, array( 'ok' => false ), $error_ttl );

			return null;
		}

		set_site_transient(
			$key,
			array(
				'ok'      => true,
				'release' => $release,
			),
			$ok_ttl
		);

		return $release;
	}

	/**
	 * Keeps only the release fields the updater needs.
	 *
	 * @param array $data GitHub release payload.
	 * @return array|null
	 */
	private static function normalize_release( array $data ): ?array {
		$tag = isset( $data['tag_name'] ) && is_string( $data['tag_name'] ) ? trim( $data['tag_name'] ) : '';

		if ( '' === $tag ) {
			return null;
		}

		$assets = array();

		if ( isset( $data['assets'] ) && is_array( $data['assets'] ) ) {
			foreach ( $data['assets'] as $asset ) {
				if ( ! is_array( $asset ) ) {
					continue;
				}

				$name = isset( $asset['name'] ) && is_string( $asset['name'] ) ? trim( $asset['name'] ) : '';
				$url  = isset( $asset['browser_download_url'] ) && is_string( $asset['browser_download_url'] ) ? trim( $asset['browser_download_url'] ) : '';

				if ( '' !== $name && '' !== $url ) {
					$assets[] = array(
						'name'                 => $name,
						'browser_download_url' => $url,
					);
				}
			}
		}

		$html_url = isset( $data['html_url'] ) && is_string( $data['html_url'] ) && self::is_allowed_download_url( $data['html_url'] )
			? trim( $data['html_url'] )
			: '';

		return array(
			'tag_name'     => $tag,
			'html_url'     => $html_url,
			'body'         => isset( $data['body'] ) && is_string( $data['body'] ) ? $data['body'] : '',
			'published_at' => isset( $data['published_at'] ) && is_string( $data['published_at'] ) ? $data['published_at'] : '',
			'assets'       => $assets,
		);
	}

	/**
	 * Whether a target version was suppressed after a failed update attempt.
	 */
	private static function is_blocked( string $version ): bool {
		$blocked = get_option( self::OPTION_BLOCKED, array() );

		if ( is_array( $blocked ) && isset( $blocked['version'] ) ) {
			return (string) $blocked['version'] === $version;
		}

		return is_string( $blocked ) && $blocked === $version;
	}

	/**
	 * Builds the WordPress update response entry for the plugin.
	 *
	 * @return array|null
	 */
	public static function get_update_offer(): ?array {
		$release = self::get_release();

		if ( null === $release ) {
			return null;
		}

		$remote  = self::parse_version( isset( $release['tag_name'] ) ? (string) $release['tag_name'] : '' );
		$current = defined( 'SECONDSEAL_VERSION' ) ? (string) SECONDSEAL_VERSION : '';

		if ( '' === $remote || '' === $current || ! self::is_newer( $remote, $current ) ) {
			return null;
		}

		if ( self::is_blocked( $remote ) ) {
			return null;
		}

		$package = self::select_package( $release );

		if ( '' === $package ) {
			return null;
		}

		$attempt = get_option( self::OPTION_ATTEMPT, array() );

		if ( ! is_array( $attempt ) || ( $attempt['to'] ?? '' ) !== $remote || ( $attempt['from'] ?? '' ) !== $current ) {
			update_option(
				self::OPTION_ATTEMPT,
				array(
					'from' => $current,
					'to'   => $remote,
					'time' => time(),
				),
				false
			);
		}

		$repo     = self::repository();
		$repo_url = 'https://github.com/' . $repo['owner'] . '/' . $repo['repo'];
		$url      = '' !== (string) ( $release['html_url'] ?? '' ) ? (string) $release['html_url'] : $repo_url;

		return array(
			'id'            => $repo_url,
			'slug'          => self::PLUGIN_SLUG,
			'plugin'        => self::plugin_basename(),
			'new_version'   => $remote,
			'url'           => $url,
			'package'       => $package,
			'requires_php'  => '7.4',
			'icons'         => array(),
			'banners'       => array(),
			'banners_rtl'   => array(),
		);
	}

	/**
	 * Adds the GitHub update to the update_plugins transient.
	 *
	 * @param mixed $transient Update transient value.
	 * @return mixed
	 */
	public static function filter_update_plugins( $transient ) {
		if ( ! self::is_enabled() || ! is_object( $transient ) ) {
			return $transient;
		}

		$offer = self::get_update_offer();

		if ( null === $offer ) {
			return $transient;
		}

		$plugin_file = self::plugin_basename();

		if ( ! isset( $transient->response ) || ! is_array( $transient->response ) ) {
			$transient->response = array();
		}

		// Do not downgrade an update already offered by WordPress.org.
		$existing = $transient->response[ $plugin_file ] ?? null;

		if ( is_object( $existing ) && ! empty( $existing->new_version ) && version_compare( (string) $existing->new_version, $offer['new_version'], '>' ) ) {
			return $transient;
		}

		$transient->response[ $plugin_file ] = (object) $offer;

		if ( isset( $transient->no_update ) && is_array( $transient->no_update ) ) {
			unset( $transient->no_update[ $plugin_file ] );
		}

		return $transient;
	}

	/**
	 * Provides details (version, changelog, link) for the plugin details modal.
	 *
	 * @param mixed  $result Existing result.
	 * @param string $action API action.
	 * @param object $args   API arguments.
	 * @return mixed
	 */
	public static function filter_plugins_api( $result, $action, $args ) {
		if ( ! self::is_enabled() || 'plugin_information' !== $action || ! is_object( $args ) ) {
			return $result;
		}

		if ( self::PLUGIN_SLUG !== (string) ( $args->slug ?? '' ) ) {
			return $result;
		}

		$release = self::get_release();

		if ( null === $release ) {
			return $result;
		}

		$version = self::parse_version( isset( $release['tag_name'] ) ? (string) $release['tag_name'] : '' );
		$current = defined( 'SECONDSEAL_VERSION' ) ? (string) SECONDSEAL_VERSION : '';

		if ( '' === $version || ( '' !== $current && version_compare( $version, $current, '<' ) ) ) {
			return $result;
		}

		$package = self::select_package( $release );

		if ( '' === $package ) {
			return $result;
		}

		$repo     = self::repository();
		$repo_url = 'https://github.com/' . $repo['owner'] . '/' . $repo['repo'];
		$homepage = '' !== (string) ( $release['html_url'] ?? '' ) ? (string) $release['html_url'] : $repo_url;
		$body     = isset( $release['body'] ) ? trim( (string) $release['body'] ) : '';
		$changelog = '' !== $body
			? wp_kses_post( wpautop( $body ) )
			: '<p>' . esc_html__( 'See the GitHub release page for details.', 'secondseal' ) . '</p>';
		$changelog .= '<p><a href="' . esc_url( $homepage ) . '">' . esc_html__( 'View release on GitHub', 'secondseal' ) . '</a></p>';

		$info                 = new \stdClass();
		$info->name           = self::PLUGIN_NAME;
		$info->slug           = self::PLUGIN_SLUG;
		$info->version        = $version;
		$info->author         = 'Maksym Kuba';
		$info->homepage       = $homepage;
		$info->download_link  = $package;
		$info->requires       = '6.5';
		$info->tested         = '7.2';
		$info->requires_php   = '7.4';
		$info->last_updated   = isset( $release['published_at'] ) ? (string) $release['published_at'] : '';
		$info->sections       = array(
			'description' => '<p>' . esc_html__( 'Two-factor authentication for WordPress: authenticator app, email code and static password, with backup codes.', 'secondseal' ) . '</p>',
			'changelog'   => $changelog,
		);
		$info->banners        = array();
		$info->icons          = array();

		return $info;
	}

	/**
	 * Clears the cache after an update and suppresses offers that keep
	 * returning the same version after an install did not change the file.
	 *
	 * @param mixed $upgrader  Upgrader instance.
	 * @param array $hook_extra Hook context.
	 */
	public static function on_upgrade_complete( $upgrader, $hook_extra ): void {
		if ( ! is_array( $hook_extra ) ) {
			return;
		}

		if ( isset( $hook_extra['type'] ) && 'plugin' !== $hook_extra['type'] ) {
			return;
		}

		if ( isset( $hook_extra['action'] ) && 'update' !== $hook_extra['action'] ) {
			return;
		}

		$ours    = self::plugin_basename();
		$plugin  = isset( $hook_extra['plugin'] ) && is_string( $hook_extra['plugin'] ) ? $hook_extra['plugin'] : '';
		$plugins = isset( $hook_extra['plugins'] ) && is_array( $hook_extra['plugins'] ) ? $hook_extra['plugins'] : array();

		if ( $plugin !== $ours && ! in_array( $ours, $plugins, true ) ) {
			return;
		}

		self::clear_cache();
		$attempt = get_option( self::OPTION_ATTEMPT, array() );

		if ( ! is_array( $attempt ) || empty( $attempt['to'] ) ) {
			return;
		}

		$target    = (string) $attempt['to'];
		$installed = self::read_installed_version();

		if ( self::is_version_reached( $target, $installed ) ) {
			delete_option( self::OPTION_ATTEMPT );
			delete_option( self::OPTION_BLOCKED );

			return;
		}

		update_option(
			self::OPTION_BLOCKED,
			array(
				'version' => $target,
				'from'    => (string) ( $attempt['from'] ?? $installed ),
				'time'    => time(),
			),
			false
		);
		delete_option( self::OPTION_ATTEMPT );
		delete_site_transient( 'update_plugins' );

		self::log(
			sprintf(
				'update to %s did not change the installed version (%s); suppressing repeat offer until a newer release',
				$target,
				'' !== $installed ? $installed : 'unknown'
			)
		);
	}

	/**
	 * Reads the Version header currently on disk.
	 */
	private static function read_installed_version(): string {
		if ( ! defined( 'SECONDSEAL_FILE' ) ) {
			return '';
		}

		if ( function_exists( 'get_file_data' ) ) {
			$data = get_file_data( SECONDSEAL_FILE, array( 'Version' => 'Version' ) );

			if ( isset( $data['Version'] ) && is_string( $data['Version'] ) && '' !== trim( $data['Version'] ) ) {
				return trim( $data['Version'] );
			}
		}

		$contents = @file_get_contents( SECONDSEAL_FILE ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents, WordPress.PHP.NoSilencedErrors.Discouraged

		if ( is_string( $contents ) && preg_match( '/^\s*\*?\s*Version:\s*([0-9]+\.[0-9]+\.[0-9]+)/mi', $contents, $matches ) ) {
			return $matches[1];
		}

		return '';
	}

	/**
	 * Logs an updater problem without secrets.
	 */
	private static function log( string $message ): void {
		// phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log
		error_log( 'SecondSeal GitHub updater: ' . $message );

		/** Fires when the GitHub updater logs a problem. */
		do_action( 'secondseal_github_updater_log', $message );
	}
}
