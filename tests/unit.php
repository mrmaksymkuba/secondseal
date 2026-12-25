<?php
/**
 * Self-contained unit checks (no WordPress bootstrap, no dev dependencies).
 *
 * Run from the plugin directory:
 *   php tests/unit.php
 *
 * Covers the pure-PHP pieces: TOTP RFC 6238 vectors, Base32, and Crypto
 * round-trip/tamper. WordPress integration lives in tests/lab-tests.php.
 *
 * @package SecondSeal
 */

declare( strict_types=1 );

if ( 'cli' !== PHP_SAPI ) {
	exit( 1 );
}

define( 'ABSPATH', __DIR__ . '/' );

if ( ! function_exists( 'wp_salt' ) ) {
	function wp_salt( string $scheme = 'auth' ): string {
		return 'test-salt-' . $scheme;
	}
}

require_once dirname( __DIR__ ) . '/includes/class-totp.php';
require_once dirname( __DIR__ ) . '/includes/class-crypto.php';
require_once dirname( __DIR__ ) . '/includes/class-github-updater.php';

use SecondSeal\Crypto;
use SecondSeal\Github_Updater;
use SecondSeal\Totp;

$passed = 0;
$failed = 0;

$check = static function ( string $name, bool $condition, string $detail = '' ) use ( &$passed, &$failed ): void {
	if ( $condition ) {
		++$passed;
		echo "PASS  {$name}\n";

		return;
	}

	++$failed;
	echo "FAIL  {$name}" . ( '' !== $detail ? " ({$detail})" : '' ) . "\n";
};

// RFC 6238 Appendix B, SHA1, 20-byte ASCII secret, 6-digit truncation.
$secret = Totp::base32_encode( '12345678901234567890' );
$vectors = array(
	59          => '287082',
	1111111109  => '081804',
	1111111111  => '050471',
	1234567890  => '005924',
	2000000000  => '279037',
	20000000000 => '353130',
);

foreach ( $vectors as $time => $expected ) {
	$actual = Totp::code( $secret, (int) $time );
	$check( 'RFC 6238 vector t=' . $time, $expected === $actual, "expected {$expected}, got {$actual}" );
}

$raw = random_bytes( 20 );
$check( 'Base32 round-trip', $raw === Totp::base32_decode( Totp::base32_encode( $raw ) ) );
$check( 'Base32 rejects invalid characters safely', '' === Totp::base32_decode( '!!!!' ) );

$verify = Totp::verify( $secret, Totp::code( $secret, 1234567890 ), 1, 1234567890 );
$check( 'TOTP verify returns matching slice', false !== $verify && intdiv( 1234567890, 30 ) === $verify );

$cipher = Crypto::encrypt( 'JBSWY3DPEHPK3PXP', 'unit-test' );
$check( 'Crypto encrypt uses v2 AES-GCM payload', 0 === strpos( $cipher, 'v2:' ) );
$check( 'Crypto round-trip', 'JBSWY3DPEHPK3PXP' === Crypto::decrypt( $cipher, 'unit-test' ) );
$check( 'Crypto rejects wrong context (AAD)', '' === Crypto::decrypt( $cipher, 'other-context' ) );
$check( 'Crypto rejects plaintext fallback', '' === Crypto::decrypt( 'plain:' . base64_encode( 'JBSWY3DPEHPK3PXP' ), 'unit-test' ) ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode

$legacy_iv  = random_bytes( 12 );
$legacy_tag = '';
$legacy_key = hash( 'sha256', wp_salt( 'auth' ) . '|secondseal', true );
$legacy_raw = openssl_encrypt( 'LEGACY-SECRET', 'aes-256-gcm', $legacy_key, OPENSSL_RAW_DATA, $legacy_iv, $legacy_tag );
$legacy     = 'v1:' . base64_encode( $legacy_iv . $legacy_tag . $legacy_raw ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode
$check( 'Crypto legacy v1 stays readable for migration', 'LEGACY-SECRET' === Crypto::decrypt( $legacy, 'unit-test' ) );

$tampered = substr( $cipher, 0, -4 ) . 'AAAA';
$check( 'Crypto rejects tampered payload', '' === Crypto::decrypt( $tampered, 'unit-test' ) );
$check( 'Crypto rejects unknown format', '' === Crypto::decrypt( 'v2:abc', 'unit-test' ) );

// Without OpenSSL, encryption must fail closed (empty string, never plain:).
$no_openssl = sprintf(
	"<?php\ndefine('ABSPATH', __DIR__ . '/');\nfunction wp_salt( \$s = 'auth' ) { return 'test-salt-' . \$s; }\nrequire %s;\necho SecondSeal\\Crypto::encrypt( 'secret', 'unit' );\n",
	var_export( dirname( __DIR__ ) . '/includes/class-crypto.php', true )
);
$no_openssl_file = tempnam( sys_get_temp_dir(), 'ss-crypto-' );
file_put_contents( $no_openssl_file, $no_openssl );
$cmd = escapeshellarg( PHP_BINARY ) . ' -d disable_functions=openssl_encrypt,openssl_decrypt ' . escapeshellarg( $no_openssl_file );
$out = shell_exec( $cmd ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.system_calls_shell_exec
@unlink( $no_openssl_file ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
$check( 'Crypto fail-closed without OpenSSL (no plain fallback)', '' === trim( (string) $out ), 'got: ' . (string) $out );

// GitHub updater pure helpers: semver parsing, comparison, URL allowlist, asset pick.
$check( 'GitHub updater parses v-prefixed semver tag', '1.2.3' === Github_Updater::parse_version( 'v1.2.3' ) );
$check( 'GitHub updater parses bare semver tag', '0.1.5' === Github_Updater::parse_version( '0.1.5' ) );
$check( 'GitHub updater ignores non-semver tag Release', '' === Github_Updater::parse_version( 'Release' ) );
$check( 'GitHub updater ignores short/invalid semver tags', '' === Github_Updater::parse_version( 'v1.2' ) && '' === Github_Updater::parse_version( 'v1.2.3-beta' ) && '' === Github_Updater::parse_version( '1.2.3.4' ) );
$check( 'GitHub updater version comparison', Github_Updater::is_newer( '0.1.5', '0.1.4' ) && ! Github_Updater::is_newer( '0.1.5', '0.1.5' ) && ! Github_Updater::is_newer( '0.1.4', '0.1.5' ) && Github_Updater::is_newer( '0.1.10', '0.1.9' ) );
$check( 'GitHub updater reached-version check', Github_Updater::is_version_reached( '0.1.5', '0.1.5' ) && Github_Updater::is_version_reached( '0.1.5', '0.1.6' ) && ! Github_Updater::is_version_reached( '0.1.6', '0.1.5' ) && ! Github_Updater::is_version_reached( '0.1.6', '' ) );
$check( 'GitHub updater allows github.com and githubusercontent.com HTTPS', Github_Updater::is_allowed_download_url( 'https://github.com/mrmaksymkuba/secondseal/releases/download/v0.1.5/secondseal.zip' ) && Github_Updater::is_allowed_download_url( 'https://objects.githubusercontent.com/release/secondseal.zip' ) && Github_Updater::is_allowed_download_url( 'https://release-assets.githubusercontent.com/x/secondseal.zip' ) );
$check( 'GitHub updater rejects non-HTTPS and lookalike hosts', ! Github_Updater::is_allowed_download_url( 'http://github.com/a/secondseal.zip' ) && ! Github_Updater::is_allowed_download_url( 'https://evilgithub.com/a/secondseal.zip' ) && ! Github_Updater::is_allowed_download_url( 'https://github.com.evil.example/a.zip' ) && ! Github_Updater::is_allowed_download_url( 'https://github.com@evil.example/a.zip' ) && ! Github_Updater::is_allowed_download_url( 'https://github.com:444/a.zip' ) && ! Github_Updater::is_allowed_download_url( '' ) );
$select_release = array(
	'assets' => array(
		array( 'name' => 'notes.txt', 'browser_download_url' => 'https://github.com/a/b/releases/download/v1/notes.txt' ),
		array( 'name' => 'other.zip', 'browser_download_url' => 'https://github.com/a/b/releases/download/v1/other.zip' ),
		array( 'name' => 'secondseal.zip', 'browser_download_url' => 'https://github.com/a/b/releases/download/v1/secondseal.zip' ),
	),
);
$check( 'GitHub updater prefers secondseal.zip asset', 'https://github.com/a/b/releases/download/v1/secondseal.zip' === Github_Updater::select_package( $select_release ) );
$check( 'GitHub updater ignores unsafe asset hosts', '' === Github_Updater::select_package( array( 'assets' => array( array( 'name' => 'secondseal.zip', 'browser_download_url' => 'https://evil.example/secondseal.zip' ) ) ) ) );
$check( 'GitHub updater does not fall back to zipball', '' === Github_Updater::select_package( array( 'zipball_url' => 'https://api.github.com/repos/a/b/zipball/v1', 'assets' => array() ) ) );

echo "\n{$passed} passed, {$failed} failed\n";
exit( $failed > 0 ? 1 : 0 );
