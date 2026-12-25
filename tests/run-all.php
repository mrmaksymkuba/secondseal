<?php
/**
 * One-command verification: PHP lint, unit checks and (when WordPress is
 * present) the lab integration suite.
 *
 * Usage from the plugin directory:
 *   php tests/run-all.php
 *
 * In the Docker lab (after copying the plugin into wp-content/plugins):
 *   php /var/www/html/wp-content/plugins/secondseal/tests/run-all.php
 *
 * Set SECONDSEAL_WP_LOAD=/path/to/wp-load.php to point at a specific
 * WordPress install; when no wp-load.php is found the lab suite is skipped.
 * No external services or dependencies are used.
 *
 * @package SecondSeal
 */

declare( strict_types=1 );

if ( 'cli' !== PHP_SAPI ) {
	exit( 1 );
}

$root   = dirname( __DIR__ );
$failed = 0;

/**
 * @param string $file Absolute path.
 */
$lint = static function ( string $file ): bool {
	$cmd = escapeshellarg( PHP_BINARY ) . ' -l ' . escapeshellarg( $file ) . ' 2>&1';
	$out = array();
	$rc  = 0;
	exec( $cmd, $out, $rc );

	return 0 === $rc;
};

$php_files = array();
$iterator  = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $root, FilesystemIterator::SKIP_DOTS ) );

foreach ( $iterator as $file ) {
	if ( $file instanceof SplFileInfo && $file->isFile() && 'php' === strtolower( $file->getExtension() ) ) {
		$php_files[] = $file->getRealPath();
	}
}

sort( $php_files );
$lint_failed = array();

foreach ( $php_files as $file ) {
	if ( ! $lint( $file ) ) {
		$lint_failed[] = $file;
	}
}

echo sprintf( "Lint: %d/%d PHP files OK\n", count( $php_files ) - count( $lint_failed ), count( $php_files ) );

if ( array() !== $lint_failed ) {
	$failed += count( $lint_failed );
}

echo "\n== Unit ==\n";
passthru( escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $root . '/tests/unit.php' ), $unit_rc );

if ( 0 !== $unit_rc ) {
	++$failed;
}

$wp_load = getenv( 'SECONDSEAL_WP_LOAD' );
$wp_load = $wp_load ? (string) $wp_load : dirname( $root, 3 ) . '/wp-load.php';

if ( is_file( $wp_load ) ) {
	echo "\n== Lab (WordPress) ==\n";
	passthru( escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $root . '/tests/lab-tests.php' ), $lab_rc );

	if ( 0 !== $lab_rc ) {
		++$failed;
	}
} else {
	echo "\n== Lab skipped (no wp-load.php at {$wp_load}) ==\n";
}

echo "\n" . ( 0 === $failed ? 'ALL CHECKS PASSED' : 'CHECKS FAILED: ' . $failed ) . "\n";
exit( 0 === $failed ? 0 : 1 );
