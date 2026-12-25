<?php
/**
 * Secret encryption at rest.
 *
 * TOTP secrets are as sensitive as passwords: a stolen database should not
 * hand an attacker working 2FA codes. AES-256-GCM with a key derived from
 * the site salt, authenticated with the owning user/purpose (AAD) and
 * versioned so upgrades can be detected. Encryption is fail-closed: when
 * OpenSSL is missing or encryption fails, nothing is written in plain text.
 *
 * @package SecondSeal
 */

declare( strict_types=1 );

namespace SecondSeal;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Crypto {

	private const CIPHER  = 'aes-256-gcm';
	private const IV_LEN  = 12;
	private const TAG_LEN = 16;

	/**
	 * Encrypts a secret. Returns '' on any failure (callers must not store
	 * plaintext); an optional context binds the ciphertext to a user/purpose.
	 */
	public static function encrypt( string $plain, string $context = 'default' ): string {
		if ( '' === $plain ) {
			return '';
		}

		if ( ! function_exists( 'openssl_encrypt' ) || ! function_exists( 'openssl_decrypt' ) ) {
			return '';
		}

		$iv  = random_bytes( self::IV_LEN );
		$tag = '';

		try {
			$raw = openssl_encrypt( $plain, self::CIPHER, self::key( $context ), OPENSSL_RAW_DATA, $iv, $tag, self::aad( $context ), self::TAG_LEN );
		} catch ( \Throwable $e ) {
			return '';
		}

		if ( false === $raw || self::TAG_LEN !== strlen( $tag ) ) {
			return '';
		}

		return 'v2:' . base64_encode( $iv . $tag . $raw ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode
	}

	/**
	 * Decrypts a stored secret. Accepts current v2 (bound to context) and
	 * read-only legacy v1 (migrated by User::get_secret()). Never accepts a
	 * plaintext/`plain:` value. Returns '' for anything invalid.
	 */
	public static function decrypt( string $stored, string $context = 'default' ): string {
		if ( '' === $stored || ! function_exists( 'openssl_decrypt' ) ) {
			return '';
		}

		if ( 0 === strpos( $stored, 'v2:' ) ) {
			$payload = base64_decode( substr( $stored, 3 ), true ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode

			if ( false === $payload || strlen( $payload ) <= self::IV_LEN + self::TAG_LEN ) {
				return '';
			}

			$iv   = substr( $payload, 0, self::IV_LEN );
			$tag  = substr( $payload, self::IV_LEN, self::TAG_LEN );
			$raw  = substr( $payload, self::IV_LEN + self::TAG_LEN );

			try {
				$plain = openssl_decrypt( $raw, self::CIPHER, self::key( $context ), OPENSSL_RAW_DATA, $iv, $tag, self::aad( $context ) );
			} catch ( \Throwable $e ) {
				return '';
			}

			return false === $plain ? '' : $plain;
		}

		// Legacy v1 ciphertext has no AAD/user binding. It is read only so
		// existing installs can migrate to v2 on first successful read.
		if ( 0 === strpos( $stored, 'v1:' ) ) {
			$payload = base64_decode( substr( $stored, 3 ), true ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode

			if ( false === $payload || strlen( $payload ) <= self::IV_LEN + self::TAG_LEN ) {
				return '';
			}

			$iv   = substr( $payload, 0, self::IV_LEN );
			$tag  = substr( $payload, self::IV_LEN, self::TAG_LEN );
			$raw  = substr( $payload, self::IV_LEN + self::TAG_LEN );

			try {
				$plain = openssl_decrypt( $raw, self::CIPHER, self::legacy_key(), OPENSSL_RAW_DATA, $iv, $tag );
			} catch ( \Throwable $e ) {
				return '';
			}

			return false === $plain ? '' : $plain;
		}

		return '';
	}

	private static function aad( string $context ): string {
		return 'secondseal:v2|' . $context;
	}

	private static function key( string $context ): string {
		$master = defined( 'SECONDSEAL_KEY' ) && is_string( SECONDSEAL_KEY ) && '' !== SECONDSEAL_KEY
			? SECONDSEAL_KEY
			: wp_salt( 'auth' );

		return hash_hkdf( 'sha256', $master, 32, 'secondseal:v2|' . $context, wp_salt( 'auth' ) . '|secondseal-kdf' );
	}

	private static function legacy_key(): string {
		return hash( 'sha256', wp_salt( 'auth' ) . '|secondseal', true );
	}
}
