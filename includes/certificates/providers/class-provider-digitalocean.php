<?php
/**
 * DigitalOcean DNS driver (api.digitalocean.com v2, personal access token).
 *
 * @package WP_SAM
 */

declare( strict_types=1 );

namespace WP_SAM\Certificates\Providers;

use WP_SAM\Certificates\Dns_Provider;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Publishes and removes ACME DNS-01 TXT records through DigitalOcean DNS.
 */
class Provider_DigitalOcean extends Dns_Provider {

	private const API = 'https://api.digitalocean.com/v2';

	/**
	 * Returns the display name of the DigitalOcean provider.
	 *
	 * @return string Provider name.
	 */
	public static function label(): string {
		return 'DigitalOcean';
	}

	/**
	 * Describes the credentials the DigitalOcean provider needs.
	 *
	 * @return array Field definitions keyed by field key.
	 */
	public static function fields(): array {
		return array(
			'api_token' => array(
				'label'       => __( 'Personal Access Token (write scope)', 'vcns-security-automation-manager' ),
				'placeholder' => 'dop_v1_...',
			),
		);
	}

	/**
	 * Adds the ACME challenge TXT record through the DigitalOcean API.
	 *
	 * @param string $fqdn  Full record name.
	 * @param string $value TXT value.
	 * @return void
	 */
	public function create_txt_record( string $fqdn, string $value ): void {
		$zone = $this->zone( $fqdn );

		$this->request(
			'POST',
			self::API . "/domains/{$zone}/records",
			$this->headers(),
			array(
				'type' => 'TXT',
				'name' => $this->relative_name( $fqdn, $zone ),
				'data' => $value,
				'ttl'  => 60,
			)
		);
	}

	/**
	 * Removes the ACME challenge TXT record through the DigitalOcean API.
	 *
	 * @param string $fqdn  Full record name.
	 * @param string $value TXT value.
	 * @return void
	 */
	public function delete_txt_record( string $fqdn, string $value ): void {
		$zone     = $this->zone( $fqdn );
		$relative = $this->relative_name( $fqdn, $zone );
		$list     = $this->request( 'GET', self::API . "/domains/{$zone}/records?type=TXT&per_page=200", $this->headers() );

		foreach ( (array) ( $list['body']['domain_records'] ?? array() ) as $record ) {
			if ( ( $record['name'] ?? '' ) === $relative && ( $record['data'] ?? '' ) === $value ) {
				$this->request( 'DELETE', self::API . "/domains/{$zone}/records/" . $record['id'], $this->headers() );
			}
		}
	}

	/**
	 * Finds the DigitalOcean zone that contains a record name.
	 *
	 * @param string $fqdn Full record name.
	 * @return string Zone name or id.
	 * @throws \RuntimeException When the operation fails.
	 */
	private function zone( string $fqdn ): string {
		foreach ( $this->zone_candidates( $fqdn ) as $candidate ) {
			try {
				$this->request( 'GET', self::API . '/domains/' . rawurlencode( $candidate ), $this->headers() );
				return $candidate;
			} catch ( \RuntimeException $e ) {
				continue; // 404 for this candidate; try the parent.
			}
		}

		throw new \RuntimeException( "DigitalOcean: no zone found for {$fqdn}." ); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- exception message, never echoed as HTML; only logged via Audit_Log/record_run().
	}

	/**
	 * Builds the DigitalOcean request headers, including authentication.
	 *
	 * @return array Header map.
	 */
	private function headers(): array {
		return array( 'Authorization' => 'Bearer ' . $this->credential( 'api_token' ) );
	}
}
