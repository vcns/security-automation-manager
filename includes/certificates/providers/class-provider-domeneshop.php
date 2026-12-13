<?php
/**
 * Domeneshop driver (api.domeneshop.no v0, token + secret HTTP Basic).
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
 * DNS-01 challenge provider that manages TXT records through Domeneshop.
 */
class Provider_Domeneshop extends Dns_Provider {

	private const API = 'https://api.domeneshop.no/v0';

	/**
	 * Returns the display name of the Domeneshop provider.
	 *
	 * @return string Provider name.
	 */
	public static function label(): string {
		return 'Domeneshop';
	}

	/**
	 * Describes the credentials the Domeneshop provider needs.
	 *
	 * @return array Field definitions keyed by field key.
	 */
	public static function fields(): array {
		return array(
			'token'  => array(
				'label'  => __( 'API token', 'vcns-security-automation-manager' ),
				'secret' => false,
			),
			'secret' => array(
				'label' => __( 'API secret', 'vcns-security-automation-manager' ),
			),
		);
	}

	/**
	 * Adds the ACME challenge TXT record through the Domeneshop API.
	 *
	 * @param string $fqdn  Full record name.
	 * @param string $value TXT value.
	 * @return void
	 */
	public function create_txt_record( string $fqdn, string $value ): void {
		$zone = $this->zone( $fqdn );

		$this->request(
			'POST',
			self::API . "/domains/{$zone['id']}/dns",
			$this->headers(),
			array(
				'host' => $this->relative_name( $fqdn, $zone['name'] ),
				'type' => 'TXT',
				'data' => $value,
				'ttl'  => 300,
			)
		);
	}

	/**
	 * Removes the ACME challenge TXT record through the Domeneshop API.
	 *
	 * @param string $fqdn  Full record name.
	 * @param string $value TXT value.
	 * @return void
	 */
	public function delete_txt_record( string $fqdn, string $value ): void {
		$zone     = $this->zone( $fqdn );
		$relative = $this->relative_name( $fqdn, $zone['name'] );
		$list     = $this->request( 'GET', self::API . "/domains/{$zone['id']}/dns?type=TXT&host=" . rawurlencode( $relative ), $this->headers() );

		foreach ( (array) $list['body'] as $record ) {
			if ( is_array( $record ) && ( $record['data'] ?? '' ) === $value ) {
				$this->request( 'DELETE', self::API . "/domains/{$zone['id']}/dns/" . $record['id'], $this->headers() );
			}
		}
	}

	/**
	 * Finds the Domeneshop domain that holds the given record name.
	 *
	 * @param string $fqdn Fully qualified record name.
	 * @return array{id:int,name:string}
	 * @throws \RuntimeException When no matching domain is found in the account.
	 */
	private function zone( string $fqdn ): array {
		foreach ( $this->zone_candidates( $fqdn ) as $candidate ) {
			$list = $this->request( 'GET', self::API . '/domains?domain=' . rawurlencode( $candidate ), $this->headers() );
			foreach ( (array) $list['body'] as $domain ) {
				if ( is_array( $domain ) && ( $domain['domain'] ?? '' ) === $candidate ) {
					return array(
						'id'   => (int) $domain['id'],
						'name' => $candidate,
					);
				}
			}
		}

		throw new \RuntimeException( "Domeneshop: no domain found for {$fqdn}." ); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- exception message, never echoed as HTML; only logged via Audit_Log/record_run().
	}

	/**
	 * Builds the Domeneshop request headers, including authentication.
	 *
	 * @return array Header map.
	 */
	private function headers(): array {
		return array( 'Authorization' => $this->basic_auth( $this->credential( 'token' ), $this->credential( 'secret' ) ) );
	}
}
