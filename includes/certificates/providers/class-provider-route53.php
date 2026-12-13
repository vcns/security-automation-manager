<?php
/**
 * AWS Route 53 driver (SigV4-signed XML API, 2013-04-01).
 *
 * Recommend an IAM user/role limited to route53:ChangeResourceRecordSets,
 * route53:ListHostedZonesByName, and route53:GetChange.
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
 * Publishes and removes ACME DNS-01 TXT records through AWS Route 53.
 */
class Provider_Route53 extends Dns_Provider {

	private const HOST    = 'route53.amazonaws.com';
	private const SERVICE = 'route53';
	private const REGION  = 'us-east-1'; // Route 53 is a global service signed against us-east-1.

	/**
	 * Returns the display name of the AWS Route 53 provider.
	 *
	 * @return string Provider name.
	 */
	public static function label(): string {
		return 'AWS Route 53';
	}

	/**
	 * Describes the credentials the AWS Route 53 provider needs.
	 *
	 * @return array Field definitions keyed by field key.
	 */
	public static function fields(): array {
		return array(
			'access_key_id'     => array(
				'label'  => __( 'Access Key ID', 'vcns-security-automation-manager' ),
				'secret' => false,
			),
			'secret_access_key' => array(
				'label' => __( 'Secret Access Key', 'vcns-security-automation-manager' ),
			),
		);
	}

	/**
	 * Adds the ACME challenge TXT record through the AWS Route 53 API.
	 *
	 * @param string $fqdn  Full record name.
	 * @param string $value TXT value.
	 * @return void
	 */
	public function create_txt_record( string $fqdn, string $value ): void {
		$this->change( $fqdn, $value, 'UPSERT' );
	}

	/**
	 * Removes the ACME challenge TXT record through the AWS Route 53 API.
	 *
	 * @param string $fqdn  Full record name.
	 * @param string $value TXT value.
	 * @return void
	 */
	public function delete_txt_record( string $fqdn, string $value ): void {
		$this->change( $fqdn, $value, 'DELETE' );
	}

	/**
	 * Submits a Route 53 change to the zone that holds a record name.
	 *
	 * @param string $fqdn   Full record name.
	 * @param string $value  TXT value.
	 * @param string $action Change action, UPSERT or DELETE.
	 * @return void
	 */
	private function change( string $fqdn, string $value, string $action ): void {
		$zone_id = $this->zone_id( $fqdn );

		$xml = '<?xml version="1.0" encoding="UTF-8"?>'
			. '<ChangeResourceRecordSetsRequest xmlns="https://route53.amazonaws.com/doc/2013-04-01/"><ChangeBatch><Changes><Change>'
			. '<Action>' . $action . '</Action>'
			. '<ResourceRecordSet>'
			. '<Name>' . esc_html( $fqdn ) . '.</Name>'
			. '<Type>TXT</Type><TTL>60</TTL>'
			. '<ResourceRecords><ResourceRecord><Value>&quot;' . esc_html( $value ) . '&quot;</Value></ResourceRecord></ResourceRecords>'
			. '</ResourceRecordSet>'
			. '</Change></Changes></ChangeBatch></ChangeResourceRecordSetsRequest>';

		$this->signed_request( 'POST', "/2013-04-01/hostedzone/{$zone_id}/rrset/", '', $xml );
	}

	/**
	 * Finds the Route 53 hosted zone id that contains a record name.
	 *
	 * @param string $fqdn Full record name.
	 * @return string Hosted zone id.
	 * @throws \RuntimeException When the operation fails.
	 */
	private function zone_id( string $fqdn ): string {
		foreach ( $this->zone_candidates( $fqdn ) as $candidate ) {
			$body = $this->signed_request( 'GET', '/2013-04-01/hostedzonesbyname', 'dnsname=' . rawurlencode( $candidate . '.' ) . '&maxitems=1' );
			if ( preg_match( '#<Name>' . preg_quote( $candidate, '#' ) . '\.</Name>.*?<Id>/hostedzone/([A-Z0-9]+)</Id>#s', $body, $m )
				|| preg_match( '#<Id>/hostedzone/([A-Z0-9]+)</Id>.*?<Name>' . preg_quote( $candidate, '#' ) . '\.</Name>#s', $body, $m ) ) {
				return $m[1];
			}
		}

		throw new \RuntimeException( "Route 53: no hosted zone found for {$fqdn}." ); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- exception message, never echoed as HTML; only logged via Audit_Log/record_run().
	}

	/**
	 * Minimal AWS Signature Version 4 over the Route 53 REST API.
	 *
	 * @param string $method HTTP method.
	 * @param string $path   Request path, starting with the API version.
	 * @param string $query  Query string without the leading '?', or ''.
	 * @param string $body   Request body, or '' for none.
	 * @return string Response body.
	 */
	private function signed_request( string $method, string $path, string $query, string $body = '' ): string {
		$now        = gmdate( 'Ymd\THis\Z' );
		$date       = substr( $now, 0, 8 );
		$body_hash  = hash( 'sha256', $body );
		$headers    = array(
			'host'                 => self::HOST,
			'x-amz-content-sha256' => $body_hash,
			'x-amz-date'           => $now,
		);
		$signed_set = implode( ';', array_keys( $headers ) );

		$canonical = implode(
			"\n",
			array(
				$method,
				$path,
				$query,
				implode( "\n", array_map( static fn( $k, $v ) => "{$k}:{$v}", array_keys( $headers ), $headers ) ) . "\n",
				$signed_set,
				$body_hash,
			)
		);

		$scope          = "{$date}/" . self::REGION . '/' . self::SERVICE . '/aws4_request';
		$string_to_sign = "AWS4-HMAC-SHA256\n{$now}\n{$scope}\n" . hash( 'sha256', $canonical );

		$k_date    = hash_hmac( 'sha256', $date, 'AWS4' . $this->credential( 'secret_access_key' ), true );
		$k_region  = hash_hmac( 'sha256', self::REGION, $k_date, true );
		$k_service = hash_hmac( 'sha256', self::SERVICE, $k_region, true );
		$k_signing = hash_hmac( 'sha256', 'aws4_request', $k_service, true );
		$signature = hash_hmac( 'sha256', $string_to_sign, $k_signing );

		$authorization = 'AWS4-HMAC-SHA256 Credential=' . $this->credential( 'access_key_id' ) . "/{$scope}, SignedHeaders={$signed_set}, Signature={$signature}";

		return $this->request_raw(
			$method,
			'https://' . self::HOST . $path . ( '' !== $query ? "?{$query}" : '' ),
			array(
				'X-Amz-Content-Sha256' => $body_hash,
				'X-Amz-Date'           => $now,
				'Authorization'        => $authorization,
				'Content-Type'         => 'text/xml',
			),
			'' !== $body ? $body : null
		);
	}
}
