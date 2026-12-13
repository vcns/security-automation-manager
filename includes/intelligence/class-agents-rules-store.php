<?php
/**
 * Caches this site's own effective agents.txt Disallow rules (Phase 4C
 * extension, user-requested, alongside the existing robots.txt behaviour
 * signal). agents.txt is an emerging, not-yet-standardised convention some
 * AI-crawler operators support for scoping what an AI agent/crawler may
 * access, using the same `User-agent:` / `Disallow:` block syntax as the
 * Robots Exclusion Protocol -- see Robots_Rules_Store's own docblock for
 * why this fetches the site's own file over real HTTP rather than trying
 * to reimplement any generator logic.
 *
 * Only the generic `User-agent: *` block's Disallow directives are parsed,
 * the same deliberately-simple scope Robots_Rules_Store uses.
 *
 * @package WP_SAM
 */

declare( strict_types=1 );

namespace WP_SAM\Intelligence;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Fetches and caches the site's own agents.txt Disallow rules and checks request paths against them.
 */
final class Agents_Rules_Store {

	private const MAX_RULES = 200;

	/**
	 * HTTP GET function used to fetch agents.txt.
	 *
	 * Same_Host_Fetcher (wp_remote_get() that never follows a redirect off this site) by default; injectable so tests never make a real HTTP call.
	 *
	 * @var callable(string):(array|\WP_Error)
	 */
	private $http_get;

	/**
	 * Constructor.
	 *
	 * @param callable|null $http_get HTTP GET function, defaults to wp_remote_get().
	 */
	public function __construct( ?callable $http_get = null ) {
		$this->http_get = $http_get ?? static fn ( string $url ) => ( new Same_Host_Fetcher() )->get(
			$url,
			array(
				'timeout'    => 10,
				'sslverify'  => true,
				'user-agent' => 'WordPress/' . get_bloginfo( 'version' ) . '; VCNS-Security-Automation-Manager/' . WP_SAM_VERSION . '; ' . get_bloginfo( 'url' ),
			)
		);
	}

	/**
	 * Checks whether a path is disallowed by the cached agents.txt rules.
	 *
	 * @param string $path Request path.
	 * @return bool True when a rule disallows the path.
	 */
	public function is_disallowed( string $path ): bool {
		if ( '' === $path ) {
			return false;
		}
		foreach ( $this->rules() as $rule ) {
			if ( '' !== $rule && str_starts_with( $path, $rule ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Returns the cached Disallow rules.
	 *
	 * @return array<int, string>
	 */
	public function rules(): array {
		$stored = get_option( 'wp_sam_agents_disallow_rules', array() );
		return is_array( $stored ) ? $stored : array();
	}

	/**
	 * Returns when agents.txt was last refreshed successfully.
	 *
	 * @return string|null Time of the last refresh, or null when it has not been refreshed.
	 */
	public function last_refreshed_at(): ?string {
		$value = get_option( 'wp_sam_agents_rules_refreshed_at', '' );
		return '' !== $value ? (string) $value : null;
	}

	/**
	 * Returns the outcome of the last agents.txt fetch.
	 *
	 * @return string Status code, or an empty string when none has run.
	 */
	public function last_fetch_status(): string {
		return (string) get_option( 'wp_sam_agents_rules_last_fetch_status', '' );
	}

	/**
	 * Fetches this site's own /agents.txt and replaces the cached rule set
	 * on success, or clears it when the site has no such file (HTTP 404/
	 * 410 -- an answer, not a failure). Never touches cached rules on
	 * failure.
	 *
	 * @return array{status:string, count:int, message:string}
	 */
	public function refresh(): array {
		$response = ( $this->http_get )( home_url( '/agents.txt' ) );

		if ( is_wp_error( $response ) ) {
			return $this->record_failure(
				sprintf(
					/* translators: %s: error message returned by the HTTP request */
					__( 'Fetch failed: %s', 'vcns-security-automation-manager' ),
					$response->get_error_message()
				)
			);
		}

		$code = (int) wp_remote_retrieve_response_code( $response );
		if ( 404 === $code || 410 === $code ) {
			return $this->record_absent( $code );
		}
		if ( 200 !== $code ) {
			return $this->record_failure(
				sprintf(
					/* translators: %d: HTTP status code */
					__( 'Fetch returned HTTP %d.', 'vcns-security-automation-manager' ),
					$code
				)
			);
		}

		$rules = $this->parse( (string) wp_remote_retrieve_body( $response ) );

		update_option( 'wp_sam_agents_disallow_rules', $rules );
		update_option( 'wp_sam_agents_rules_refreshed_at', current_time( 'mysql', true ) );
		update_option( 'wp_sam_agents_rules_last_fetch_status', 'success' );

		return array(
			'status'  => 'refreshed',
			'count'   => count( $rules ),
			'message' => sprintf(
				/* translators: %d: number of records/rules/fields/nodes parsed */
				__( 'Refreshed %d disallow rule(s).', 'vcns-security-automation-manager' ),
				count( $rules )
			),
		);
	}

	/**
	 * Extracts the Disallow rules from the `User-agent: *` block of an agents.txt body.
	 *
	 * @param string $body Raw agents.txt contents.
	 * @return array<int, string>
	 */
	private function parse( string $body ): array {
		$lines = preg_split( '/\r\n|\r|\n/', $body );
		if ( false === $lines ) {
			return array();
		}

		$rules             = array();
		$in_wildcard_block = false;

		foreach ( $lines as $line ) {
			// Strips a trailing inline comment (e.g. "User-agent: * # note")
			// before parsing, not just a whole-line one -- without this, an
			// inline comment on a User-agent line silently defeats
			// $in_wildcard_block's exact-match against '*', and one on a
			// Disallow line becomes part of the stored rule, which then
			// never matches any real request path.
			$line = trim( (string) preg_replace( '/#.*$/', '', $line ) );
			if ( '' === $line ) {
				continue;
			}

			if ( 1 === preg_match( '/^user-agent:\s*(.+)$/i', $line, $matches ) ) {
				$in_wildcard_block = ( '*' === trim( $matches[1] ) );
				continue;
			}

			if ( $in_wildcard_block && 1 === preg_match( '/^disallow:\s*(.*)$/i', $line, $matches ) ) {
				$rule = trim( $matches[1] );
				if ( '' !== $rule && ! in_array( $rule, $rules, true ) ) {
					$rules[] = $rule;
					if ( count( $rules ) >= self::MAX_RULES ) {
						break;
					}
				}
			}
		}

		return $rules;
	}

	/**
	 * Clears the cached rules and records that the site has no agents.txt.
	 *
	 * @param int $code HTTP status returned (404 or 410).
	 * @return array{status:string, count:int, message:string}
	 */
	private function record_absent( int $code ): array {
		delete_option( 'wp_sam_agents_disallow_rules' );
		update_option( 'wp_sam_agents_rules_refreshed_at', current_time( 'mysql', true ) );
		update_option( 'wp_sam_agents_rules_last_fetch_status', 'absent' );

		return array(
			'status'  => 'absent',
			'count'   => 0,
			'message' => "No /agents.txt on this site (HTTP {$code}).",
		);
	}

	/**
	 * Records a failed fetch, leaving the cached rules in place.
	 *
	 * @param string $message Failure message.
	 * @return array{status:string, count:int, message:string}
	 */
	private function record_failure( string $message ): array {
		update_option( 'wp_sam_agents_rules_last_fetch_status', 'failed' );

		return array(
			'status'  => 'failed',
			'count'   => count( $this->rules() ),
			'message' => $message,
		);
	}
}
