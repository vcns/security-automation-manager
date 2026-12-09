<?php
/**
 * Caches this site's own effective robots.txt Disallow rules (Phase 4C,
 * .roadmap/phase4_plan.md, .roadmap/phase3_early_plan.md §10's "robots.txt
 * behaviour" signal, second half -- Robots_Txt_Detector, shipped earlier,
 * only recognised the *fetch*; this is the actual compliance check).
 *
 * Fetches /robots.txt over real HTTP (home_url()) the same way any real
 * crawler would, rather than trying to replicate WordPress core's own
 * do_robots()/robots_txt-filter resolution logic (a physical robots.txt
 * file on disk takes priority over the dynamic generator, plugins can
 * filter the output, and so on) -- asking the site what it actually
 * serves is the only way to be sure this reflects reality, matching this
 * plugin's established preference for observing real behaviour over
 * reimplementing it (see Tor_Exit_List_Store's own docblock for the same
 * reasoning applied to the Tor Project's exit list).
 *
 * Refreshed daily (Scheduler::refresh_robots_rules(), mirroring Tor_Exit_
 * List_Store's own cadence) rather than on the request path -- robots.txt
 * changes rarely, and a fetch failure never clears already-cached rules
 * (same "never revoke known-good data on a refresh failure" pattern used
 * throughout this plugin).
 *
 * Only the generic `User-agent: *` block's Disallow directives are parsed
 * -- a deliberately simple, best-effort reading of the file (it does not
 * implement the full Robots Exclusion Protocol: no per-bot-name blocks,
 * no wildcard/$ path matching, no Allow-overrides-Disallow precedence).
 * is_disallowed() is a plain string-prefix match against those rules,
 * which is what WordPress's own default robots.txt output (and the
 * overwhelming majority of real-world ones) actually needs.
 *
 * @package WP_SAM
 */

declare( strict_types=1 );

namespace WP_SAM\Intelligence;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Fetches and caches the Disallow rules that apply to every user agent in this site's own /robots.txt.
 */
final class Robots_Rules_Store {

	private const MAX_RULES = 200;

	/**
	 * HTTP GET function: Same_Host_Fetcher (wp_remote_get() that never follows a redirect off this site) by default; injectable so tests never make a real HTTP call.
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
	 * Checks whether a path is disallowed by the cached robots.txt rules.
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
		$stored = get_option( 'wp_sam_robots_disallow_rules', array() );
		return is_array( $stored ) ? $stored : array();
	}

	/**
	 * Returns when robots.txt was last refreshed successfully.
	 *
	 * @return string|null Time of the last refresh, or null when it has not been refreshed.
	 */
	public function last_refreshed_at(): ?string {
		$value = get_option( 'wp_sam_robots_rules_refreshed_at', '' );
		return '' !== $value ? (string) $value : null;
	}

	/**
	 * Returns the outcome of the last robots.txt fetch.
	 *
	 * @return string Status code, or an empty string when none has run.
	 */
	public function last_fetch_status(): string {
		return (string) get_option( 'wp_sam_robots_rules_last_fetch_status', '' );
	}

	/**
	 * Fetches this site's own /robots.txt and replaces the cached rule set
	 * on success, or clears it when the site has no such file (HTTP 404/
	 * 410 -- an answer, not a failure). Never touches cached rules on
	 * failure.
	 *
	 * @return array{status:string, count:int, message:string}
	 */
	public function refresh(): array {
		$response = ( $this->http_get )( home_url( '/robots.txt' ) );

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

		update_option( 'wp_sam_robots_disallow_rules', $rules );
		update_option( 'wp_sam_robots_rules_refreshed_at', current_time( 'mysql', true ) );
		update_option( 'wp_sam_robots_rules_last_fetch_status', 'success' );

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
	 * Parses the non-empty Disallow rules from the "User-agent: *" groups, deduplicated and capped.
	 *
	 * @param string $body Raw robots.txt contents.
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
			$line = trim( $line );
			if ( '' === $line || str_starts_with( $line, '#' ) ) {
				continue;
			}

			if ( 1 === preg_match( '/^user-agent:\s*(.+)$/i', $line, $matches ) ) {
				$in_wildcard_block = ( '*' === trim( $matches[1] ) );
				continue;
			}

			if ( $in_wildcard_block && 1 === preg_match( '/^disallow:\s*(.*)$/i', $line, $matches ) ) {
				$rule = trim( $matches[1] );
				if ( '' !== $rule ) {
					$rules[] = $rule;
				}
			}
		}

		return array_slice( array_values( array_unique( $rules ) ), 0, self::MAX_RULES );
	}

	/**
	 * Clears the cached rules and records that the site has no robots.txt.
	 *
	 * @param int $code HTTP status code returned (404 or 410).
	 * @return array{status:string, count:int, message:string}
	 */
	private function record_absent( int $code ): array {
		delete_option( 'wp_sam_robots_disallow_rules' );
		update_option( 'wp_sam_robots_rules_refreshed_at', current_time( 'mysql', true ) );
		update_option( 'wp_sam_robots_rules_last_fetch_status', 'absent' );

		return array(
			'status'  => 'absent',
			'count'   => 0,
			'message' => "No /robots.txt on this site (HTTP {$code}).",
		);
	}

	/**
	 * Records a failed fetch, keeping the cached rules.
	 *
	 * @param string $message Failure message.
	 * @return array{status:string, count:int, message:string}
	 */
	private function record_failure( string $message ): array {
		update_option( 'wp_sam_robots_rules_last_fetch_status', 'failed' );

		return array(
			'status'  => 'failed',
			'count'   => count( $this->rules() ),
			'message' => $message,
		);
	}
}
