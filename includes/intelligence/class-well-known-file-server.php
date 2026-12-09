<?php
/**
 * Serves the well-known files an administrator saved in this plugin
 * (Well_Known_File_Store), through WordPress itself. No file is written
 * into the site's folder, so deactivating the plugin puts back whatever
 * the site served before.
 *
 * The robots.txt file goes through WordPress core's own robots_txt filter, which
 * core applies when it answers /robots.txt. The filter runs last so the
 * saved version is exactly what visitors get, replacing core's default
 * and anything an SEO plugin added -- the editor says so before anyone
 * saves. WordPress's "Discourage search engines" setting (Settings →
 * Reading) is unaffected: since WordPress 5.3 it adds a noindex tag to
 * every page rather than using robots.txt.
 *
 * The others have no handler in core. They are answered at parse_request,
 * before WordPress routing, the same way Certificates\Challenge_Http
 * answers ACME challenges.
 *
 * Either way, a real file at the same path wins: the web server sends it
 * without running WordPress. Well_Known_File_Editor checks what visitors
 * actually get after each save.
 *
 * The MTA-STS policy is answered on whichever host name reaches this
 * site; mail servers only ever ask mta-sts.<domain>. It is sent with
 * Cache-Control: no-store, because a cache in front of the site handing
 * out the previous version under the new DNS id would leave mail servers
 * holding the old policy until its max_age runs out (RFC 8461 §3.3 already
 * forbids them caching it over HTTP themselves).
 *
 * Traffic advice is sent as application/trafficadvice+json, the only type
 * prefetch proxies accept, with a 30-minute max-age so an edit reaches
 * them, and any cache in front of the site, within half an hour.
 *
 * @package WP_SAM
 */

declare( strict_types=1 );

namespace WP_SAM\Intelligence;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Serves the well-known files an administrator saved, through WordPress itself.
 */
class Well_Known_File_Server {

	/**
	 * Saved well-known file contents.
	 *
	 * @var Well_Known_File_Store
	 */
	private Well_Known_File_Store $store;

	/**
	 * Sets up the server.
	 *
	 * @param Well_Known_File_Store|null $store Saved file store; a new one is created when omitted.
	 */
	public function __construct( ?Well_Known_File_Store $store = null ) {
		$this->store = $store ?? new Well_Known_File_Store();
	}

	/**
	 * Hooks the robots.txt filter and the parse_request handler.
	 *
	 * @return void
	 */
	public function register(): void {
		add_filter( 'robots_txt', array( $this, 'filter_robots_txt' ), PHP_INT_MAX );
		add_action( 'parse_request', array( $this, 'maybe_serve' ), 0 );
	}

	/**
	 * Replaces robots.txt with the saved version, when there is one.
	 *
	 * @param mixed $output Core's robots.txt, plus anything earlier filters added.
	 * @return string The saved robots.txt, or $output when none is saved.
	 */
	public function filter_robots_txt( $output ): string {
		return $this->store->content( 'robots' ) ?? (string) $output;
	}

	/** Fired on parse_request. Answers a saved file's path and ends the request. */
	public function maybe_serve(): void {
		$method = isset( $_SERVER['REQUEST_METHOD'] ) ? strtoupper( sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) ) : 'GET';
		if ( 'GET' !== $method && 'HEAD' !== $method ) {
			return;
		}

		$request_uri = isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '';
		$path        = (string) wp_parse_url( $request_uri, PHP_URL_PATH );
		$body        = $this->resolve( $path );
		if ( null === $body ) {
			return;
		}

		$key = Well_Known_File_Catalog::key_for_path( $path );
		$this->emit_status( 200 );
		$this->emit_header( 'traffic-advice' === $key ? 'Content-Type: ' . Traffic_Advice::MEDIA_TYPE : 'Content-Type: text/plain; charset=utf-8' );
		$this->emit_header( 'X-Content-Type-Options: nosniff' );
		if ( 'mta-sts' === $key ) {
			$this->emit_header( 'Cache-Control: no-store' );
		} elseif ( 'traffic-advice' === $key ) {
			$this->emit_header( 'Cache-Control: public, max-age=' . Traffic_Advice::MAX_AGE );
		}
		if ( 'HEAD' !== $method ) {
			$this->emit_body( $body );
		}
		$this->terminate();
	}

	/**
	 * The saved file this request path asks for, or null to let WordPress
	 * carry on. robots.txt is never answered here (see the class docblock).
	 *
	 * @param string $path Request path.
	 * @return string|null Saved file contents, or null when this path isn't served here.
	 */
	public function resolve( string $path ): ?string {
		$key = Well_Known_File_Catalog::key_for_path( $path );
		if ( null === $key || 'robots' === $key ) {
			return null;
		}
		return $this->store->content( $key );
	}

	// ── Response emission ─────────────────────────────────────────────────────
	//
	// Separate methods only so a test can capture what maybe_serve() decided
	// without sending headers or ending the PHP process -- the same split
	// as Certificates\Challenge_Http.

	/**
	 * Sends the HTTP status line.
	 *
	 * @param int $status HTTP status code.
	 * @return void
	 */
	protected function emit_status( int $status ): void {
		status_header( $status );
	}

	/**
	 * Sends one response header.
	 *
	 * @param string $header Complete header line.
	 * @return void
	 */
	protected function emit_header( string $header ): void {
		header( $header );
	}

	/**
	 * Sends the response body.
	 *
	 * @param string $body Saved file contents.
	 * @return void
	 */
	protected function emit_body( string $body ): void {
		echo $body; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- served as text/plain or JSON with nosniff, never as HTML.
	}

	/**
	 * Ends the request.
	 *
	 * @return void
	 */
	protected function terminate(): void {
		exit;
	}
}
