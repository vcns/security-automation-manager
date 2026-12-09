<?php
/**
 * Shared envelope for per-surface security-header pillars (CSP today;
 * X-Frame-Options / X-Content-Type-Options / Referrer-Policy and others
 * to follow).
 *
 * Owns hook registration and the header_emitted/headers_sent() guard.
 * Conflict-probe suppression and surface detection live one level up, in
 * Request_Surface, shared with Content_Rewriter (body-rewriting components
 * like reverse-tabnabbing and dependency governance). Each pillar subclass
 * owns its own storage (load_profile()), its own "should this surface get a
 * header at all" rule (is_profile_active()), and the actual header
 * name/value construction (emit_profile_header()).
 *
 * @package WP_SAM
 */

declare( strict_types=1 );

namespace WP_SAM\Security;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Base class that registers the hooks and sends one security-header pillar's header per request.
 */
abstract class Header_Builder extends Request_Surface {

	/**
	 * Whether this pillar's header has already been sent on this request.
	 *
	 * @var bool
	 */
	protected bool $header_emitted = false;

	// ── Bootstrap ─────────────────────────────────────────────────────────────

	/**
	 * Registers the hooks that send the pillar's header on normal requests, redirects and the login page.
	 *
	 * @return void
	 */
	public function register(): void {
		// send_headers fires before any output, ideal for emitting headers.
		add_action( 'send_headers', array( $this, 'emit_header' ) );
		add_filter( 'wp_redirect', array( $this, 'emit_header_before_redirect' ), 1, 2 );

		// wp-login.php is a standalone entry point that never calls wp() / WP::main(),
		// so send_headers -- fired only from WP::send_headers() -- never runs there.
		// Every pillar silently skipped the login surface entirely until this was
		// added: login_init fires at the very top of wp-login.php, before any
		// output, and is the documented substitute WordPress itself recommends for
		// code that needs to run early on that page.
		add_action( 'login_init', array( $this, 'emit_header' ) );
	}

	// ── Header emission ───────────────────────────────────────────────────────

	/**
	 * Sends the pillar's header for the current request, once, and only before output starts.
	 *
	 * @return void
	 */
	public function emit_header(): void {
		// Skip if headers already sent (e.g. a plugin flushed output early).
		if ( $this->header_emitted || headers_sent() ) {
			return;
		}

		if ( $this->is_conflict_probe_request() ) {
			return;
		}

		$surface = $this->detect_surface();
		$profile = $this->load_profile( $surface );

		if ( null === $profile || ! $this->is_profile_active( $profile ) ) {
			return;
		}

		if ( $this->emit_profile_header( $profile, $surface ) ) {
			$this->header_emitted = true;
		}
	}

	/**
	 * Sends the header before a redirect is issued.
	 *
	 * @param string $location Redirect location.
	 * @param int    $status   Redirect status, unused.
	 * @return string The unchanged location.
	 */
	public function emit_header_before_redirect( string $location, int $status = 302 ): string {
		unset( $status );
		$this->emit_header();
		return $location;
	}

	/**
	 * Loads this pillar's stored profile for the given surface, or null if
	 * none exists yet (e.g. before activation seeding has run).
	 *
	 * @param string $surface Request surface.
	 * @return array|null Stored profile, or null when none exists.
	 */
	abstract protected function load_profile( string $surface ): ?array;

	/**
	 * Whether the loaded profile should result in a header being emitted at
	 * all (e.g. CSP's 'disabled' mode, or a simple pillar's 'enabled' flag).
	 *
	 * @param array $profile Stored profile for the request's surface.
	 * @return bool
	 */
	abstract protected function is_profile_active( array $profile ): bool;

	/**
	 * Builds and sends the actual header(s) for this profile. Returns true
	 * if a header was sent, false if emission was skipped (e.g. CSP's
	 * empty-policy case) so the caller leaves header_emitted false and a
	 * later hook fire (send_headers, then wp_redirect) can retry.
	 *
	 * @param array  $profile Stored profile for the request's surface.
	 * @param string $surface Request surface.
	 * @return bool True when a header was sent.
	 */
	abstract protected function emit_profile_header( array $profile, string $surface ): bool;

	// ── Custom header-name override ─────────────────────────────────────────

	/**
	 * Validates an admin-supplied custom header name: must be a legal RFC
	 * 7230 token, and must not collide with a small set of headers whose
	 * semantics WordPress/browsers rely on.
	 *
	 * @param mixed $header_name Submitted header name.
	 * @return string The trimmed header name, or '' when it isn't allowed.
	 */
	public static function sanitize_custom_policy_header_name( mixed $header_name ): string {
		$header_name = trim( (string) $header_name );
		if ( '' === $header_name ) {
			return '';
		}

		if ( ! preg_match( "/^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/", $header_name ) ) {
			return '';
		}

		$blocked = array(
			'connection',
			'content-length',
			'host',
			'keep-alive',
			'proxy-authenticate',
			'proxy-authorization',
			'set-cookie',
			'set-cookie2',
			'te',
			'trailer',
			'transfer-encoding',
			'upgrade',
		);

		return in_array( strtolower( $header_name ), $blocked, true ) ? '' : $header_name;
	}
}
