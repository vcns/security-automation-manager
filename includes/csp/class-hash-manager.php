<?php
/**
 * Computes and manages SHA-256 hashes for inline script and style blocks.
 *
 * Implements §4.5 of the directive:
 *   - Hooks into wp_head / wp_footer / admin_head / admin_footer output
 *     buffering to capture inline script and style blocks at render time.
 *   - Computes sha256 hash, base64-encodes it, stores in csp_hash_inventory.
 *   - Retires hashes whose content has changed (fingerprint mismatch).
 *   - Passes the current-request hash map back to Scheduler so retire_stale()
 *     receives real data rather than an empty array.
 *   - prune_stale_by_age() retires any active hash not seen again within a
 *     configurable window, independent of any in-request capture data --
 *     unlike retire_stale() above, which in practice rarely has anything
 *     useful to work with for a WP-Cron-dispatched scan.
 *   - A per-surface, per-hour cap on brand-new rows (MAX_NEW_HASHES_PER_HOUR)
 *     protects against unbounded table growth when an inline block's content
 *     varies on every request and can never match the exact-content dedup
 *     above -- see the constant's docblock for the 2026-08-19 incident this
 *     was added for.
 *   - inject_nonce_into_wp_inline_style_blocks() nonces any <style
 *     id="{handle}-inline-css"> block wp_add_inline_style() rendered
 *     (WordPress core's own convention -- includes its Global Styles
 *     stylesheet, but matches any theme/plugin using the same standard
 *     API), before the hash-extraction pass below runs, so it's skipped
 *     from hashing entirely. Root-caused during the same incident: this
 *     content can genuinely differ between renders of the exact same page,
 *     which no amount of hash-based allowlisting can ever usefully cover --
 *     WordPress has no equivalent of style_loader_tag/wp_inline_script_attributes
 *     for this specific inline-style shape, so it always fell through to
 *     hashing before this existed.
 *
 * Note: hash-based inline approval is an alternative to nonces when
 * the inline content is truly static. For dynamic inline blocks, nonces remain
 * the preferred path.
 *
 * @package WP_SAM
 */

declare( strict_types=1 );

namespace WP_SAM\CSP;

use WP_SAM\Modules\Audit_Log;
use WP_SAM\Modules\Feature_Gate;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Captures inline script and style blocks, records their CSP hashes and retires stale ones.
 */
class Hash_Manager {

	/**
	 * Circuit breaker: maximum number of brand-new (never-seen-before)
	 * hash rows a single surface may accumulate per rolling hour before
	 * insertion is paused for the rest of that hour. Exists because
	 * upsert()'s dedup is exact-content-match only -- an inline
	 * script/style block whose content bakes in a per-request-varying
	 * value (a nonce, timestamp, or similar not routed through
	 * Nonce_Manager) never matches a prior hash, so every render "learns"
	 * a brand-new row forever, without this. Confirmed in production,
	 * 2026-08-19: one surface reached 1,022 never-retired active rows at
	 * roughly one new row every 1.2 minutes, which grew the emitted CSP
	 * header past the web server's response-header size limit and took
	 * the whole surface down with a silent 500. This does not fix the
	 * underlying dynamic-content script -- that still needs routing
	 * through the nonce path -- it only stops the table (and the header
	 * built from it) from growing without bound while that's tracked
	 * down. See also Policy_Builder::MAX_HASH_TOKEN_BUDGET_BYTES, a
	 * second, independent safety net on the header-building side.
	 */
	private const MAX_NEW_HASHES_PER_HOUR = 30;

	/**
	 * Default age, in days, after which an active hash that hasn't been
	 * seen again gets retired by prune_stale_by_age(). A genuinely
	 * static, still-in-use script gets its last_seen_at bumped on every
	 * render (see upsert()'s update branch), so this only ever retires
	 * hashes that have actually stopped recurring.
	 */
	private const DEFAULT_MAX_AGE_DAYS = 30;

	/**
	 * Audit log.
	 *
	 * @var Audit_Log
	 */
	private Audit_Log $audit;

	/**
	 * Feature gate.
	 *
	 * @var Feature_Gate
	 */
	private Feature_Gate $gate;

	/**
	 * Hashes captured during the current request, keyed by hash_value => fingerprint.
	 * Used to feed a real map into retire_stale() rather than an empty array.
	 *
	 * @var array<string,string>
	 */
	private array $captured_hashes = array();

	/**
	 * Value of ob_get_level() recorded at the moment this instance's own buffer opened, or null when none is open.
	 *
	 * @var int|null
	 */
	private ?int $buffer_level = null;

	/**
	 * Which surface's buffer is currently open, or null. Used by the shutdown fallback -- see maybe_end_buffer_on_shutdown().
	 *
	 * @var string|null
	 */
	private ?string $buffer_surface = null;

	/**
	 * Constructor.
	 *
	 * @param Audit_Log    $audit Audit log.
	 * @param Feature_Gate $gate  Feature gate.
	 */
	public function __construct( Audit_Log $audit, Feature_Gate $gate ) {
		$this->audit = $audit;
		$this->gate  = $gate;
	}

	// ── Bootstrap ─────────────────────────────────────────────────────────────

	/**
	 * Registers output-buffering hooks to capture inline blocks at render time.
	 * Called from Plugin::bootstrap().
	 */
	public function register(): void {
		// The buffer must open before ANY other callback on each head hook:
		// WordPress core prints every enqueued style -- including all
		// wp_add_inline_style() blocks, which is how themes and page builders
		// emit their per-page <style> CSS -- via wp_print_styles at wp_head
		// priority 8, and head scripts at priority 9. At the default priority
		// 10 those blocks were already sent before ob_start() ran, so they
		// were never hashed and were blocked under an enforce-mode policy.
		// Front-end surfaces.
		add_action( 'wp_head', array( $this, 'start_buffer_frontend' ), PHP_INT_MIN );
		add_action( 'wp_footer', array( $this, 'end_buffer_frontend' ), PHP_INT_MAX );

		// Admin surface. Note admin_head fires after admin_print_styles, so
		// admin-enqueued styles still escape capture -- acceptable for now
		// because wp-admin strict CSP is best-effort (core Trac #59446).
		add_action( 'admin_head', array( $this, 'start_buffer_admin' ), PHP_INT_MIN );
		add_action( 'admin_footer', array( $this, 'end_buffer_admin' ), PHP_INT_MAX );

		// Login surface (wp-login.php emits login_head / login_footer).
		add_action( 'login_head', array( $this, 'start_buffer_login' ), PHP_INT_MIN );
		add_action( 'login_footer', array( $this, 'end_buffer_login' ), PHP_INT_MAX );

		// Explicit, plugin-controlled fallback for when the paired
		// *_footer hook above never fires -- several wp-login.php
		// POST-handling branches, for example, call login_header() (firing
		// login_head) then wp_safe_redirect() + exit() without ever
		// reaching login_footer(); a legacy/iframe admin screen or a fatal
		// error between a *_head and its *_footer hits the same gap on the
		// other two surfaces. Only ever acts if start_buffer_*() actually
		// opened a buffer that flush_buffer() hasn't already closed --
		// buffer_level is cleared to null on every flush_buffer() path, so
		// this is a genuine no-op on the normal happy path. Priority
		// PHP_INT_MAX so Content_Rewriter's own shutdown-time closure (and
		// any other well-behaved component using the same pattern) gets to
		// close whatever it nested inside ours first.
		add_action( 'shutdown', array( $this, 'maybe_end_buffer_on_shutdown' ), PHP_INT_MAX );
	}

	// ── Output buffer callbacks ───────────────────────────────────────────────

	/**
	 * Starts an output buffer and records this instance's own buffer level
	 * (and which surface opened it), so flush_buffer() can later verify it
	 * is closing the exact buffer it opened -- never a different one left
	 * on the stack by something else.
	 */
	public function start_buffer_frontend(): void {
		$this->start_buffer( 'frontend' );
	}

	/**
	 * Starts output buffering on admin pages.
	 *
	 * @return void
	 */
	public function start_buffer_admin(): void {
		$this->start_buffer( 'admin' );
	}

	/**
	 * Starts output buffering on the login page.
	 *
	 * @return void
	 */
	public function start_buffer_login(): void {
		$this->start_buffer( 'login' );
	}

	/**
	 * Starts output buffering for a surface, unless a buffer is already open.
	 *
	 * @param string $surface Surface slug.
	 * @return void
	 */
	private function start_buffer( string $surface ): void {
		// Guards against opening a second buffer on top of one already
		// open (e.g. a hook firing twice in one request) -- without this,
		// buffer_level would be overwritten with the new, deeper level,
		// losing track of the original buffer entirely.
		if ( null !== $this->buffer_level ) {
			return;
		}

		if ( ob_start() ) {
			$this->buffer_level   = ob_get_level();
			$this->buffer_surface = $surface;
		}
	}

	/**
	 * Ends buffering on the front end and records the inline blocks found.
	 *
	 * @return void
	 */
	public function end_buffer_frontend(): void {
		$this->flush_buffer( 'frontend' );
	}

	/**
	 * Ends buffering on admin pages and records the inline blocks found.
	 *
	 * @return void
	 */
	public function end_buffer_admin(): void {
		$this->flush_buffer( 'admin' );
	}

	/**
	 * Ends buffering on the login page and records the inline blocks found.
	 *
	 * @return void
	 */
	public function end_buffer_login(): void {
		$this->flush_buffer( 'login' );
	}

	/**
	 * Fallback closure for maybe_end_buffer_on_shutdown() -- see the
	 * `shutdown` registration in register() for why this exists. Uses the
	 * surface start_buffer() itself recorded, since the footer hook that
	 * would normally have supplied it never ran.
	 */
	public function maybe_end_buffer_on_shutdown(): void {
		if ( null === $this->buffer_level || null === $this->buffer_surface ) {
			return;
		}

		$this->flush_buffer( $this->buffer_surface );
	}

	/**
	 * Flushes the current output buffer, injects a nonce into any
	 * wp_add_inline_style()-originated <style> block, parses the result for
	 * remaining inline blocks, records hashes, then re-emits the (possibly
	 * nonce-injected) content.
	 *
	 * Only ever acts on the exact buffer level start_buffer() recorded --
	 * see the comparison below -- and only ever closes buffers via
	 * ob_end_flush() (never ob_end_clean()): anything nested inside our own
	 * buffer that this class doesn't own must have its content preserved,
	 * not discarded, to reach and close our own buffer (PHP's buffer stack
	 * is strictly LIFO, so there is no other way to reach it).
	 *
	 * @param string $surface  'frontend' | 'admin' | 'login'.
	 */
	private function flush_buffer( string $surface ): void {
		if ( null === $this->buffer_level || ob_get_level() < $this->buffer_level ) {
			// Never opened, or already closed by something else (another
			// plugin unwinding the whole buffer stack, e.g.) -- nothing to
			// do, and touching a different level here would act on a
			// buffer this class doesn't own.
			$this->buffer_level   = null;
			$this->buffer_surface = null;
			return;
		}

		while ( ob_get_level() > $this->buffer_level ) {
			ob_end_flush();
		}

		$html = ob_get_clean();

		$this->buffer_level   = null;
		$this->buffer_surface = null;

		if ( false === $html || '' === $html ) {
			return;
		}

		$html = $this->inject_nonce_into_wp_inline_style_blocks( $html );

		$this->process_inline_blocks( $html, $surface );

		// Re-emit content so the page renders normally. $html is this
		// request's own captured output buffer -- the complete page WordPress
		// core, the theme, and every other plugin already rendered -- with
		// only the nonce injection above applied; escaping it here would
		// HTML-entity-encode the entire document instead of rendering it.
		echo $html; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- re-emitting this request's own captured buffer, not new output; see comment above.
	}

	/**
	 * Injects the current request's CSP nonce into any inline <style id="…">
	 * block WordPress's own wp_add_inline_style() API rendered -- core names
	 * these consistently as id="{$handle}-inline-css" (e.g.
	 * "global-styles-inline-css" for WordPress's own Global Styles/block-
	 * supports output), a stable, generic convention that also matches any
	 * theme or plugin using the same standard API, not just WordPress core.
	 *
	 * Exists because Nonce_Manager's existing style_loader_tag hook only
	 * ever fires for the <link> element of an enqueued stylesheet --
	 * WordPress has no equivalent hook for the separate inline <style> block
	 * a handle's wp_add_inline_style() call produces, so that content always
	 * fell through to hash-based approval instead, with no way to ever
	 * nonce it. Confirmed in production, 2026-08-19: WordPress core's own
	 * Global Styles inline stylesheet was the dominant source of the
	 * runaway csp_hash_inventory growth behind this whole incident -- its
	 * content differs between renders (even for repeat visits to the exact
	 * same page, per the site's own captured source_context samples), which
	 * an exact-content hash allowlist can never usefully cover regardless of
	 * how the safety caps elsewhere in this class are tuned. A nonce,
	 * unlike a hash, doesn't care that the content differs.
	 *
	 * @param string $html Captured page HTML.
	 * @return string HTML with the nonce added to matching inline style blocks.
	 */
	private function inject_nonce_into_wp_inline_style_blocks( string $html ): string {
		$nonce = Plugin_Nonce_Manager::get_instance_nonce();
		if ( '' === $nonce ) {
			return $html;
		}

		$pattern = '/<style\b([^>]*\bid=([\'"])[a-zA-Z0-9_-]+-inline-css\2[^>]*)>/i';
		$result  = preg_replace_callback(
			$pattern,
			static function ( array $m ) use ( $nonce ): string {
				if ( str_contains( $m[0], 'nonce=' ) ) {
					return $m[0]; // Already carries one -- don't double-inject.
				}
				return '<style' . $m[1] . ' nonce="' . esc_attr( $nonce ) . '">';
			},
			$html
		);

		return is_string( $result ) ? $result : $html;
	}

	// ── Inline block processing ───────────────────────────────────────────────

	/**
	 * Extracts inline <script> and <style> blocks from HTML, computes hashes,
	 * and stores them in the inventory.
	 *
	 * @param string $html     Raw HTML output captured from the buffer.
	 * @param string $surface  CSP surface identifier.
	 */
	private function process_inline_blocks( string $html, string $surface ): void {
		$this->extract_and_record( $html, 'script', 'script-src', $surface );
		$this->extract_and_record( $html, 'style', 'style-src', $surface );
		$this->extract_and_record_style_attributes( $html, $surface );
	}

	/**
	 * Extracts inline style="" attribute values from arbitrary tags and records
	 * their hashes under style-src-attr.
	 *
	 * Unlike <style> element blocks, a hash source only takes effect in an
	 * attribute context (style attributes, event handlers, javascript: URLs)
	 * when the 'unsafe-hashes' keyword is also present in the directive --
	 * CSP3 §6.1.2. Since schema v22, Policy_Builder never adds 'unsafe-hashes'
	 * automatically -- it's an explicit, labelled, per-surface opt-in
	 * (BYPASS_CATALOG's style_src_attr_unsafe_hashes entry, Profiles tab), a
	 * scanner-flaggable keyword that must be a conscious admin decision.
	 * Hashes captured here stay in the inventory, but Policy_Builder leaves
	 * them out of the header (and its hash byte budget) until an admin
	 * enables that toggle for the surface -- without it they match nothing.
	 *
	 * Regex-based extraction over raw HTML (matching this class's existing
	 * approach for <script>/<style> elements), not a real DOM parse -- a
	 * literal "style=" substring inside unrelated script/text content could
	 * in principle produce a spurious, never-matched hash entry. That's
	 * cosmetic noise, not a security concern: an unused hash only ever
	 * narrows what it exactly matches, it never broadens the policy.
	 *
	 * @param string $html    Raw HTML.
	 * @param string $surface CSP surface identifier.
	 */
	private function extract_and_record_style_attributes( string $html, string $surface ): void {
		if ( ! preg_match_all( '/\sstyle\s*=\s*(["\'])(.*?)\1/is', $html, $matches, PREG_SET_ORDER ) ) {
			return;
		}

		foreach ( $matches as $match ) {
			$content = trim( $match[2] );
			if ( '' === $content ) {
				continue;
			}

			// Browsers hash the parsed (HTML-entity-decoded) attribute value, not
			// the raw source bytes -- decode here so the stored hash matches what
			// the browser actually computes.
			$decoded   = html_entity_decode( $content, ENT_QUOTES | ENT_HTML5 );
			$canonical = str_replace( array( "\r\n", "\r" ), "\n", $decoded );

			$this->record_hash( $canonical, 'style-src-attr', $surface );
		}
	}

	/**
	 * Extracts all inline blocks for a given tag type and records their hashes.
	 *
	 * @param string $html      Raw HTML.
	 * @param string $tag       'script' or 'style'.
	 * @param string $directive CSP directive the hash applies to.
	 * @param string $surface   CSP surface identifier.
	 */
	private function extract_and_record(
		string $html,
		string $tag,
		string $directive,
		string $surface
	): void {
		// Match every element of this tag, capturing its opening-tag attributes
		// (group 1) and content (group 2) separately. The tag name must be
		// followed by whitespace or ">" (never <scripts>/<script-x>), a quoted
		// attribute value may contain ">", and the content is non-greedy up to
		// the first closing tag and may be empty -- so an external
		// <script src=...></script> ends at its own closing tag instead of
		// swallowing "</script><script ...>" from the next element as content.
		// Which elements to skip is decided below rather than in the pattern:
		// a lookahead here could only ever see the first attribute.
		// Uses the s (DOTALL) flag to handle multi-line content.
		$pattern = sprintf(
			'/<%1$s(\s(?:[^>"\']|"[^"]*"|\'[^\']*\')*)?>(.*?)<\/%1$s>/is',
			preg_quote( $tag, '/' )
		);

		if ( ! preg_match_all( $pattern, $html, $matches, PREG_SET_ORDER ) ) {
			return;
		}

		foreach ( $matches as $match ) {
			$attributes = $match[1];
			$content    = $match[2];

			// Skip empty or whitespace-only blocks.
			if ( '' === trim( $content ) ) {
				continue;
			}

			// A <script> carrying a src attribute (anywhere in the opening tag,
			// not just first) runs the external file and never its inline
			// content, so there is nothing for a hash to allow.
			if ( 'script' === $tag && null !== self::find_tag_attribute( $attributes, 'src' ) ) {
				continue;
			}

			// JSON data blocks (application/ld+json schema graphs such as
			// Yoast's, one unique block per page; application/json payloads)
			// are never executed, so CSP never checks them -- their hashes
			// only crowd real inline-script hashes out of Policy_Builder's
			// byte budget. Deliberately only these two exact types, not every
			// non-JavaScript type: optimisation and consent plugins park real
			// scripts under placeholder types (LiteSpeed's litespeed/javascript,
			// WP Rocket's rocketlazyloadscript, consent managers' text/plain)
			// and later re-insert them as executable inline scripts, which only
			// the learned hash lets through under an enforced policy. importmap
			// and speculationrules blocks are CSP-checked too, so stay hashed.
			if ( 'script' === $tag ) {
				$type = strtolower( trim( (string) self::find_tag_attribute( $attributes, 'type' ) ) );
				if ( in_array( $type, array( 'application/ld+json', 'application/json' ), true ) ) {
					continue;
				}
			}

			// Skip nonce-carrying script/style tags -- these are already covered
			// by the nonce manager and do not need a hash entry. Style tags only
			// ever carry a nonce here via inject_nonce_into_wp_inline_style_blocks()
			// above (WordPress's own script_loader_tag-equivalent hook for
			// inline <style> blocks doesn't exist), so this is what actually
			// stops those blocks from being hashed once nonce'd.
			if ( in_array( $tag, array( 'script', 'style' ), true ) && str_contains( $match[0], 'nonce=' ) ) {
				continue;
			}

			// Canonicalise: normalise line endings only. Do not strip whitespace
			// aggressively as that changes the hash value vs the browser's calculation.
			$canonical = str_replace( "\r\n", "\n", $content );
			$canonical = str_replace( "\r", "\n", $canonical );

			$this->record_hash( $canonical, $directive, $surface );
		}
	}

	/**
	 * Returns the value of the first $name attribute in an opening tag's
	 * attribute string -- quoted, unquoted, or '' for a bare attribute -- or
	 * null when the tag doesn't carry one. Names match case-insensitively,
	 * whitespace around "=" is allowed, and each quoted value is consumed
	 * whole, so a "src=" inside another attribute's value is never mistaken
	 * for the attribute itself.
	 *
	 * @param string $attributes Opening-tag attribute string (may be empty).
	 * @param string $name       Attribute name to look for.
	 */
	private static function find_tag_attribute( string $attributes, string $name ): ?string {
		if ( ! preg_match_all( '/([^\s"\'>\/=]+)(?:\s*=\s*(?:"([^"]*)"|\'([^\']*)\'|([^\s"\'>]+)))?/', $attributes, $matches, PREG_SET_ORDER ) ) {
			return null;
		}

		foreach ( $matches as $match ) {
			if ( 0 === strcasecmp( $match[1], $name ) ) {
				return ( $match[2] ?? '' ) . ( $match[3] ?? '' ) . ( $match[4] ?? '' );
			}
		}

		return null;
	}

	// ── Public API ────────────────────────────────────────────────────────────

	/**
	 * Computes an inline hash and stores it in the DB inventory.
	 *
	 * @param string $content     Raw inline script/style content, or a style
	 *                            attribute's value for 'style-src-attr'.
	 * @param string $directive   'script-src', 'style-src', or 'style-src-attr'.
	 * @param string $surface     'frontend' | 'admin' | 'login' (Csp_Surfaces::ALL).
	 * @param string $source_file Optional: file where the inline block originates.
	 * @return string             'sha256-{base64}' value for direct use in CSP header.
	 */
	public function record_hash(
		string $content,
		string $directive,
		string $surface,
		string $source_file = ''
	): string {
		$hash_raw    = hash( 'sha256', $content, true );
		$hash_b64    = base64_encode( $hash_raw );
		$fingerprint = hash( 'sha256', $content );

		// Track in the per-request map so retire_stale() receives real data.
		$this->captured_hashes[ $hash_b64 ] = $fingerprint;

		if ( '' === $source_file ) {
			$source_file = $this->current_request_path();
		}

		$this->upsert( $hash_b64, $fingerprint, $directive, $surface, $source_file, $this->summarize_context( $content ) );

		return "sha256-{$hash_b64}";
	}

	/**
	 * Best-effort provenance for source_file when no explicit value was
	 * given. The exact PHP file/template that echoed an inline block is
	 * not recoverable from output-buffer-based extraction, but the
	 * request path it appeared on is, and is the practical starting
	 * point for triage -- previously this column was always written as
	 * an empty string, which is why the 2026-08-19 incident needed a
	 * manual byte-count investigation to even locate the right surface.
	 */
	private function current_request_path(): string {
		$uri = isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '';
		return '' !== $uri ? substr( $uri, 0, 512 ) : '(unknown request)';
	}

	/**
	 * A short, safe excerpt of the hashed content for source_context --
	 * enough for an admin to recognise which script/style block a row
	 * corresponds to without storing the full (potentially large)
	 * content. Previously this column had no writer at all and was
	 * always NULL.
	 *
	 * @param string $content Hashed script or style content.
	 * @return string
	 */
	private function summarize_context( string $content ): string {
		$normalized = preg_replace( '/\s+/', ' ', trim( $content ) );
		$normalized = is_string( $normalized ) ? $normalized : '';
		return mb_substr( $normalized, 0, 300 );
	}

	/**
	 * Returns the hash map captured during the current request.
	 * Keys are base64-encoded hash values; values are content fingerprints.
	 *
	 * @return array<string,string>
	 */
	public function get_captured_hashes(): array {
		return $this->captured_hashes;
	}

	/**
	 * Runs a hash audit: retires any stored hashes for inline blocks that no
	 * longer exist or whose content fingerprint has changed.
	 *
	 * Called from Scheduler::run_daily_scan() and Scheduler::run_manual_scan().
	 *
	 * @param array<string,string> $current_hashes hash_value => fingerprint from current crawl/request.
	 * @param string               $surface        CSP surface identifier.
	 * @return int Number of hashes retired.
	 */
	public function retire_stale( array $current_hashes, string $surface ): int {
		global $wpdb;
		$table = $wpdb->prefix . 'csp_hash_inventory';
		$now   = current_time( 'mysql', true );

		$all = $wpdb->get_results(
			$wpdb->prepare(
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
				"SELECT id, hash_value, content_fingerprint FROM {$table} WHERE surface = %s AND status = 'active'",
				$surface
			),
			ARRAY_A
		);
		$all = ! empty( $all ) ? $all : array();

		// If current_hashes is empty, the caller had no capture data.
		// Skip retirement rather than retiring everything blindly.
		if ( empty( $current_hashes ) ) {
			return 0;
		}

		$retired = 0;
		foreach ( $all as $row ) {
			$hv = $row['hash_value'];
			if ( ! isset( $current_hashes[ $hv ] ) || $current_hashes[ $hv ] !== $row['content_fingerprint'] ) {
				$wpdb->update(
					$table,
					array(
						'status'     => 'retired',
						'retired_at' => $now,
					),
					array( 'id' => (int) $row['id'] ),
					array( '%s', '%s' ),
					array( '%d' )
				);
				++$retired;
			}
		}

		return $retired;
	}

	/**
	 * Retires any active hash row not seen again within $max_age_days.
	 *
	 * Unlike retire_stale() above -- which needs a real in-request capture
	 * map, and in practice is almost never usefully populated for a
	 * WP-Cron-dispatched scan, since the hashing happens (if at all) in
	 * a separate PHP process handling a separately-fetched page -- this
	 * is a pure time-based query against last_seen_at. It needs no
	 * capture data, behaves identically whether triggered by cron or run
	 * manually, and is what actually bounds long-term growth of
	 * csp_hash_inventory in production. Confirmed in the 2026-08-19
	 * incident: 1,022 active, never-retired rows on the frontend surface,
	 * because retire_stale()'s capture map was essentially always empty
	 * for that surface's scheduled scans. Covers every surface in one
	 * query, unlike retire_stale()'s callers, which only ever pass
	 * 'frontend' -- admin/login hashes had no working retirement path at
	 * all before this.
	 *
	 * @param int $max_age_days Age in days after which an unseen active hash is retired.
	 * @return int Number of rows retired.
	 */
	public function prune_stale_by_age( int $max_age_days = self::DEFAULT_MAX_AGE_DAYS ): int {
		global $wpdb;
		$table = $wpdb->prefix . 'csp_hash_inventory';
		$now   = current_time( 'mysql', true );

		$retired = $wpdb->query(
			$wpdb->prepare(
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
				"UPDATE {$table} SET status = 'retired', retired_at = %s WHERE status = 'active' AND last_seen_at < DATE_SUB( %s, INTERVAL %d DAY )",
				$now,
				$now,
				$max_age_days
			)
		);
		$retired = false === $retired ? 0 : (int) $retired;

		if ( $retired > 0 ) {
			$this->audit->log(
				'hash_manager',
				'hashes_pruned_by_age',
				sprintf(
					'Retired %1$d inline-script/style hash(es) not seen again within %2$d day(s).',
					$retired,
					$max_age_days
				),
				'info'
			);
		}

		return $retired;
	}

	/**
	 * Retires active hashes whose captured content is JSON data rather than
	 * script or style: JSON-LD schema markup (Yoast and similar) and other
	 * application/json blocks, learned before extract_and_record() started
	 * skipping those types. CSP never applies to such a block, so its hash
	 * only uses up the header's byte budget, and can push out hashes that
	 * real inline scripts need. On one site, 1,655 of 1,763 active frontend
	 * hashes were JSON-LD, one per page.
	 *
	 * Recognised from source_context, the start of the content: text that
	 * opens with an object key ({"...": or [{"...":) can never begin a
	 * working script or stylesheet, so nothing that runs is retired. Rows
	 * with no context (recorded before that column was written) are left to
	 * prune_stale_by_age(). Reactivation works as for any retired hash: if
	 * the same content is ever hashed again, upsert() makes it active.
	 *
	 * Runs on every daily and manual scan; after the first run there is
	 * normally nothing left to match, so it costs one indexed query.
	 *
	 * @return int Number of rows retired.
	 */
	public function retire_json_data_hashes(): int {
		global $wpdb;
		$table = $wpdb->prefix . 'csp_hash_inventory';

		$rows = $wpdb->get_results(
			$wpdb->prepare(
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
				"SELECT id, source_context FROM {$table} WHERE status = 'active' AND ( source_context LIKE %s OR source_context LIKE %s )",
				'{%',
				'[%'
			),
			ARRAY_A
		);

		$ids = array();
		foreach ( is_array( $rows ) ? $rows : array() as $row ) {
			if ( self::is_json_data( (string) ( $row['source_context'] ?? '' ) ) ) {
				$ids[] = (int) $row['id'];
			}
		}
		if ( empty( $ids ) ) {
			return 0;
		}

		$now     = current_time( 'mysql', true );
		$retired = 0;
		foreach ( array_chunk( $ids, 200 ) as $chunk ) {
			$placeholders = implode( ',', array_fill( 0, count( $chunk ), '%d' ) );
			$result       = $wpdb->query(
				// phpcs:ignore WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber -- one %d per id, built into $placeholders above.
				$wpdb->prepare(
					// phpcs:ignore WordPress.DB.DirectDatabaseQuery,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
					"UPDATE {$table} SET status = 'retired', retired_at = %s WHERE status = 'active' AND id IN ({$placeholders})",
					$now,
					...$chunk
				)
			);
			$retired += false === $result ? 0 : (int) $result;
		}

		if ( $retired > 0 ) {
			$this->audit->log(
				'hash_manager',
				'hashes_retired_json_data',
				sprintf(
					'Retired %d hash(es) of JSON data blocks, such as JSON-LD schema markup. CSP does not apply to those blocks, so their hashes only used up the policy header\'s size budget.',
					$retired
				),
				'info'
			);
		}

		return $retired;
	}

	/**
	 * True when $context opens with a JSON object key -- see retire_json_data_hashes().
	 *
	 * @param string $context Stored source context excerpt.
	 * @return bool
	 */
	private static function is_json_data( string $context ): bool {
		return 1 === preg_match( '/^\[?\s*\{\s*"(?:[^"\\\\]|\\\\.)*"\s*:/', $context );
	}

	/**
	 * Returns all active hashes for a surface as 'sha256-{b64}' strings.
	 *
	 * @param string $surface   CSP surface identifier.
	 * @param string $directive CSP directive the hashes apply to.
	 * @return array
	 */
	public function get_active_hashes( string $surface, string $directive ): array {
		global $wpdb;
		$table = $wpdb->prefix . 'csp_hash_inventory';
		$rows  = $wpdb->get_results(
			$wpdb->prepare(
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
				"SELECT hash_algo, hash_value FROM {$table} WHERE surface = %s AND directive = %s AND status = 'active'",
				$surface,
				$directive
			),
			ARRAY_A
		);
		$rows = ! empty( $rows ) ? $rows : array();

		return array_map(
			static function ( $r ) {
				return "{$r['hash_algo']}-{$r['hash_value']}";
			},
			$rows
		);
	}

	// ── Internal ──────────────────────────────────────────────────────────────

	/**
	 * Records a hash in the inventory, refreshing an existing one or inserting a new one within the insert limit.
	 *
	 * @param string $hash_b64       Base64 hash value.
	 * @param string $fingerprint    Fingerprint of the inline content.
	 * @param string $directive      CSP directive the hash applies to.
	 * @param string $surface        Surface slug.
	 * @param string $source_file    File the block came from.
	 * @param string $source_context Extra context about where the block was found.
	 * @return void
	 */
	private function upsert(
		string $hash_b64,
		string $fingerprint,
		string $directive,
		string $surface,
		string $source_file,
		string $source_context = ''
	): void {
		global $wpdb;
		$table = $wpdb->prefix . 'csp_hash_inventory';
		$now   = current_time( 'mysql', true );

		$existing = $wpdb->get_var(
			$wpdb->prepare(
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
				"SELECT id FROM {$table} WHERE directive = %s AND hash_value = %s LIMIT 1",
				$directive,
				$hash_b64
			)
		);

		if ( $existing ) {
			$wpdb->update(
				$table,
				array(
					'last_seen_at' => $now,
					'status'       => 'active',
				),
				array( 'id' => (int) $existing ),
				array( '%s', '%s' ),
				array( '%d' )
			);
			return;
		}

		// Circuit breaker: only guards new rows -- reactivating a
		// previously-seen hash (the branch above) never grows the table,
		// so it's never rate-limited.
		if ( ! $this->allow_new_hash_insert( $surface ) ) {
			return;
		}

		$wpdb->insert(
			$table,
			array(
				'surface'             => $surface,
				'directive'           => $directive,
				'hash_algo'           => 'sha256',
				'hash_value'          => $hash_b64,
				'content_fingerprint' => $fingerprint,
				'source_file'         => sanitize_text_field( $source_file ),
				'source_context'      => sanitize_text_field( $source_context ),
				'status'              => 'active',
				'first_seen_at'       => $now,
				'last_seen_at'        => $now,
			),
			array( '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%s' )
		);
	}

	/**
	 * Rate limiter for brand-new hash rows, per surface, per rolling
	 * hour. See MAX_NEW_HASHES_PER_HOUR's docblock for why this exists.
	 * Uses a transient counter rather than a COUNT(*) query so the check
	 * stays cheap on every request that hashes new content -- exactly
	 * the situation where the table is already under the most pressure.
	 *
	 * @param string $surface CSP surface identifier.
	 * @return bool
	 */
	private function allow_new_hash_insert( string $surface ): bool {
		$limit = (int) apply_filters( 'wp_sam_max_new_hashes_per_hour', self::MAX_NEW_HASHES_PER_HOUR, $surface );
		$key   = 'wp_sam_hash_rate_' . $surface . '_' . gmdate( 'YmdH' );
		$count = (int) get_transient( $key );

		if ( $count >= $limit ) {
			if ( $limit === $count ) {
				// Log exactly once per hour, the moment the breaker trips,
				// not once per blocked insert for the rest of the window.
				$this->audit->log(
					'hash_manager',
					'hash_learning_rate_limited',
					sprintf(
						'More than %1$d new inline-script/style hashes were captured for surface "%2$s" within one hour. This usually means an inline block\'s content varies on every request (a baked-in nonce, timestamp, or similar value not routed through the plugin\'s nonce path) and can never match Hash_Manager\'s exact-content dedup. Hash learning is paused for this surface for the rest of the hour to prevent unbounded growth of the emitted CSP header. Check csp_hash_inventory rows recorded for this surface in the last hour (source_file/source_context) to find the page and script responsible.',
						$limit,
						$surface
					),
					'error'
				);
			}
			set_transient( $key, $count + 1, HOUR_IN_SECONDS );
			return false;
		}

		set_transient( $key, $count + 1, HOUR_IN_SECONDS );
		return true;
	}
}
