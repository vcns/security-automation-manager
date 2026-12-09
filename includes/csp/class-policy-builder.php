<?php
/**
 * Builds and emits the Content-Security-Policy (or CSP-Report-Only) header.
 *
 * Implements §4.3, §4.4, §4.8 of the directive:
 *   - Per-surface profiles loaded from DB (frontend, admin, login, api).
 *   - All 18 directives emitted; empty directives still included to close
 *     implicit fallback to default-src.
 *   - Nonce injected from Nonce_Manager at request time.
 *   - Approved hashes from csp_hash_inventory appended to script-src / style-src
 *     AND their -elem counterpart, since script-src-elem / style-src-elem are
 *     always explicitly present and take exclusive authority over element-level
 *     checks once set (CSP3) -- a hash added only to the base directive would
 *     never actually apply. style-src-attr hashes apply only to themselves
 *     (there is no -elem counterpart for an attribute-scoped directive).
 *     'unsafe-hashes' is NOT added automatically -- it's its own
 *     BYPASS_CATALOG entry, since it's a scanner-flaggable keyword an admin
 *     must explicitly opt into per surface, same as any other entry -- CSP3
 *     §6.1.2 requires it before any approved hash takes effect in an
 *     attribute context, so until it's present those hashes are left out
 *     of the header (and its byte budget) altogether.
 *   - Approved hosts from csp_source_inventory appended per directive.
 *   - report-uri appended automatically for direct browser reporting.
 *   - Reporting API headers and the report-to directive are optional because direct
 *     report-uri delivery gives administrators faster learning feedback.
 *   - 'strict-dynamic' added to both script-src and script-src-elem when the
 *     profile enables it (same exclusive-authority reasoning as above -- script-src
 *     alone never reaches element-level enforcement once script-src-elem is set).
 *     When active, approved host sources are suppressed from both -- browsers
 *     silently ignore host allowlists when strict-dynamic is present (CSP3 §8.2),
 *     so including them is misleading noise.
 *   - FORBIDDEN_DIRECTIVES (deprecated/removed by W3C) are stripped from any
 *     admin override before serialisation; a warning is written to the audit log.
 *   - BYPASS_CATALOG: a small, hardcoded set of per-surface "Bypass Best
 *     Practices" toggles (Profiles tab) for specific, individually-reasoned
 *     directive+token relaxations that go against CSP best practice -- some
 *     safe despite being high-risk for automation (e.g. img-src/font-src
 *     data:), some a deliberate, labelled, opt-in risk acceptance (e.g.
 *     style-src-attr unsafe-hashes) -- see the constant's docblock.
 *
 * FIX: source host values are sanitised with sanitize_text_field() rather than
 * esc_attr(). esc_attr() HTML-encodes characters such as & which are invalid
 * in HTTP header values and would produce a malformed CSP directive.
 *
 * Extends Header_Builder, which owns the pillar-agnostic envelope: hook
 * registration, the header_emitted/headers_sent() guard, and surface
 * detection. See includes/security/class-header-builder.php.
 *
 * Policy input (the stored profile, approved hashes, approved sources) is
 * read exclusively through the injected Policy_Data_Loader collaborator
 * (GitHub issue #170) -- never a wpdb call this class makes itself, and
 * never a protected method a subclass can override. See Policy_Data_
 * Loader's own docblock for why.
 *
 * @package WP_SAM
 */

declare( strict_types=1 );

namespace WP_SAM\CSP;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

use WP_SAM\Modules\Audit_Log;
use WP_SAM\Modules\Feature_Gate;
use WP_SAM\Security\Header_Builder;
use WP_SAM\Security\Reporting_Endpoint;

/**
 * Builds each surface's Content Security Policy from its profile and approvals, and sends it as a response header.
 */
class Policy_Builder extends Header_Builder {

	public const DEFAULT_ENFORCE_HEADER     = 'Content-Security-Policy';
	public const DEFAULT_REPORT_ONLY_HEADER = 'Content-Security-Policy-Report-Only';
	public const REPORTING_TRANSPORT_DIRECT = 'report-uri';
	public const REPORTING_TRANSPORT_API    = 'report-to';
	public const REPORTING_TRANSPORT_BOTH   = 'both';

	/**
	 * SHA-256 hash of the empty string, base64-encoded -- always allowed in
	 * script-src-attr/style-src-attr regardless of any admin approval, hash
	 * inventory, or the unsafe-hashes bypass toggle's own hashes. An empty
	 * attribute value can never execute or style anything: there is no
	 * content for it to be an attack vector for. Confirmed in production,
	 * 2026-08-19: a vendored carousel library's own destroy/refresh cycle
	 * (jQuery .attr('style', '') to clear inline styles, a common,
	 * unremarkable DOM-manipulation pattern in third-party JS) was reported
	 * as a CSP violation because that exact empty value had never happened
	 * to go through the hash-learning/approval workflow yet -- noise with
	 * no security value on either side: blocking it protects nothing, and
	 * it would never have been worth an admin's attention to review.
	 * Still only takes effect together with 'unsafe-hashes' (CSP3 §6.1.2,
	 * BYPASS_CATALOG's own per-surface opt-in below) same as every other
	 * attribute-context hash -- this doesn't bypass that gate, it just
	 * means this one specific, provably harmless value never needs to
	 * wait for one to be individually captured and approved.
	 */
	private const EMPTY_CONTENT_HASH_TOKEN = "'sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU='";

	/**
	 * Directives removed or deprecated by W3C that must never be emitted.
	 * References: CSP3 WD-20260505; MDN; research.md R4.
	 */
	private const FORBIDDEN_DIRECTIVES = array(
		'plugin-types',           // Removed; plugins are gone from the web platform.
		'block-all-mixed-content', // Obsolete; superseded by default browser auto-upgrade.
		'navigate-to',            // Removed from CSP3 spec (was at-risk).
		'prefetch-src',           // Deprecated/non-standard; Chromium intent-to-remove.
	);

	/**
	 * Deliberately small, hardcoded catalog of specific directive+token
	 * relaxations an admin can opt into per surface from the Profiles tab's
	 * "Bypass Best Practices" column, for cases where a scanner or
	 * Decision_Engine reasonably flags something as going against best
	 * practice, but a specific site's real, legitimate design needs it.
	 *
	 * Every entry carries a 'risk_level' (low/medium/high) and is shown to
	 * the admin with that label before they opt in -- this catalog does NOT
	 * only contain low-risk entries. The safety property is not "nothing
	 * risky is ever offered here"; it's "nothing is ever silently or
	 * automatically enabled, and every entry is individually reasoned about
	 * and documented, not generated from a raw risk-classifier finding."
	 * Two examples of the two different shapes this takes:
	 *
	 * - img-src/font-src data: (low risk): Decision_Engine classifies
	 *   data:/blob: schemes as high-risk for *automation* purposes
	 *   (CSP-SCHEME-002, hard-excluded from auto-approval), but data: URIs
	 *   in img-src/font-src specifically can only ever render pixel/glyph
	 *   data -- they cannot execute as script, unlike data: in
	 *   script-src/object-src/frame-src/worker-src/base-uri, where the same
	 *   scheme is genuinely dangerous. Those directives must never gain a
	 *   catalog entry; they stay hard-blocked and go through explicit
	 *   hash/source review instead.
	 * - style-src-attr unsafe-hashes (medium risk): a real, if narrower,
	 *   security-scanner-flaggable posture change -- it only ever affects
	 *   style-src-attr, never script-src-attr or script execution of any
	 *   kind (CSP directives don't cross-contaminate), and it's a no-op
	 *   without an approved hash to pair with. See the "Inline style
	 *   attributes" entry in docs/threat-model.md for the full reasoning.
	 *   Kept in this catalog specifically so enabling it is a conscious,
	 *   visible, per-surface admin decision, not something the plugin
	 *   decided unilaterally (see PR #213's history for why it originally
	 *   wasn't).
	 *
	 * Storage: a single bypass_flags JSON array on csp_policy_profiles
	 * (schema v25), holding whichever of this catalog's own keys are
	 * enabled for that surface -- not one tinyint column per entry, which
	 * doesn't scale to a catalog meant to keep growing (every addition
	 * would otherwise need its own schema migration). See
	 * migrate_consolidate_bypass_flags_into_json() for the one-time
	 * conversion from the three legacy per-entry columns this replaced.
	 * A catalog key is validated against array_key_exists( $flag, self::BYPASS_CATALOG )
	 * -- never derived from request input -- in Admin_UI::ajax_set_bypass_flag()
	 * before being written.
	 *
	 * 'violation_blocked_uri' is the csp_violation_reports.blocked_uri value
	 * used to show the surface's real observed count for this entry, and to
	 * hide an entry from the Profiles tab entirely when a surface has never
	 * once triggered it and it isn't already enabled -- not consumed by
	 * build_policy_string() itself.
	 */
	public const BYPASS_CATALOG = array(
		'img_src_data'                  => array(
			'directive'             => 'img-src',
			'token'                 => 'data:',
			'label'                 => 'Allow data: URIs for images',
			'risk_level'            => 'low',
			'risk_note'             => 'Low risk: inline image data cannot execute as script.',
			'violation_blocked_uri' => 'data',
		),
		'img_src_blob'                  => array(
			'directive'             => 'img-src',
			'token'                 => 'blob:',
			'label'                 => 'Allow blob: URIs for images',
			'risk_level'            => 'low',
			'risk_note'             => 'Low risk: like data:, a blob: image source cannot execute as script -- common with canvas exports and client-side file/image previews.',
			'violation_blocked_uri' => 'blob',
		),
		'font_src_data'                 => array(
			'directive'             => 'font-src',
			'token'                 => 'data:',
			'label'                 => 'Allow data: URIs for fonts',
			'risk_level'            => 'low',
			'risk_note'             => 'Low risk: inline font data cannot execute as script.',
			'violation_blocked_uri' => 'data',
		),
		'media_src_data'                => array(
			'directive'             => 'media-src',
			'token'                 => 'data:',
			'label'                 => 'Allow data: URIs for audio/video',
			'risk_level'            => 'low',
			'risk_note'             => 'Low risk: inline audio/video data cannot execute as script.',
			'violation_blocked_uri' => 'data',
		),
		'media_src_blob'                => array(
			'directive'             => 'media-src',
			'token'                 => 'blob:',
			'label'                 => 'Allow blob: URIs for audio/video',
			'risk_level'            => 'low',
			'risk_note'             => 'Low risk: a blob: media source cannot execute as script -- common with streaming/adaptive-bitrate players built on the Media Source Extensions API.',
			'violation_blocked_uri' => 'blob',
		),
		'style_src_attr_unsafe_hashes'  => array(
			'directive'             => 'style-src-attr',
			'token'                 => "'unsafe-hashes'",
			'label'                 => "Allow inline style attributes via hash approval (adds 'unsafe-hashes')",
			'risk_level'            => 'medium',
			'risk_note'             => 'Medium risk: only takes effect together with an approved content hash (CSP3 §6.1.2); does not affect script-src-attr or script execution of any kind. See docs/threat-model.md.',
			'violation_blocked_uri' => 'inline',
		),
		'script_src_attr_unsafe_hashes' => array(
			'directive'             => 'script-src-attr',
			'token'                 => "'unsafe-hashes'",
			'label'                 => "Allow inline event handler attributes via hash approval (adds 'unsafe-hashes')",
			'risk_level'            => 'medium',
			'risk_note'             => "Medium risk: only takes effect together with an approved content hash (CSP3 §6.1.2), and only for that exact hashed value -- does not enable 'unsafe-inline' or affect script-src/script-src-elem. Covers inline event handler attributes such as onclick=\"\"; script-src-attr is otherwise 'none' everywhere in this codebase.",
			'violation_blocked_uri' => 'inline',
		),
		'script_src_wasm_unsafe_eval'   => array(
			'directive'             => 'script-src',
			'token'                 => "'wasm-unsafe-eval'",
			'label'                 => "Allow WebAssembly compilation (adds 'wasm-unsafe-eval')",
			'risk_level'            => 'medium',
			'risk_note'             => "Medium risk: CSP3's 'wasm-unsafe-eval' keyword permits only WebAssembly instantiation/compilation -- unlike 'unsafe-eval', it does not permit eval(), new Function(), or any other string-to-JS execution path. Needed by some image/video-processing, PDF-rendering, or cryptography libraries compiled to WebAssembly.",
			'violation_blocked_uri' => 'wasm-eval',
		),
		'worker_src_blob'               => array(
			'directive'             => 'worker-src',
			'token'                 => 'blob:',
			'label'                 => 'Allow blob: URIs for workers',
			'risk_level'            => 'high',
			'risk_note'             => 'Higher risk than the other entries here: unlike an image, font, or media source, a Worker constructed from a blob: URL does execute as JavaScript. Only enable this if a specific, identified library on this site genuinely constructs its worker from a blob (common with PDF.js and some video encoders, or bundler-generated workers) -- if nothing on the site does this, leave it off.',
			'violation_blocked_uri' => 'blob',
		),
	);

	/**
	 * Translated label and risk note for one BYPASS_CATALOG entry.
	 *
	 * The catalog is a class constant, which cannot call __(), so the
	 * user-facing English text lives here where the translation functions
	 * can be extracted. The constant's own 'label' and 'risk_note' values
	 * remain as the untranslated fallback for an unknown flag.
	 *
	 * @param string $flag A BYPASS_CATALOG key.
	 * @return array{label: string, risk_note: string} Translated text, or the catalog's English text.
	 */
	public static function bypass_text( string $flag ): array {
		$text = array(
			'img_src_data'                  => array(
				'label'     => __( 'Allow data: URIs for images', 'vcns-security-automation-manager' ),
				'risk_note' => __( 'Low risk: inline image data cannot execute as script.', 'vcns-security-automation-manager' ),
			),
			'img_src_blob'                  => array(
				'label'     => __( 'Allow blob: URIs for images', 'vcns-security-automation-manager' ),
				'risk_note' => __( 'Low risk: like data:, a blob: image source cannot execute as script -- common with canvas exports and client-side file/image previews.', 'vcns-security-automation-manager' ),
			),
			'font_src_data'                 => array(
				'label'     => __( 'Allow data: URIs for fonts', 'vcns-security-automation-manager' ),
				'risk_note' => __( 'Low risk: inline font data cannot execute as script.', 'vcns-security-automation-manager' ),
			),
			'media_src_data'                => array(
				'label'     => __( 'Allow data: URIs for audio/video', 'vcns-security-automation-manager' ),
				'risk_note' => __( 'Low risk: inline audio/video data cannot execute as script.', 'vcns-security-automation-manager' ),
			),
			'media_src_blob'                => array(
				'label'     => __( 'Allow blob: URIs for audio/video', 'vcns-security-automation-manager' ),
				'risk_note' => __( 'Low risk: a blob: media source cannot execute as script -- common with streaming/adaptive-bitrate players built on the Media Source Extensions API.', 'vcns-security-automation-manager' ),
			),
			'style_src_attr_unsafe_hashes'  => array(
				'label'     => __( 'Allow inline style attributes via hash approval (adds \'unsafe-hashes\')', 'vcns-security-automation-manager' ),
				'risk_note' => __( 'Medium risk: only takes effect together with an approved content hash (CSP3 §6.1.2); does not affect script-src-attr or script execution of any kind. See docs/threat-model.md.', 'vcns-security-automation-manager' ),
			),
			'script_src_attr_unsafe_hashes' => array(
				'label'     => __( 'Allow inline event handler attributes via hash approval (adds \'unsafe-hashes\')', 'vcns-security-automation-manager' ),
				'risk_note' => __( 'Medium risk: only takes effect together with an approved content hash (CSP3 §6.1.2), and only for that exact hashed value -- does not enable \'unsafe-inline\' or affect script-src/script-src-elem. Covers inline event handler attributes such as onclick=""; script-src-attr is otherwise \'none\' everywhere in this codebase.', 'vcns-security-automation-manager' ),
			),
			'script_src_wasm_unsafe_eval'   => array(
				'label'     => __( 'Allow WebAssembly compilation (adds \'wasm-unsafe-eval\')', 'vcns-security-automation-manager' ),
				'risk_note' => __( 'Medium risk: CSP3\'s \'wasm-unsafe-eval\' keyword permits only WebAssembly instantiation/compilation -- unlike \'unsafe-eval\', it does not permit eval(), new Function(), or any other string-to-JS execution path. Needed by some image/video-processing, PDF-rendering, or cryptography libraries compiled to WebAssembly.', 'vcns-security-automation-manager' ),
			),
			'worker_src_blob'               => array(
				'label'     => __( 'Allow blob: URIs for workers', 'vcns-security-automation-manager' ),
				'risk_note' => __( 'Higher risk than the other entries here: unlike an image, font, or media source, a Worker constructed from a blob: URL does execute as JavaScript. Only enable this if a specific, identified library on this site genuinely constructs its worker from a blob (common with PDF.js and some video encoders, or bundler-generated workers) -- if nothing on the site does this, leave it off.', 'vcns-security-automation-manager' ),
			),
		);

		if ( isset( $text[ $flag ] ) ) {
			return $text[ $flag ];
		}

		$entry = self::BYPASS_CATALOG[ $flag ] ?? array();
		return array(
			'label'     => (string) ( $entry['label'] ?? '' ),
			'risk_note' => (string) ( $entry['risk_note'] ?? '' ),
		);
	}

	/**
	 * Hard byte budget for the cumulative worst-case cost of approved
	 * hashes appended to the header. script-src/style-src hashes count
	 * twice (once for the base directive, once for its -elem counterpart
	 * -- see the hash-append loop in build_policy_string()); style-src-attr
	 * hashes count once, and only on a surface whose style-src-attr carries
	 * 'unsafe-hashes' -- otherwise they're inert and never emitted at all.
	 * Exists purely as a safety net against unbounded
	 * csp_hash_inventory growth: a runaway hash-learning bug (an inline
	 * script whose content varies every request, never matching
	 * Hash_Manager's exact-content dedup) can otherwise grow the emitted
	 * header past common web-server response-header field limits
	 * (Apache's LimitRequestFieldSize default is 8190 bytes) and take the
	 * entire surface down with a silent 500 -- confirmed in production,
	 * 2026-08-19 (a 93,580-byte header, ~1,700 hashes, one surface).
	 * load_approved_hashes() returns hashes most-recently-seen first, so
	 * once this budget is exhausted every remaining hash is dropped
	 * oldest-first -- the ones least likely to still be needed. Filterable
	 * (`wp_sam_max_hash_token_budget_bytes`) so an admin who has confirmed
	 * their server/proxy chain tolerates a larger header can raise it; the
	 * default stays conservative. See also
	 * Hash_Manager::MAX_NEW_HASHES_PER_HOUR, a second, independent safety
	 * net on the hash-capture side.
	 */
	private const MAX_HASH_TOKEN_BUDGET_BYTES = 4096;

	/**
	 * Absolute ceiling on the fully serialised policy string, in bytes.
	 * Checked after the hash budget above has already been applied -- if
	 * the policy is still over this size (e.g. an unusually large admin
	 * override or approved-source list, not the hash-growth scenario the
	 * budget above guards against), fail safe by emitting no header at
	 * all for this surface/request rather than risk the web server
	 * rejecting the entire response. No CSP for one request is strictly
	 * safer than a 500 for every request. Filterable
	 * (`wp_sam_max_policy_string_bytes`).
	 */
	private const MAX_POLICY_STRING_BYTES = 7500;

	/**
	 * Feature gate.
	 *
	 * @var Feature_Gate
	 */
	private Feature_Gate $gate;

	/**
	 * Audit log for budget and size warnings, or null to log nothing.
	 *
	 * @var Audit_Log|null
	 */
	private ?Audit_Log $audit;

	/**
	 * Source of profiles, approved sources and hashes.
	 *
	 * @var Policy_Data_Loader
	 */
	private Policy_Data_Loader $data_loader;

	/**
	 * The policy header line this request sent, kept so reassert_policy_header() can restore it.
	 *
	 * @var string
	 */
	private string $sent_policy_line = '';

	/**
	 * $data_loader is the sole seam for how policy input is loaded (GitHub
	 * issue #170) -- defaults to the real wpdb-backed implementation, so
	 * production wiring (Plugin::bootstrap()) never has to pass one
	 * explicitly. Tests inject a Policy_Data_Loader implementation of
	 * their own instead of subclassing this class to override a protected
	 * method, which is exactly the trust-boundary widening #170 asks to
	 * close.
	 *
	 * @param Feature_Gate            $gate        Feature gate.
	 * @param Policy_Data_Loader|null $data_loader Policy input loader; the wpdb-backed loader when null.
	 * @param Audit_Log|null          $audit       Audit log for budget and size warnings.
	 */
	public function __construct(
		Feature_Gate $gate,
		?Policy_Data_Loader $data_loader = null,
		?Audit_Log $audit = null
	) {
		$this->gate        = $gate;
		$this->data_loader = $data_loader ?? new Wpdb_Policy_Data_Loader();
		$this->audit       = $audit;
	}

	// ── Header emission ───────────────────────────────────────────────────────

	/**
	 * Header_Builder's send_headers/login_init/wp_redirect hooks never reach
	 * an ordinary wp-admin page: WordPress fires send_headers only from
	 * WP::main(), the frontend pipeline, which wp-admin never runs. So the
	 * admin surface's policy was never sent, and its "no violations" meant
	 * nothing. admin_init fires on every admin page before any output.
	 * CSP only, deliberately: the other header pillars also skip wp-admin,
	 * and some of them (X-Frame-Options, COOP/COEP) can break admin
	 * features, so extending them there is a separate decision.
	 */
	public function register(): void {
		parent::register();
		add_action( 'admin_init', array( $this, 'emit_admin_header' ), 1 );

		// WordPress 7.1+ core's send_frame_options_header() runs on admin_init
		// and login_init at priority 10 and calls
		// header( "Content-Security-Policy: frame-ancestors 'self';" ), which
		// by default replaces every earlier header of that name -- so an
		// enforced admin policy sent at priority 1 never reached the browser.
		// Report-only was unaffected (different header name). Last on both
		// hooks, put this request's policy back if anything replaced it.
		add_action( 'admin_init', array( $this, 'reassert_policy_header' ), PHP_INT_MAX );
		add_action( 'login_init', array( $this, 'reassert_policy_header' ), PHP_INT_MAX );
	}

	/**
	 * Re-sends this request's policy header if a later header() call with
	 * the same name replaced it (see register()). Added alongside, never
	 * replacing, so the other code's own policy -- core's frame-ancestors
	 * -- still applies too; browsers enforce every policy they receive.
	 *
	 * @return void
	 */
	public function reassert_policy_header(): void {
		if ( '' === $this->sent_policy_line || headers_sent() ) {
			return;
		}

		if ( in_array( $this->sent_policy_line, $this->current_headers(), true ) ) {
			return;
		}

		$this->add_header( $this->sent_policy_line );
	}

	/**
	 * The response headers set so far. A seam for tests, where headers_list()
	 * is always empty under the CLI SAPI.
	 *
	 * @return string[]
	 */
	protected function current_headers(): array {
		return headers_list();
	}

	/**
	 * Sends the admin policy header, except on admin-ajax.php requests.
	 *
	 * Requests to admin-ajax.php also fire admin_init; their responses are JSON
	 * or HTML fragments that never render as a page, so building a policy for each
	 * one would be pure overhead.
	 *
	 * @return void
	 */
	public function emit_admin_header(): void {
		if ( wp_doing_ajax() ) {
			return;
		}
		$this->emit_header();
	}

	/**
	 * Whether a profile's mode means a policy should be sent.
	 *
	 * @param array $profile Policy profile row.
	 * @return bool True unless the profile is disabled.
	 */
	protected function is_profile_active( array $profile ): bool {
		return 'disabled' !== $profile['mode'];
	}

	/**
	 * Builds a profile's policy and sends it as a response header.
	 *
	 * @param array  $profile Policy profile row.
	 * @param string $surface Surface slug.
	 * @return bool True when a header was sent.
	 */
	protected function emit_profile_header( array $profile, string $surface ): bool {
		// REST responses are JSON: they load nothing a policy could govern,
		// and WordPress serves them during parse_request, before
		// send_headers, so this surface's learned policy never applied.
		// Rest_Csp_Header sends a fixed lock-down policy on them instead.
		if ( 'api' === $surface ) {
			return false;
		}

		$policy = $this->build_policy_string( $profile, $surface );
		if ( empty( $policy ) ) {
			return false;
		}

		$is_report_only = ( 'report-only' === $profile['mode'] );
		$header_name    = $this->get_policy_header_name( $is_report_only );

		// Declare the Reporting API endpoint only when explicitly enabled. The default
		// direct report-uri path is intentionally quicker and easier to observe.
		if ( $this->uses_reporting_api() ) {
			foreach ( Reporting_Endpoint::header_lines( $surface ) as $line ) {
				$this->send_header( $line );
			}
		}

		$this->sent_policy_line = $header_name . ': ' . $policy;
		$this->send_header( $this->sent_policy_line );
		Csp_Delivery_Log::record_sent( $surface );
		return true;
	}

	/**
	 * The one place this class calls header(). header() output can't be
	 * observed from the CLI SAPI PHPUnit runs under, so tests override
	 * this to capture exactly what a request would have been sent.
	 *
	 * @param string $line Full header line.
	 * @return void
	 */
	protected function send_header( string $line ): void {
		header( $line );
	}

	/**
	 * Calls header() without replacing a header of the same name, so both apply.
	 * Only reassert_policy_header() uses it. Overridden in tests like
	 * send_header().
	 *
	 * @param string $line Full header line.
	 * @return void
	 */
	protected function add_header( string $line ): void {
		header( $line, false );
	}

	/**
	 * Returns the policy header name: the configured custom name, or the standard enforce or report-only header.
	 *
	 * @param bool $is_report_only Whether the profile is in report-only mode.
	 * @return string Header name.
	 */
	public function get_policy_header_name( bool $is_report_only ): string {
		$custom = self::sanitize_custom_policy_header_name( get_option( 'wp_sam_policy_header_name', '' ) );
		if ( '' !== $custom ) {
			return $custom;
		}

		return $is_report_only ? self::DEFAULT_REPORT_ONLY_HEADER : self::DEFAULT_ENFORCE_HEADER;
	}

	/**
	 * Validates a reporting transport value.
	 *
	 * @param mixed $transport Stored or submitted value.
	 * @return string A known transport, falling back to both.
	 */
	public static function sanitize_reporting_transport( mixed $transport ): string {
		$transport = (string) $transport;
		if ( in_array( $transport, self::get_reporting_transport_options(), true ) ) {
			return $transport;
		}

		// BOTH, not DIRECT: an invalid/corrupt stored value should recover to
		// the safer default (batched report-to for browsers that support it,
		// report-uri retained as a fallback for those that don't), not back
		// to the one-immediate-request-per-violation behaviour a production
		// incident was traced to.
		return self::REPORTING_TRANSPORT_BOTH;
	}

	/**
	 * Lists the allowed reporting transports.
	 *
	 * @return array Transport keys.
	 */
	public static function get_reporting_transport_options(): array {
		return array(
			self::REPORTING_TRANSPORT_DIRECT,
			self::REPORTING_TRANSPORT_API,
			self::REPORTING_TRANSPORT_BOTH,
		);
	}

	/**
	 * Checks whether the configured transport includes the Reporting API.
	 *
	 * @return bool True for the api and both transports.
	 */
	private function uses_reporting_api(): bool {
		return in_array(
			$this->get_reporting_transport(),
			array( self::REPORTING_TRANSPORT_API, self::REPORTING_TRANSPORT_BOTH ),
			true
		);
	}

	/**
	 * Returns the configured reporting transport.
	 *
	 * @return string Transport key.
	 */
	private function get_reporting_transport(): string {
		return self::sanitize_reporting_transport( get_option( 'wp_sam_reporting_transport', self::REPORTING_TRANSPORT_BOTH ) );
	}

	// ── Policy assembly ───────────────────────────────────────────────────────

	/**
	 * Builds the CSP header value for a profile.
	 *
	 * @param array  $profile Policy profile row.
	 * @param string $surface Surface slug.
	 * @return string Header value, or an empty string when the profile cannot be built.
	 */
	public function build_policy_string( array $profile, string $surface ): string {
		$nonce      = Plugin_Nonce_Manager::get_instance_nonce();
		$directives = json_decode( $profile['directives'], true );
		$overrides  = json_decode( $profile['overrides'], true );

		if ( ! is_array( $directives ) ) {
			return '';
		}

		// Merge admin overrides on top of base directives.
		if ( is_array( $overrides ) ) {
			foreach ( $overrides as $dir => $sources ) {
				$directives[ $dir ] = $sources;
			}
		}

		// Strip deprecated/removed directives that must never be emitted (R4).
		// These may have been stored in overrides; removing them here prevents
		// any upgrade path from accidentally re-enabling them.
		$forbidden_found = array_intersect_key( $directives, array_flip( self::FORBIDDEN_DIRECTIVES ) );
		if ( ! empty( $forbidden_found ) ) {
			$directives = array_diff_key( $directives, array_flip( self::FORBIDDEN_DIRECTIVES ) );
			// Surface a warning so admins know the override was silently blocked.
			do_action(
				'wp_sam_forbidden_directive_stripped',
				array_keys( $forbidden_found ),
				$surface
			);
		}

		// Inject nonce into script-src and style-src.
		if ( ! empty( $nonce ) ) {
			foreach ( array( 'script-src', 'script-src-elem', 'style-src', 'style-src-elem' ) as $dir ) {
				if ( isset( $directives[ $dir ] ) && is_array( $directives[ $dir ] ) ) {
					$directives[ $dir ][] = "'nonce-{$nonce}'";
				}
			}
		}

		// Append approved hashes from inventory. Applied to both the base directive
		// and its -elem counterpart (mirrors the nonce injection above): script-src-elem
		// and style-src-elem are always explicitly present (see default_directives()),
		// and per CSP3, once an -elem directive is explicitly set it has exclusive
		// authority over element-level checks -- the base directive is never
		// consulted as a fallback. A hash recorded only under the base directive
		// (Hash_Manager stores 'script-src'/'style-src') would therefore never
		// actually allow the inline block it was approved for.
		//
		// Directives already scoped to attribute context (style-src-attr) apply
		// only to themselves -- there is no "style-src-attr-elem" counterpart.
		// Note: a hash recorded under style-src-attr has no effect unless that
		// directive also carries 'unsafe-hashes' (CSP3 §6.1.2) -- in practice
		// the admin enabling the style_src_attr_unsafe_hashes bypass entry
		// below, or an override. Until then such a token matches nothing, so
		// it's left out of the header entirely rather than spending the byte
		// budget that element hashes (a real inline <script>) need. The
		// inventory row itself is untouched and is emitted again as soon as
		// the surface opts in. Leaving it out never loosens the policy: an
		// attribute directive still always carries EMPTY_CONTENT_HASH_TOKEN
		// (below), so it never ends up empty, and any 'unsafe-inline' on it
		// stays neutralised by that hash source exactly as before.
		$enabled_bypass_flags = json_decode( (string) ( $profile['bypass_flags'] ?? '' ), true );
		$enabled_bypass_flags = is_array( $enabled_bypass_flags ) ? $enabled_bypass_flags : array();
		$attr_hashes_apply    = array();

		$hashes            = $this->load_approved_hashes( $surface );
		$hash_budget_bytes = (int) apply_filters( 'wp_sam_max_hash_token_budget_bytes', self::MAX_HASH_TOKEN_BUDGET_BYTES, $surface );
		$hash_bytes_used   = 0;
		$hashes_dropped    = 0;

		foreach ( $hashes as $hash ) {
			$hash_token = "'{$hash['hash_algo']}-{$hash['hash_value']}'";
			$base_dir   = $hash['directive'];
			$is_attr    = str_ends_with( $base_dir, '-attr' );
			$targets    = $is_attr
				? array( $base_dir )
				: array( $base_dir, $base_dir . '-elem' );

			if ( $is_attr ) {
				$attr_hashes_apply[ $base_dir ] ??= $this->directive_will_have_unsafe_hashes( $directives, $base_dir, $enabled_bypass_flags );
				if ( ! $attr_hashes_apply[ $base_dir ] ) {
					continue;
				}
			}

			// Worst-case byte cost of admitting this hash: the token is
			// appended once per target directive (twice for script-src/
			// style-src, once for the -attr directives), plus one joining
			// space each.
			$token_cost = ( strlen( $hash_token ) + 1 ) * count( $targets );

			if ( $hash_bytes_used + $token_cost > $hash_budget_bytes ) {
				// load_approved_hashes() returns most-recently-seen first,
				// so everything reached here is older -- drop oldest first
				// under budget pressure rather than truncate arbitrarily.
				++$hashes_dropped;
				continue;
			}
			$hash_bytes_used += $token_cost;

			foreach ( $targets as $dir ) {
				if ( isset( $directives[ $dir ] ) && is_array( $directives[ $dir ] ) ) {
					$directives[ $dir ][] = $hash_token;
				}
			}
		}

		if ( $hashes_dropped > 0 ) {
			Csp_Delivery_Log::record_trimmed( $surface );
			$this->log_once_per_hour(
				$surface,
				'hash_budget_exceeded',
				'policy_builder',
				sprintf(
					'Dropped %1$d least-recently-seen approved hash(es) for surface "%2$s" to keep the emitted header under the safety byte budget. This usually means csp_hash_inventory is growing unbounded for this surface -- check for an inline script/style whose content varies every request and never matches Hash_Manager\'s exact-content dedup.',
					$hashes_dropped,
					$surface
				),
				'warning'
			);
		}

		// When strict-dynamic is active, host-based allowlists in script-src(-elem) are
		// silently ignored by browsers (CSP3 §8.2). Suppress them to avoid misleading
		// noise. strict-dynamic must be added to script-src-elem as well as script-src:
		// script-src-elem is always explicitly present (see default_directives()), and
		// once it's set it has exclusive authority over <script> element checks -- a
		// strict-dynamic on script-src alone never reaches element-level enforcement,
		// so dynamically-inserted same-origin scripts (e.g. WP core's own
		// zxcvbn-async.js password-strength loader) are blocked even with
		// strict-dynamic "enabled".
		$skip_host_sources_for = array();
		if ( ! empty( $profile['strict_dynamic'] ) && $this->gate->is_allowed( 'strict_dynamic' ) ) {
			foreach ( array( 'script-src', 'script-src-elem' ) as $dir ) {
				if ( isset( $directives[ $dir ] ) && ! in_array( "'strict-dynamic'", $directives[ $dir ], true ) ) {
					$directives[ $dir ][] = "'strict-dynamic'";
				}
				$skip_host_sources_for[] = $dir;
			}
		}

		// Append approved source hosts from inventory.
		// FIX: use sanitize_text_field() not esc_attr() -- esc_attr() encodes
		// characters such as & that are invalid in HTTP header values.
		// FIX: prefix each host with its captured scheme (source_scheme, default
		// https) instead of emitting a bare host. A scheme-less CSP source token
		// matches that host on any scheme, including plain http; source_scheme
		// was already captured and stored at proposal time but never read back
		// out here, so every approved source silently lost its scheme.
		$sources = $this->load_approved_sources( $surface );
		foreach ( $sources as $src ) {
			$dir = $src['directive'];
			if ( in_array( $dir, $skip_host_sources_for, true ) ) {
				continue; // Host allowlists ignored when strict-dynamic is present.
			}
			if ( isset( $directives[ $dir ] ) && is_array( $directives[ $dir ] ) ) {
				$host   = sanitize_text_field( (string) $src['source_host'] );
				$scheme = strtolower( sanitize_text_field( (string) ( $src['source_scheme'] ?? '' ) ) );
				if ( Same_Origin_Source::SCHEME === $scheme ) {
					// An exact file on this site: current origin + path, never
					// 'self' (see Same_Origin_Source). Empty when the path is
					// no longer one that may be emitted.
					$expression = Same_Origin_Source::expression( $host );
					if ( '' !== $expression ) {
						$directives[ $dir ][] = $expression;
					}
					continue;
				}
				if ( '' === $scheme ) {
					$scheme = 'https';
				}
				$directives[ $dir ][] = "{$scheme}://{$host}";
			}
		}

		// sandbox is a document directive that browsers ignore in CSP-Report-Only and in
		// <meta http-equiv>. Only emit it in enforce mode. A null value means disabled.
		$is_report_only = ( 'report-only' === $profile['mode'] );
		if ( $is_report_only || ! isset( $directives['sandbox'] ) || null === $directives['sandbox'] ) {
			unset( $directives['sandbox'] );
		}

		// upgrade-insecure-requests has no effect on a policy delivered via the
		// Content-Security-Policy-Report-Only header -- browsers ignore it there,
		// same as sandbox above. Strip it in report-only mode rather than emit a
		// directive that does nothing and reads as misleading noise to an admin
		// or a CSP linter reviewing the header.
		if ( $is_report_only ) {
			unset( $directives['upgrade-insecure-requests'] );
		}

		// Per-surface "Bypass Best Practices" toggles (Profiles tab). See
		// BYPASS_CATALOG's docblock: entries span low through high risk,
		// but every one is individually reasoned about and requires this
		// explicit per-surface opt-in -- nothing here is ever automatic.
		// $enabled_bypass_flags is decoded above, before the hash loop.
		foreach ( self::BYPASS_CATALOG as $flag => $entry ) {
			if ( ! in_array( $flag, $enabled_bypass_flags, true ) ) {
				continue;
			}
			$dir = $entry['directive'];
			if ( isset( $directives[ $dir ] ) && is_array( $directives[ $dir ] ) && ! in_array( $entry['token'], $directives[ $dir ], true ) ) {
				$directives[ $dir ][] = $entry['token'];
			}
		}

		// Always allow an empty inline attribute value -- see
		// EMPTY_CONTENT_HASH_TOKEN's docblock. Unconditional (not gated by
		// the BYPASS_CATALOG loop above): this doesn't turn on
		// 'unsafe-hashes' by itself, it only ever takes effect once a
		// surface's own opt-in for that has, same as any other captured
		// attribute hash.
		foreach ( array( 'script-src-attr', 'style-src-attr' ) as $attr_dir ) {
			if ( isset( $directives[ $attr_dir ] ) && is_array( $directives[ $attr_dir ] )
				&& ! in_array( self::EMPTY_CONTENT_HASH_TOKEN, $directives[ $attr_dir ], true )
			) {
				$directives[ $attr_dir ][] = self::EMPTY_CONTENT_HASH_TOKEN;
			}
		}

		// The per-surface Trusted Types toggle (Profiles tab) sets require-trusted-types-for
		// 'script' -- the one value this plugin's admin UI actually offers. An admin
		// wanting named policies or 'default'/'*' can still reach them via overrides.
		if ( ! empty( $profile['trusted_types'] ) ) {
			$directives['require-trusted-types-for'] = array( "'script'" );
		}

		// Trusted Types directives (require-trusted-types-for, trusted-types) are disabled
		// when their value list is empty. NOTE: unlike an earlier version of this comment
		// claimed, they are NOT forced into report-only regardless of surface mode -- they
		// are ordinary entries in $directives like everything else, so on an enforce-mode
		// surface they are serialised into the real, blocking Content-Security-Policy header
		// (confirmed by reading emit_profile_header()/get_policy_header_name(), which choose
		// the header name from $profile['mode'] alone, with no directive-specific carve-out).
		// Flagged in docs/security-controls-inventory.md's Trusted Types section (issue #162)
		// rather than silently fixed here, since forcing an always-report-only Trusted Types
		// posture on an enforce-mode surface would need real changes (e.g. a second,
		// supplementary Content-Security-Policy-Report-Only header carrying only these two
		// directives) -- a deliberate product decision, not a drive-by comment correction.
		$trusted_types_enabled = ! empty( $directives['require-trusted-types-for'] )
			&& is_array( $directives['require-trusted-types-for'] );
		if ( ! $trusted_types_enabled ) {
			unset( $directives['require-trusted-types-for'] );
		}
		// trusted-types is independent of require-trusted-types-for and stripped
		// on its own empty check: emitting it with no policy names is at best
		// meaningless and at worst reads as "trusted-types 'none'" -- neither is
		// what an admin who only enabled require-trusted-types-for intended.
		if ( empty( $directives['trusted-types'] ) || ! is_array( $directives['trusted-types'] ) ) {
			unset( $directives['trusted-types'] );
		}

		// Append direct reporting by default. Reporting API is opt-in because some
		// browsers ignore report-uri when report-to is present, which delays learning.
		$reporting_transport = $this->get_reporting_transport();
		if ( self::REPORTING_TRANSPORT_API !== $reporting_transport ) {
			$directives['report-uri'] = array( Reporting_Endpoint::url_for_surface( $surface ) );
		}
		if ( in_array( $reporting_transport, array( self::REPORTING_TRANSPORT_API, self::REPORTING_TRANSPORT_BOTH ), true ) ) {
			$directives['report-to'] = array( Reporting_Endpoint::GROUP_NAME );
		}

		$directives = $this->normalize_none_sources( $directives );

		// Serialise: each directive becomes "name src1 src2 src3".
		// An empty source list (e.g. upgrade-insecure-requests) serialises to just
		// the directive name, which is the correct form for boolean directives.
		$parts = array();
		foreach ( $directives as $directive => $sources_list ) {
			if ( ! is_array( $sources_list ) ) {
				continue;
			}
			$sources_list = array_unique( array_filter( $sources_list ) );
			$parts[]      = trim( $directive . ' ' . implode( ' ', $sources_list ) );
		}

		$policy = implode( '; ', $parts );

		// Last-resort safety net: even after the hash budget above, an
		// unusually large admin override or approved-source list could
		// still push the policy past common web-server response-header
		// field limits. Emitting no header for this surface/request is
		// strictly safer than risking the entire response being rejected
		// by the web server.
		$max_policy_bytes = (int) apply_filters( 'wp_sam_max_policy_string_bytes', self::MAX_POLICY_STRING_BYTES, $surface );
		if ( strlen( $policy ) > $max_policy_bytes ) {
			$this->log_once_per_hour(
				$surface,
				'policy_too_large',
				'policy_builder',
				sprintf(
					'Refused to emit a %1$d-byte Content-Security-Policy header for surface "%2$s" -- exceeds the %3$d-byte safety ceiling even after hash pruning. No CSP header was sent for this request rather than risk the web server rejecting the entire response.',
					strlen( $policy ),
					$surface,
					$max_policy_bytes
				),
				'error'
			);
			return '';
		}

		return $policy;
	}

	/**
	 * Logs an audit event at most once per rolling hour, per surface+event
	 * combination. build_policy_string() runs on every request, so without
	 * this a surface stuck over budget (e.g. while csp_hash_inventory works
	 * through Hash_Manager::prune_stale_by_age()'s age-based cleanup) would
	 * write one audit_log row and one error_log line per pageview --
	 * confirmed in production, 2026-08-19: two near-identical
	 * hash_budget_exceeded rows five minutes apart from two ordinary page
	 * loads. Uses a transient counter rather than a DB query so the check
	 * stays cheap on every request while a surface is over budget --
	 * exactly the situation already generating the most load.
	 *
	 * @param string $surface   Surface slug.
	 * @param string $event     Audit event name.
	 * @param string $component Audit component name.
	 * @param string $detail    Audit message.
	 * @param string $severity  Audit severity.
	 * @return void
	 */
	private function log_once_per_hour( string $surface, string $event, string $component, string $detail, string $severity ): void {
		if ( null === $this->audit ) {
			return;
		}

		$key = 'wp_sam_policy_log_' . $event . '_' . $surface . '_' . gmdate( 'YmdH' );
		if ( get_transient( $key ) ) {
			return;
		}

		set_transient( $key, 1, HOUR_IN_SECONDS );
		$this->audit->log( $component, $event, $detail, $severity );
	}

	/**
	 * Removes 'none' from any directive that also lists other sources.
	 *
	 * @param array $directives Directives keyed by name.
	 * @return array Cleaned directives.
	 */
	private function normalize_none_sources( array $directives ): array {
		foreach ( $directives as $directive => $sources_list ) {
			if ( ! is_array( $sources_list ) || count( array_filter( $sources_list ) ) < 2 ) {
				continue;
			}

			$without_none = array_values(
				array_filter(
					$sources_list,
					static fn ( mixed $source ): bool => "'none'" !== (string) $source
				)
			);

			if ( count( $without_none ) !== count( $sources_list ) && ! empty( $without_none ) ) {
				$directives[ $directive ] = $without_none;
			}
		}

		return $directives;
	}

	/**
	 * Whether $directive will carry 'unsafe-hashes' in the emitted policy:
	 * already present in the profile/override source list (keywords match
	 * case-insensitively), or added later in build_policy_string() by an
	 * enabled BYPASS_CATALOG entry for that directive. Only when it will do
	 * attribute-context hashes for that directive take effect (CSP3 §6.1.2).
	 *
	 * @param array  $directives           Directives keyed by name.
	 * @param string $directive            Directive to check.
	 * @param array  $enabled_bypass_flags BYPASS_CATALOG flags enabled for this surface.
	 * @return bool
	 */
	private function directive_will_have_unsafe_hashes( array $directives, string $directive, array $enabled_bypass_flags ): bool {
		if ( ! isset( $directives[ $directive ] ) || ! is_array( $directives[ $directive ] ) ) {
			return false;
		}

		foreach ( $directives[ $directive ] as $source ) {
			if ( is_string( $source ) && 0 === strcasecmp( trim( $source ), "'unsafe-hashes'" ) ) {
				return true;
			}
		}

		foreach ( self::BYPASS_CATALOG as $flag => $entry ) {
			if ( $directive === $entry['directive'] && "'unsafe-hashes'" === $entry['token'] && in_array( $flag, $enabled_bypass_flags, true ) ) {
				return true;
			}
		}

		return false;
	}

	// ── Policy input (delegated to $data_loader; see class docblock and
	// Policy_Data_Loader's own for why this is the sole seam) ───────────────

	/**
	 * Loads the policy profile for a surface from the data loader.
	 *
	 * Final because load_profile() is Header_Builder's own abstract
	 * contract (must stay at least protected to satisfy it) -- final
	 * closes the one remaining subclass-override seam GitHub issue #170
	 * objects to, without narrowing the visibility Header_Builder requires.
	 *
	 * @param string $surface Surface slug.
	 * @return array|null Profile row, or null when none exists.
	 */
	final protected function load_profile( string $surface ): ?array {
		return $this->data_loader->load_profile( $surface );
	}

	/**
	 * Loads the approved hashes for a surface from the data loader.
	 *
	 * @param string $surface Surface slug.
	 * @return array Approved hashes.
	 */
	private function load_approved_hashes( string $surface ): array {
		return $this->data_loader->load_approved_hashes( $surface );
	}

	/**
	 * Loads the approved sources for a surface from the data loader.
	 *
	 * @param string $surface Surface slug.
	 * @return array Approved sources.
	 */
	private function load_approved_sources( string $surface ): array {
		return $this->data_loader->load_approved_sources( $surface );
	}
}
