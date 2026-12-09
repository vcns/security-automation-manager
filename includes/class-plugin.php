<?php
/**
 * Central plugin orchestrator.
 * Bootstraps every module, registers REST routes, and wires WordPress hooks.
 *
 * The WordPress.org build runs as a complete local plugin. Commercial service
 * integrations, if any, live outside this submitted package.
 *
 * @package WP_SAM
 */

declare( strict_types=1 );

namespace WP_SAM;

use WP_SAM\Admin\Admin_UI;
use WP_SAM\CSP\Client_Side_Media_Guard;
use WP_SAM\CSP\Conflict_Detector;
use WP_SAM\CSP\Delivered_Policy_Check;
use WP_SAM\CSP\Hash_Manager;
use WP_SAM\CSP\Learning_Window;
use WP_SAM\CSP\Nonce_Manager;
use WP_SAM\CSP\Page_Cache_Purger;
use WP_SAM\CSP\Policy_Builder;
use WP_SAM\CSP\Rest_Csp_Header;
use WP_SAM\CSP\Scheduler;
use WP_SAM\CSP\Violation_Reporter;
use WP_SAM\Intelligence\Account_Integrity_Recorder;
use WP_SAM\Intelligence\Agents_Rules_Store;
use WP_SAM\Intelligence\Asn_Lookup_Store;
use WP_SAM\Intelligence\Custom_Rule_Store;
use WP_SAM\Intelligence\Detector_Engine;
use WP_SAM\Intelligence\Detector_Policy_Store;
use WP_SAM\Intelligence\Detector_Registry;
use WP_SAM\Intelligence\Detectors\Ads_Txt_Detector;
use WP_SAM\Intelligence\Detectors\Agents_Compliance_Detector;
use WP_SAM\Intelligence\Detectors\Agents_Txt_Detector;
use WP_SAM\Intelligence\Detectors\App_Ads_Txt_Detector;
use WP_SAM\Intelligence\Detectors\Custom_Rule_Detector;
use WP_SAM\Intelligence\Detectors\Header_Consistency_Detector;
use WP_SAM\Intelligence\Detectors\Honeypath_Detector;
use WP_SAM\Intelligence\Detectors\Http_Method_Detector;
use WP_SAM\Intelligence\Detectors\Humans_Txt_Detector;
use WP_SAM\Intelligence\Detectors\Login_Cookie_Consistency_Detector;
use WP_SAM\Intelligence\Detectors\Mta_Sts_Txt_Detector;
use WP_SAM\Intelligence\Detectors\Traffic_Advice_Detector;
use WP_SAM\Intelligence\Detectors\Robots_Compliance_Detector;
use WP_SAM\Intelligence\Detectors\Robots_Txt_Detector;
use WP_SAM\Intelligence\Detectors\Security_Txt_Detector;
use WP_SAM\Intelligence\Detectors\Tor_Exit_Detector;
use WP_SAM\Intelligence\Event_Store;
use WP_SAM\Intelligence\Change_Attribution_Recorder;
use WP_SAM\Intelligence\Change_Log_Store;
use WP_SAM\Intelligence\Exception_Scheduler;
use WP_SAM\Intelligence\Geo_Ip_Store;
use WP_SAM\Intelligence\Honeypath_Store;
use WP_SAM\Intelligence\Identity_Resolver;
use WP_SAM\Intelligence\Ip_Rule_Store;
use WP_SAM\Intelligence\Network_Intelligence_Resolver;
use WP_SAM\Intelligence\Network_Rule_Store;
use WP_SAM\Intelligence\Rate_Limiter;
use WP_SAM\Intelligence\Request_Observer;
use WP_SAM\Intelligence\Robots_Rules_Store;
use WP_SAM\Intelligence\Scanner_Identity_Store;
use WP_SAM\Intelligence\Scanner_Vendor_Store;
use WP_SAM\Intelligence\Tor_Exit_List_Store;
use WP_SAM\Intelligence\Traffic_Block_Store;
use WP_SAM\Intelligence\Traffic_Guard;
use WP_SAM\Intelligence\Traffic_Policy_Store;
use WP_SAM\Intelligence\Well_Known_File_Server;
use WP_SAM\Modules\Audit_Log;
use WP_SAM\Modules\Feature_Gate;
use WP_SAM\Rest\Admin_Controller;
use WP_SAM\Security\Cache_Control_Builder;
use WP_SAM\Security\Cross_Origin_Embedder_Policy_Builder;
use WP_SAM\Security\Cross_Origin_Opener_Policy_Builder;
use WP_SAM\Security\Cross_Origin_Resource_Policy_Builder;
use WP_SAM\Security\Dependency_Governance_Builder;
use WP_SAM\Security\Dependency_Integrity_Monitor;
use WP_SAM\Security\Pinned_Dependency_Checker;
use WP_SAM\Security\Information_Masking_Builder;
use WP_SAM\Security\Internal_Script_Integrity_Builder;
use WP_SAM\Security\Permissions_Policy_Builder;
use WP_SAM\Security\Referrer_Policy_Builder;
use WP_SAM\Security\Reverse_Tabnabbing_Builder;
use WP_SAM\Security\Strict_Transport_Security_Builder;
use WP_SAM\Security\X_Content_Type_Options_Builder;
use WP_SAM\Security\X_Frame_Options_Builder;
use WP_SAM\Security\X_Permitted_Cross_Domain_Policies_Builder;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Boots the plugin and holds the shared module instances.
 */
final class Plugin {

	/**
	 * The single plugin instance, created by instance().
	 *
	 * @var Plugin|null
	 */
	private static ?Plugin $instance = null;

	// Shared module instances (read by Admin_UI and other consumers).
	// Nullable compatibility hooks for legacy or future optional integrations.

	/**
	 * Entitlement store, populated only by a commercial-services extension.
	 *
	 * @var object|null
	 */
	public ?object $entitlements = null;
	/**
	 * Checkout service, populated only by a commercial-services extension.
	 *
	 * @var object|null
	 */
	public ?object $checkout = null;
	/**
	 * Feature gate that decides which features this site can use.
	 *
	 * @var Feature_Gate
	 */
	public Feature_Gate $gate;
	/**
	 * Audit log shared by all modules.
	 *
	 * @var Audit_Log
	 */
	public Audit_Log $audit;
	/**
	 * Per-request CSP nonce manager.
	 *
	 * @var Nonce_Manager
	 */
	public Nonce_Manager $nonce_manager;
	/**
	 * HTTP-01 ACME challenge responder.
	 *
	 * @var Certificates\Challenge_Http
	 */
	public Certificates\Challenge_Http $cert_http;
	/**
	 * TLS certificate manager.
	 *
	 * @var Certificates\Certificate_Manager
	 */
	public Certificates\Certificate_Manager $cert_manager;
	/**
	 * Cron wiring for certificate issue and renewal.
	 *
	 * @var Certificates\Renewal_Scheduler
	 */
	public Certificates\Renewal_Scheduler $cert_schedule;
	/**
	 * Content-Security-Policy header builder.
	 *
	 * @var Policy_Builder
	 */
	public Policy_Builder $policy_builder;
	/**
	 * X-Frame-Options header builder.
	 *
	 * @var X_Frame_Options_Builder
	 */
	public X_Frame_Options_Builder $x_frame_options_builder;
	/**
	 * X-Content-Type-Options header builder.
	 *
	 * @var X_Content_Type_Options_Builder
	 */
	public X_Content_Type_Options_Builder $x_content_type_options_builder;
	/**
	 * Builder that removes headers disclosing the server stack or hostname.
	 *
	 * @var Information_Masking_Builder
	 */
	public Information_Masking_Builder $information_masking_builder;
	/**
	 * Cache-Control header builder.
	 *
	 * @var Cache_Control_Builder
	 */
	public Cache_Control_Builder $cache_control_builder;
	/**
	 * Referrer-Policy header builder.
	 *
	 * @var Referrer_Policy_Builder
	 */
	public Referrer_Policy_Builder $referrer_policy_builder;
	/**
	 * Permissions-Policy header builder.
	 *
	 * @var Permissions_Policy_Builder
	 */
	public Permissions_Policy_Builder $permissions_policy_builder;
	/**
	 * Strict-Transport-Security (HSTS) header builder.
	 *
	 * @var Strict_Transport_Security_Builder
	 */
	public Strict_Transport_Security_Builder $strict_transport_security_builder;
	/**
	 * Builder that adds rel="noopener" to links opening a new browsing context.
	 *
	 * @var Reverse_Tabnabbing_Builder
	 */
	public Reverse_Tabnabbing_Builder $reverse_tabnabbing_builder;
	/**
	 * Builder that inventories and governs third-party script and stylesheet origins.
	 *
	 * @var Dependency_Governance_Builder
	 */
	public Dependency_Governance_Builder $dependency_governance_builder;
	/**
	 * Cross-Origin-Resource-Policy header builder.
	 *
	 * @var Cross_Origin_Resource_Policy_Builder
	 */
	public Cross_Origin_Resource_Policy_Builder $cross_origin_resource_policy_builder;
	/**
	 * X-Permitted-Cross-Domain-Policies header builder.
	 *
	 * @var X_Permitted_Cross_Domain_Policies_Builder
	 */
	public X_Permitted_Cross_Domain_Policies_Builder $x_permitted_cross_domain_policies_builder;
	/**
	 * Cross-Origin-Opener-Policy header builder.
	 *
	 * @var Cross_Origin_Opener_Policy_Builder
	 */
	public Cross_Origin_Opener_Policy_Builder $cross_origin_opener_policy_builder;
	/**
	 * Cross-Origin-Embedder-Policy header builder.
	 *
	 * @var Cross_Origin_Embedder_Policy_Builder
	 */
	public Cross_Origin_Embedder_Policy_Builder $cross_origin_embedder_policy_builder;
	/**
	 * Builder that adds Subresource Integrity to first-party scripts and stylesheets.
	 *
	 * @var Internal_Script_Integrity_Builder
	 */
	public Internal_Script_Integrity_Builder $internal_script_integrity_builder;
	/**
	 * CSP learning window, shared with the violation reporter.
	 *
	 * @var Learning_Window
	 */
	private Learning_Window $learning_window;

	/**
	 * Hash manager exposed publicly so Scheduler can retrieve captured hashes
	 * after a request-time capture pass.
	 *
	 * @var Hash_Manager
	 */
	public Hash_Manager $hash_manager;

	/**
	 * Private so the plugin can only be booted through instance().
	 */
	private function __construct() {}

	/**
	 * Whether uninstall.php is running for this plugin in the current request.
	 *
	 * `wp plugin uninstall --deactivate` loads the plugin, deactivates it and
	 * includes uninstall.php in one process, so callbacks registered at boot
	 * still run afterwards -- on `shutdown` in particular. Anything that
	 * writes there must check this first, or it recreates data uninstall.php
	 * has just removed. (wp-admin's Delete runs uninstall.php only once the
	 * plugin is inactive, so its hooks are never registered there.)
	 *
	 * @return bool
	 */
	public static function is_being_uninstalled(): bool {
		return defined( 'WP_UNINSTALL_PLUGIN' ) && plugin_basename( WP_SAM_FILE ) === WP_UNINSTALL_PLUGIN;
	}

	/**
	 * Returns the single plugin instance, creating it on first use.
	 *
	 * @return self The plugin singleton.
	 */
	public static function instance(): self {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	/**
	 * Loads translations, upgrades the database schema when needed, and boots the plugin services.
	 *
	 * @return void
	 */
	public function init(): void {
		$this->load_textdomain();
		$this->maybe_upgrade_db();
		$this->bootstrap();
	}

	// ── Text domain ───────────────────────────────────────────────────────────

	/**
	 * Loads the bundled translations on the GitHub distribution channel.
	 *
	 * WordPress.org loads translations for hosted plugins itself, so nothing is done there.
	 *
	 * @return void
	 */
	private function load_textdomain(): void {
		// WordPress core auto-loads translations for WordPress.org-hosted plugins
		// (matched by slug against the wp.org translation API) since 4.6 -- calling
		// this there is discouraged/redundant. The GitHub-channel build isn't
		// installed from wp.org, so that automatic loading never applies to it;
		// it still needs this call to load its own bundled languages/ directory.
		if ( 'github' !== WP_SAM_DISTRIBUTION_CHANNEL ) {
			return;
		}
		// phpcs:ignore PluginCheck.CodeAnalysis.DiscouragedFunctions.load_plugin_textdomainFound -- only reached on the GitHub channel, which is not served by wordpress.org language packs.
		load_plugin_textdomain(
			'vcns-security-automation-manager',
			false,
			dirname( plugin_basename( WP_SAM_FILE ) ) . '/languages'
		);
	}

	// ── DB migration gate ─────────────────────────────────────────────────────

	/**
	 * Runs the activator when the schema needs bringing up to date.
	 *
	 * That is when the stored schema version is older than the code, when
	 * wp_sam_schema_verified_version does not match the current version, or,
	 * on admin requests only, when any plugin table is missing.
	 *
	 * A downgrade is detected first and never runs the activator (see Rollback_Guard).
	 *
	 * @return void
	 */
	private function maybe_upgrade_db(): void {
		$installed = (int) get_option( 'wp_sam_db_version', 0 );

		// Older plugin code running against a database a newer version
		// already migrated -- Activator::activate() must never run here
		// (see Rollback_Guard's docblock for why). Every other branch below
		// assumes $installed <= WP_SAM_DB_VERSION, so this check comes first
		// and returns before any of them can run.
		if ( 'downgrade_detected' === Rollback_Guard::schema_state() ) {
			Rollback_Guard::record_downgrade_detected( $installed, (int) WP_SAM_DB_VERSION );
			return;
		}
		Rollback_Guard::clear_downgrade_flag_if_resolved();

		$verified = (string) get_option( 'wp_sam_schema_verified_version', '' );
		if (
			$installed < (int) WP_SAM_DB_VERSION
			|| (string) WP_SAM_DB_VERSION !== $verified
			|| ( is_admin() && ! empty( Activator::get_missing_table_names() ) )
		) {
			if ( $installed < (int) WP_SAM_DB_VERSION ) {
				Rollback_Guard::snapshot_before_migration( $installed, (int) WP_SAM_DB_VERSION );
			}
			Activator::activate();
			Activator::mark_schema_verified();
		}
	}

	// ── Module bootstrap ──────────────────────────────────────────────────────

	/**
	 * Builds the core services and registers their WordPress hooks.
	 *
	 * @return void
	 */
	private function bootstrap(): void {
		// Always-available core services.
		$this->audit = new Audit_Log();

		// Commercial service wiring (entitlements, checkout) is entirely
		// extension-owned -- see includes/extensions/, physically absent
		// from the WordPress.org build. This file has no knowledge of
		// either service's implementing class by name; a listening
		// extension populates $this->entitlements/$this->checkout itself
		// (both remain public, nullable, generic properties for exactly
		// this purpose). Neither is ever populated when no such extension
		// is loaded, so Feature_Gate runs in its free-tier posture exactly
		// as it did before this existed.
		do_action( 'wp_sam_register_commercial_services', $this );

		$this->gate = new Feature_Gate( $this->entitlements );

		// Automation mode registry: the three free modes are registered
		// here; any paid mode is registered only by a loaded extension
		// (see includes/extensions/, physically absent from the
		// WordPress.org build) hooking wp_sam_register_automation_modes --
		// this file has no knowledge of what, if anything, does. See
		// Automation_Mode_Registry's own docblock for why this is the
		// actual compliance boundary, not a channel or entitlement check.
		// Deferred to `init`: bootstrap() itself runs on `plugins_loaded`,
		// which fires before `init`, and register_defaults() translates
		// each mode's label immediately on registration -- calling __()
		// that early trips WordPress's "_load_textdomain_just_in_time
		// called incorrectly" notice on every single request. Every actual
		// consumer of this registry (admin pages, admin-post handlers,
		// AJAX handlers, REST routes) already runs well after `init`, so
		// registering there instead changes no behaviour.
		add_action( 'init', array( $this, 'register_automation_modes' ) );

		// Detector registry: the core detector families (see
		// Detector_Registry::register_defaults()) plus whatever a loaded
		// extension adds via wp_sam_register_detectors. Deferred to `init`
		// for the same reason as register_automation_modes above --
		// register_detectors() itself does no translation, but the deferral
		// keeps both registries on the same, well-understood lifecycle
		// rather than one running earlier than the other for no functional
		// reason.
		add_action( 'init', array( $this, 'register_detectors' ) );

		$this->nonce_manager                             = new Nonce_Manager( $this->gate );
		$this->policy_builder                            = new Policy_Builder( $this->gate, null, $this->audit );
		$this->x_frame_options_builder                   = new X_Frame_Options_Builder();
		$this->x_content_type_options_builder            = new X_Content_Type_Options_Builder();
		$this->information_masking_builder               = new Information_Masking_Builder();
		$this->cache_control_builder                     = new Cache_Control_Builder();
		$this->referrer_policy_builder                   = new Referrer_Policy_Builder();
		$this->permissions_policy_builder                = new Permissions_Policy_Builder();
		$this->strict_transport_security_builder         = new Strict_Transport_Security_Builder();
		$this->reverse_tabnabbing_builder                = new Reverse_Tabnabbing_Builder();
		$this->dependency_governance_builder             = new Dependency_Governance_Builder();
		$this->cross_origin_resource_policy_builder      = new Cross_Origin_Resource_Policy_Builder();
		$this->x_permitted_cross_domain_policies_builder = new X_Permitted_Cross_Domain_Policies_Builder();
		$this->cross_origin_opener_policy_builder        = new Cross_Origin_Opener_Policy_Builder();
		$this->cross_origin_embedder_policy_builder      = new Cross_Origin_Embedder_Policy_Builder();
		$this->internal_script_integrity_builder         = new Internal_Script_Integrity_Builder();
		$this->learning_window                           = new Learning_Window();

		// Hash manager: instantiated here so Scheduler can read captured_hashes
		// after the request-time buffer pass, and so the public property is
		// always available to other modules.
		$this->hash_manager = new Hash_Manager( $this->audit, $this->gate );

		// Register CSP and simple pillar header emission on all request types.
		$this->nonce_manager->register();
		$this->policy_builder->register();
		( new Rest_Csp_Header() )->register();
		( new Client_Side_Media_Guard() )->register();
		$this->x_frame_options_builder->register();
		$this->x_content_type_options_builder->register();
		$this->information_masking_builder->register();
		$this->cache_control_builder->register();
		$this->referrer_policy_builder->register();
		$this->permissions_policy_builder->register();
		$this->strict_transport_security_builder->register();
		$this->reverse_tabnabbing_builder->register();
		$this->dependency_governance_builder->register();
		$this->cross_origin_resource_policy_builder->register();
		$this->x_permitted_cross_domain_policies_builder->register();
		$this->cross_origin_opener_policy_builder->register();
		$this->cross_origin_embedder_policy_builder->register();
		$this->internal_script_integrity_builder->register();

		// Request Observation Framework (Layer 3: Continuous Intelligence).
		// Runs on every request, all four surfaces, same as the header
		// pillars above -- see Request_Observer's own docblock for the hook
		// combination. On the empty Detector_Registry every build ships with
		// until an extension (or a future in-core Phase 3C detector family)
		// registers something, this observes every request but records
		// nothing. Identity_Resolver/Scanner_Identity_Store (Phase 3D) run
		// unconditionally alongside it -- see Request_Observer's docblock.
		//
		// Traffic_Block_Store is shared with Traffic_Guard below (Phase 4B):
		// a detector match configured to 'enforce' and a rate-limit
		// violation both write into the same table, so Traffic_Guard's
		// existing progressive-response enforcement is automatically
		// detector-family-aware with no separate blocking path -- see
		// Request_Observer's own docblock.
		$traffic_block_store = new Traffic_Block_Store();

		( new Request_Observer(
			new Detector_Engine( new Detector_Policy_Store() ),
			new Event_Store(),
			new Identity_Resolver( new Scanner_Vendor_Store() ),
			new Scanner_Identity_Store(),
			new Network_Intelligence_Resolver( new Tor_Exit_List_Store(), new Asn_Lookup_Store(), new Geo_Ip_Store() ),
			$traffic_block_store
		) )->register();

		// Traffic Controls (Phase 3E). Every surface seeds in 'observe'
		// mode (Activator::seed_default_traffic_policies()), so this never
		// blocks anything until an administrator explicitly promotes a
		// surface to 'enforce' -- see Traffic_Guard's own docblock for the
		// full default-safety design.
		( new Traffic_Guard(
			new Traffic_Policy_Store(),
			new Ip_Rule_Store(),
			$traffic_block_store,
			new Rate_Limiter(),
			new Network_Rule_Store(),
			new Network_Intelligence_Resolver( new Tor_Exit_List_Store(), new Asn_Lookup_Store(), new Geo_Ip_Store() )
		) )->register();

		// Change Attribution (Phase 3F). Records real plugin/theme/core
		// change history for Drift_Scanner to correlate drift against --
		// kept entirely separate from Learning_Window's own, narrower
		// hooks so this can never change its CSP-source-learning
		// behaviour. See Change_Attribution_Recorder's own docblock.
		( new Change_Attribution_Recorder( new Change_Log_Store() ) )->register();

		// Integrity Monitoring (Phase 3J, §16): new administrator accounts
		// and role escalations to administrator, written into the same
		// Change_Log_Store as the change-attribution recorder above -- see
		// Account_Integrity_Recorder's own docblock for what §16 signals
		// this covers and which it deliberately doesn't.
		( new Account_Integrity_Recorder( new Change_Log_Store() ) )->register();

		// Register output-buffering hooks to capture inline blocks for hashing.
		// Must be registered after nonce_manager so nonce tags are already
		// stamped before the buffer captures them (and can be skipped).
		$this->hash_manager->register();
		$this->learning_window->register();

		// REST API: violation reporting and privileged admin endpoints.
		add_action( 'rest_api_init', array( $this, 'register_rest_routes' ) );

		// WP Cron: daily policy rescan.
		( new Scheduler( $this->audit ) )->register();

		// Page caches keep the header a page was stored with. Clear them
		// when the frontend policy changes, then check what visitors
		// actually receive. Registered on every request: an automatic
		// decision can change the policy from a violation report.
		( new Page_Cache_Purger( null, null, $this->audit ) )->register();
		( new Delivered_Policy_Check( null, null, $this->audit ) )->register();

		// WP Cron: daily exception expiry check + upcoming-expiry
		// notification (GitHub issue #177).
		( new Exception_Scheduler() )->register();

		// WP Cron: daily re-hash of each pinned third-party file, flagging
		// a vendor-side change as drift for the administrator to review.
		( new Pinned_Dependency_Checker( $this->audit ) )->register();

		// ACME certificate automation: http-01 responder runs on every request
		// (the CA's validation fetch is an anonymous front-end GET); the
		// manager, cron hooks, and renewal check ride the same bootstrap.
		$cert_store          = new Certificates\Certificate_Store();
		$this->cert_http     = new Certificates\Challenge_Http();
		$this->cert_manager  = new Certificates\Certificate_Manager(
			$cert_store,
			$this->cert_http,
			new Certificates\Deployer( $this->audit ),
			$this->audit
		);
		$this->cert_schedule = new Certificates\Renewal_Scheduler( $this->cert_manager );
		$this->cert_http->register();
		$this->cert_schedule->register();

		// Well-known files an administrator saved on Control → Traffic
		// Controls → Network Intelligence → Well-Known Files. Answered on
		// every request, like the http-01 responder above; nothing is read
		// unless the request's path is one of those files.
		( new Well_Known_File_Server() )->register();

		// Conflict detection runs once per admin pageload.
		if ( is_admin() ) {
			( new Conflict_Detector( $this->audit ) )->register();
			( new Dependency_Integrity_Monitor( $this->audit ) )->register();
		}

		// Admin UI.
		if ( is_admin() ) {
			( new Admin_UI( $this ) )->register();
		}
	}

	// ── Automation mode registry ──────────────────────────────────────────────

	/**
	 * Registers the core automation modes, then fires the extension point for paid modes.
	 *
	 * @see bootstrap()'s call to add_action( 'init', ... ) for why this isn't called directly from bootstrap().
	 *
	 * @return void
	 */
	public function register_automation_modes(): void {
		\WP_SAM\CSP\Automation_Mode_Registry::register_defaults();
		do_action( 'wp_sam_register_automation_modes', $this->gate );
	}

	// ── Detector registry ──────────────────────────────────────────────────────

	/**
	 * Registers the core detector families, then fires the extension
	 * point for anything else -- see Detector_Registry's own docblock.
	 *
	 * @see bootstrap()'s call to add_action( 'init', ... ) for why this isn't called directly from bootstrap().
	 */
	public function register_detectors(): void {
		\WP_SAM\Intelligence\Detector_Registry::register_defaults();

		// Deception and Honey Paths (Phase 3J, §15): registered unconditionally,
		// alongside but distinct from the free defaults above -- with zero
		// administrator-configured decoy paths (every fresh install), its
		// rules() is empty and it structurally never matches anything. See
		// Honeypath_Detector's own docblock.
		Detector_Registry::register( new Honeypath_Detector( new Honeypath_Store() ) );

		// HTTP Method Intelligence (§12, Phase 4B carry-forward): also
		// registered separately from register_defaults() -- §12 is its own
		// roadmap section, not one of §11's 13 named detector families, and
		// isn't a Pattern_Detector (no string to regex-match). See Http_
		// Method_Detector's own docblock.
		Detector_Registry::register( new Http_Method_Detector() );

		// Robots.txt visit recognition (§10 "robots.txt behaviour" signal,
		// Phase 4C): registered separately for the same reason -- §10 is
		// bot/crawler classification, not one of §11's 13 families. See
		// Robots_Txt_Detector's own docblock.
		Detector_Registry::register( new Robots_Txt_Detector() );

		// Session/cookie behaviour and header-consistency signals (§10,
		// Phase 4C): same reason, registered separately from
		// register_defaults(). See each detector's own docblock.
		Detector_Registry::register( new Login_Cookie_Consistency_Detector() );
		Detector_Registry::register( new Header_Consistency_Detector() );

		// Robots.txt disallow-rule compliance (§10, Phase 4C): the second
		// half of the robots.txt behaviour signal, alongside Robots_Txt_
		// Detector above. See Robots_Compliance_Detector's own docblock.
		Detector_Registry::register( new Robots_Compliance_Detector( new Robots_Rules_Store() ) );

		// Well-known-file visit recognition (Phase 4C extension, user-
		// requested): agents.txt, security.txt, humans.txt, ads.txt, and
		// app-ads.txt, registered the same way and for the same reason as
		// Robots_Txt_Detector above -- see each detector's own docblock.
		// agents.txt is the only one of these five with Disallow-style
		// directives, so it alone also gets a compliance detector, mirroring
		// Robots_Compliance_Detector immediately above; security.txt/
		// humans.txt/ads.txt/app-ads.txt have no such syntax to check
		// compliance against -- see each store's own docblock.
		Detector_Registry::register( new Agents_Txt_Detector() );
		Detector_Registry::register( new Agents_Compliance_Detector( new Agents_Rules_Store() ) );
		Detector_Registry::register( new Security_Txt_Detector() );
		Detector_Registry::register( new Humans_Txt_Detector() );
		Detector_Registry::register( new Ads_Txt_Detector() );
		Detector_Registry::register( new App_Ads_Txt_Detector() );
		Detector_Registry::register( new Mta_Sts_Txt_Detector() );
		Detector_Registry::register( new Traffic_Advice_Detector() );

		// Custom, admin-authored regex detection rules (Phase 4C extension --
		// fail2ban-style custom filters): one Custom_Rule_Detector per stored
		// row, registered fresh every request the same way every detector
		// above is. See Custom_Rule_Store's and Custom_Rule_Detector's own
		// docblocks.
		foreach ( ( new Custom_Rule_Store() )->all() as $rule ) {
			Detector_Registry::register( new Custom_Rule_Detector( $rule ) );
		}

		// Tor exit-node traffic filtering (Phase 4A extension, user-requested):
		// registered separately for the same reason as the others above --
		// not one of §11's 13 named families, and not a Pattern_Detector. A
		// local, indexed table lookup (not a network call), so this can run
		// on every request like any other detector -- unlike ASN/Geo-IP,
		// which stay lazy and are handled as an opt-in Network_Rule_Store
		// block-list in Traffic_Guard instead. See Tor_Exit_Detector's own
		// docblock.
		Detector_Registry::register( new Tor_Exit_Detector() );

		do_action( 'wp_sam_register_detectors' );
	}

	// ── REST routes ───────────────────────────────────────────────────────────

	/**
	 * Registers the public CSP report route and the admin REST controller routes.
	 *
	 * @return void
	 */
	public function register_rest_routes(): void {
		// CSP violation report – public, from browsers. permission_callback
		// is Violation_Reporter's own early flood check (see its docblock),
		// not a bare '__return_true' -- a flooding sender is rejected before
		// handle() ever runs its JSON-decode/DB-upsert work.
		$violation_reporter = new Violation_Reporter( $this->audit, $this->learning_window );
		$report_route_args  = array(
			'methods'             => \WP_REST_Server::CREATABLE,
			'callback'            => array( $violation_reporter, 'handle' ),
			'permission_callback' => array( $violation_reporter, 'check_not_flooding' ),
		);

		register_rest_route( 'sam/v1', '/report', $report_route_args );

		// Legacy alias: browsers holding a CSP header issued before the
		// security-manager/v1 -> sam/v1 rename still POST to the old URL
		// until they receive a fresh policy. Keep this alongside the new
		// route (not a redirect -- redirects on a report-uri are unreliable
		// across browsers) for a couple of releases, then remove it. The
		// even older csp-manager/v1 alias (from the original CSP Manager ->
		// Security Automation Manager plugin rename) has been retired --
		// its own transition window closed long ago.
		register_rest_route( 'security-manager/v1', '/report', $report_route_args );

		( new Admin_Controller( $this->audit ) )->register_routes();

		// A commercial webhook route (e.g. a payment provider's) is
		// entirely extension-owned -- see includes/extensions/, physically
		// absent from the WordPress.org build. This file has no knowledge
		// of its implementing class by name; a listening extension
		// registers its own route here, using
		// $this->entitlements/$this->checkout (already populated by
		// wp_sam_register_commercial_services during bootstrap(), which
		// always runs before rest_api_init).
		do_action( 'wp_sam_register_commercial_routes', $this );
	}
}
