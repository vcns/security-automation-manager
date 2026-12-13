<?php
/**
 * WordPress Admin UI: menus, settings API, AJAX handlers.
 *
 * Registers a top-level "Security Automation Manager" menu. Per
 * .roadmap/phase3_early_plan.md §6.1, the visible left-nav leads with five
 * entries matching the product's operational lifecycle:
 *   - security-automation-manager          – Settings (§6.2 -- was "Overview"): home summary
 *      (Overview tab), per-pillar status (All tab), plus Readiness, Recovery, Updates, and About tabs. Registered FIRST (not last,
 *      despite the roadmap listing it last in prose) -- WordPress's own add_submenu_page() auto-
 *      inserts an extra "link back to parent" item, labelled with the top-level menu's own
 *      title, the first time a DIFFERENT slug is registered while $submenu[parent] is still
 *      empty (confirmed against a real running instance); registering the same-slug-as-parent
 *      entry first avoids that path entirely, exactly why the original "Overview" entry was
 *      pinned first too. It's still the default landing page purely because its slug matches
 *      the top-level menu's own slug -- unrelated to registration order.
 *   - security-automation-manager-observe  – Observe: evidence, no enforcement decision
 *   - security-automation-manager-decide   – Decide: evaluate evidence against policy
 *   - security-automation-manager-control  – Control: apply a configured response
 *   - security-automation-manager-verify   – Verify: confirm a control had the intended effect
 *
 * The thirteen existing technology-standard pages (Cache-Control, Certificates,
 * Continuous Intelligence, Cross-Origin Policies, CSP, HSTS, Information Masking,
 * Permissions-Policy, Referrer-Policy, Reverse Tabnabbing, Scripts,
 * X-Content-Type-Options, X-Frame-Options) are still registered exactly as before -- same slugs,
 * callbacks, and capability checks -- then visually hidden from the
 * rendered left-nav by print_hidden_menu_css() (hooked to admin_head,
 * unconditionally on every wp-admin screen). This is deliberately NOT done
 * via remove_submenu_page(): that call only removes an entry from the
 * $submenu global, but WordPress's own user_can_access_admin_page()
 * (wp-admin/includes/plugin.php) walks that SAME array to find a requested
 * page's required capability -- removing the entry makes the page 403 even
 * by direct URL (confirmed against a real running instance, not assumed),
 * defeating "technical users retain direct access." A CSS-only hide leaves
 * every WordPress registry untouched -- only the page's visibility in the
 * rendered menu changes, so every existing hardcoded link to one of these
 * pages (elsewhere in this codebase, always by slug) keeps working
 * unchanged. This satisfies both halves of the roadmap's exit criterion: a
 * non-technical administrator sees five plain-language entries, and
 * technical users retain direct access to individual pillars.
 *
 * Policy Audit (effective policy, decisions, provenance) is a tab on the CSP
 * page, not a separate top-level page -- it's CSP-specific content. Updates
 * (installed version, active build channel, manifest/checksum/applied-update
 * status) is a tab on the Settings page, not a separate submenu -- GitHub-channel
 * diagnostics only ever render when WP_SAM_DISTRIBUTION_CHANNEL is 'github', a
 * WordPress.org build shows its own simpler version/channel summary and never
 * references the GitHub update service.
 *
 * All form submissions are protected by check_admin_referer() and
 * current_user_can('manage_options').
 *
 * @package WP_SAM
 */

declare( strict_types=1 );

namespace WP_SAM\Admin;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

use WP_SAM\Config_Portability;
use WP_SAM\Plugin;
use WP_SAM\Rollback_Guard;
use WP_SAM\CSP\Automation_Config;
use WP_SAM\CSP\Automation_Mode_Registry;
use WP_SAM\CSP\Conflict_Detector;
use WP_SAM\CSP\Csp_Surfaces;
use WP_SAM\CSP\Delivered_Policy_Check;
use WP_SAM\CSP\Page_Cache_Purger;
use WP_SAM\CSP\Policy_Builder;
use WP_SAM\CSP\Policy_Change_Manager;
use WP_SAM\CSP\Policy_Version_Manager;
use WP_SAM\CSP\Scheduler;
use WP_SAM\Intelligence\Ads_Txt_Store;
use WP_SAM\Intelligence\Agents_Rules_Store;
use WP_SAM\Intelligence\App_Ads_Txt_Store;
use WP_SAM\Intelligence\Asn_Lookup_Store;
use WP_SAM\Intelligence\Baseline_State_Builder;
use WP_SAM\Intelligence\Baseline_Store;
use WP_SAM\Intelligence\Campaign_Detector;
use WP_SAM\Intelligence\Campaign_Store;
use WP_SAM\Intelligence\Change_Log_Store;
use WP_SAM\Intelligence\Change_Window_Store;
use WP_SAM\Intelligence\Custom_Rule_Store;
use WP_SAM\Intelligence\Detector_Policy_Store;
use WP_SAM\Intelligence\Detector_Registry;
use WP_SAM\Intelligence\Drift_Scanner;
use WP_SAM\Intelligence\Drift_Store;
use WP_SAM\Intelligence\Event_Store;
use WP_SAM\Intelligence\Exception_Store;
use WP_SAM\Intelligence\Geo_Ip_Store;
use WP_SAM\Intelligence\Honeypath_Store;
use WP_SAM\Intelligence\Humans_Txt_Store;
use WP_SAM\Intelligence\Identity_Resolver;
use WP_SAM\Intelligence\Ip_Resolver;
use WP_SAM\Intelligence\Ip_Rule_Store;
use WP_SAM\Intelligence\Iso_Countries;
use WP_SAM\Intelligence\Mta_Sts_Txt_Store;
use WP_SAM\Intelligence\Traffic_Advice_Store;
use WP_SAM\Intelligence\Network_Rule_Store;
use WP_SAM\Intelligence\Own_Address_Store;
use WP_SAM\Intelligence\Recommendation_Dismissal_Store;
use WP_SAM\Intelligence\Robots_Rules_Store;
use WP_SAM\Intelligence\Security_Txt_Store;
use WP_SAM\Intelligence\Site_Country;
use WP_SAM\Intelligence\Tor_Exit_List_Store;
use WP_SAM\Intelligence\Scanner_Identity_Store;
use WP_SAM\Intelligence\Scanner_Vendor_Store;
use WP_SAM\Intelligence\Traffic_Block_Store;
use WP_SAM\Intelligence\Traffic_Policy_Store;
use WP_SAM\Intelligence\Well_Known_File_Catalog;
use WP_SAM\Intelligence\Well_Known_File_Editor;
use WP_SAM\Security\Cache_Control_Builder;
use WP_SAM\Security\Cache_Control_Conflict_Detector;
use WP_SAM\Security\Cross_Origin_Embedder_Policy_Builder;
use WP_SAM\Security\Cross_Origin_Opener_Policy_Builder;
use WP_SAM\Security\Cross_Origin_Resource_Policy_Builder;
use WP_SAM\Security\Dependency_Governance_Builder;
use WP_SAM\Security\Dependency_Sri_Fetcher;
use WP_SAM\Security\Information_Masking_Builder;
use WP_SAM\Security\Information_Masking_Diagnostic;
use WP_SAM\Security\Internal_Script_Integrity_Builder;
use WP_SAM\Security\Permissions_Policy_Builder;
use WP_SAM\Security\Referrer_Policy_Builder;
use WP_SAM\Security\Reverse_Tabnabbing_Builder;
use WP_SAM\Security\Strict_Transport_Security_Builder;
use WP_SAM\Security\X_Content_Type_Options_Builder;
use WP_SAM\Security\X_Frame_Options_Builder;
use WP_SAM\Security\X_Permitted_Cross_Domain_Policies_Builder;

/**
 * Registers the plugin's admin pages, notices and form handlers.
 */
class Admin_UI {

	/**
	 * Plain-English summaries for admin-notice-facing events whose full
	 * audit-log detail is written for a developer digging into the
	 * database or error_log (SQL table/column names, class names,
	 * internal terminology) -- not appropriate to show verbatim in a
	 * wp-admin banner every site owner sees. Keyed by "component/event"
	 * (matches Audit_Log::log()'s arguments); falls back to today's raw
	 * detail string for anything not listed here, so this only needs
	 * entries for events found to actually need it, not every one.
	 *
	 * The full technical detail is never lost -- it's still written to
	 * sam_audit_log and error_log exactly as before, and stays available
	 * in the notice itself behind a collapsed disclosure (same pattern
	 * already used for certificate key-generation failures -- see
	 * includes/admin/views/page-certificates.php).
	 */
	private const ADMIN_NOTICE_SUMMARIES = array(
		'hash_manager/hash_learning_rate_limited' => 'Content Security Policy setup paused itself for part of your site for the rest of this hour, as a safety measure against a technical issue. This does not affect how your site works for visitors. If you keep seeing this message, ask a developer to look into it.',
		'policy_builder/hash_budget_exceeded'     => 'Content Security Policy automatically trimmed some older, unused approvals to keep your site running safely. No action is needed unless this keeps happening.',
		'policy_builder/policy_too_large'         => 'Content Security Policy protection was skipped for one page load, as a safety measure to stop the page failing to load. This does not affect how your site works for visitors. If you keep seeing this message, ask a developer to look into it.',
		'delivered_policy/stale'                  => 'Visitors are getting an older copy of your Content Security Policy, usually from a page cache or CDN that has kept a copy of your pages since before the policy last changed. Clear your page cache, and your CDN if you use one (Cloudflare, for example), then select Check now on Settings → Security Health.',
		'delivered_policy/missing'                => 'Visitors are getting your pages without a Content Security Policy, usually from a page cache or CDN that kept a copy from before the policy was switched on. Clear your page cache, and your CDN if you use one (Cloudflare, for example), then select Check now on Settings → Security Health.',
		'delivered_policy/unexpected'             => 'Your frontend Content Security Policy is switched off, but visitors still get one, either from a cached copy of your pages or from something other than this plugin. Clear your page cache and CDN, then select Check now on Settings → Security Health.',
		// Never name where a redirect pointed: see Same_Host_Fetcher.
		'discovery/crawl_redirected_offsite'      => 'This site\'s own request to one of its pages was sent away from this site before WordPress saw it, so Content Security Policy discovery could not scan that page. Something outside this plugin is doing this, usually an IP allow-list in .htaccess or the web server\'s configuration, and the plugin cannot override it. To let these requests in, allow the one address this server uses to reach itself: your server\'s access log shows them with the user agent WP-CSP-Discovery. Allow that single address rather than a whole private range, which other servers on your host\'s network may share.',
		'dependency_integrity_monitor/scan_redirected_offsite' => 'This site\'s own request to its home page was sent away from this site before WordPress saw it, so pinned third-party script hashes could not be checked. Something outside this plugin is doing this, usually an IP allow-list in .htaccess or the web server\'s configuration, and the plugin cannot override it. To let these requests in, allow the one address this server uses to reach itself: your server\'s access log shows this plugin\'s requests with the user agent WP-CSP-Discovery, from the same address. Allow that single address rather than a whole private range, which other servers on your host\'s network may share.',
	);

	/**
	 * Queued notices ("component/event") shown only to a user whose
	 * presentation depth is Technical (see Presentation_Preferences).
	 * Each reports a safety net doing its routine job, with nothing a
	 * site owner can act on. The hash budget trims learned hashes
	 * whenever a surface has more than fit in the header, which on
	 * wp-admin is the normal state, so the warning is queued again every
	 * hour and a Simple or Balanced user would see it on almost every
	 * visit. For anyone else the entry stays queued, so a Technical
	 * administrator still sees it, and sam_audit_log keeps every
	 * occurrence.
	 */
	private const TECHNICAL_ONLY_NOTICES = array(
		'policy_builder/hash_budget_exceeded',
	);

	/**
	 * Main plugin instance.
	 *
	 * @var Plugin
	 */
	private Plugin $plugin;

	/**
	 * Constructor.
	 *
	 * @param Plugin $plugin Plugin instance whose services the admin screens use.
	 */
	public function __construct( Plugin $plugin ) {
		$this->plugin = $plugin;
	}

	// ── Bootstrap ─────────────────────────────────────────────────────────────

	/**
	 * Registers the menu, settings, asset, notice, form handler and AJAX hooks.
	 *
	 * @return void
	 */
	public function register(): void {
		add_action( 'admin_menu', array( $this, 'add_menu_pages' ) );
		add_action( 'admin_head', array( $this, 'print_hidden_menu_css' ) );
		add_action( 'admin_init', array( $this, 'register_settings' ) );
		add_action( 'admin_init', array( $this, 'maybe_redirect_to_welcome' ) );
		add_action( 'admin_enqueue_scripts', array( $this, 'enqueue_assets' ) );
		add_action( 'admin_notices', array( $this, 'display_admin_notices' ) );
		add_filter( 'plugin_action_links_' . plugin_basename( WP_SAM_FILE ), array( $this, 'add_plugin_action_links' ) );
		add_filter( 'plugin_row_meta', array( $this, 'add_plugin_row_meta' ), 10, 2 );
		add_filter( 'admin_footer_text', array( $this, 'filter_admin_footer_text' ) );

		// AJAX handlers.
		add_action( 'admin_post_wp_sam_reset_data', array( $this, 'handle_reset_data' ) );
		add_action( 'admin_post_wp_sam_restore_snapshot', array( $this, 'handle_restore_snapshot' ) );
		add_action( 'admin_post_wp_sam_export_config', array( $this, 'handle_export_config' ) );
		add_action( 'admin_post_wp_sam_import_config', array( $this, 'handle_import_config' ) );
		add_action( 'admin_post_wp_sam_dismiss_conflicts', array( $this, 'handle_dismiss_conflicts' ) );
		add_action( 'admin_post_wp_sam_scanner_identity_decide', array( $this, 'handle_scanner_identity_decide' ) );
		add_action( 'admin_post_wp_sam_scanner_vendor_upsert', array( $this, 'handle_scanner_vendor_upsert' ) );
		add_action( 'admin_post_wp_sam_scanner_vendor_delete', array( $this, 'handle_scanner_vendor_delete' ) );
		add_action( 'admin_post_wp_sam_traffic_policy_update', array( $this, 'handle_traffic_policy_update' ) );
		add_action( 'admin_post_wp_sam_ip_rule_add', array( $this, 'handle_ip_rule_add' ) );
		add_action( 'admin_post_wp_sam_own_addresses_save', array( $this, 'handle_own_addresses_save' ) );
		add_action( 'admin_post_wp_sam_ip_rule_delete', array( $this, 'handle_ip_rule_delete' ) );
		add_action( 'admin_post_wp_sam_traffic_block_release', array( $this, 'handle_traffic_block_release' ) );
		add_action( 'admin_post_wp_sam_traffic_block_persist', array( $this, 'handle_traffic_block_persist' ) );
		add_action( 'admin_post_wp_sam_detector_policy_update', array( $this, 'handle_detector_policy_update' ) );
		add_action( 'admin_post_wp_sam_custom_rule_save', array( $this, 'handle_custom_rule_save' ) );
		add_action( 'admin_post_wp_sam_custom_rule_delete', array( $this, 'handle_custom_rule_delete' ) );
		add_action( 'wp_ajax_wp_sam_test_custom_rule', array( $this, 'ajax_test_custom_rule' ) );
		add_action( 'admin_post_wp_sam_exception_create', array( $this, 'handle_exception_create' ) );
		add_action( 'admin_post_wp_sam_exception_extend', array( $this, 'handle_exception_extend' ) );
		add_action( 'admin_post_wp_sam_exception_revoke', array( $this, 'handle_exception_revoke' ) );
		add_action( 'admin_post_wp_sam_baseline_capture', array( $this, 'handle_baseline_capture' ) );
		add_action( 'admin_post_wp_sam_drift_scan', array( $this, 'handle_drift_scan' ) );
		add_action( 'admin_post_wp_sam_drift_disposition', array( $this, 'handle_drift_disposition' ) );
		add_action( 'admin_post_wp_sam_campaign_scan', array( $this, 'handle_campaign_scan' ) );
		add_action( 'admin_post_wp_sam_campaign_disposition', array( $this, 'handle_campaign_disposition' ) );
		add_action( 'admin_post_wp_sam_campaign_block', array( $this, 'handle_campaign_block' ) );
		add_action( 'admin_post_wp_sam_honeypath_add', array( $this, 'handle_honeypath_add' ) );
		add_action( 'admin_post_wp_sam_honeypath_delete', array( $this, 'handle_honeypath_delete' ) );
		add_action( 'admin_post_wp_sam_change_window_open', array( $this, 'handle_change_window_open' ) );
		add_action( 'admin_post_wp_sam_change_window_close', array( $this, 'handle_change_window_close' ) );
		add_action( 'admin_post_wp_sam_tor_list_refresh', array( $this, 'handle_tor_list_refresh' ) );
		add_action( 'admin_post_wp_sam_robots_rules_refresh', array( $this, 'handle_robots_rules_refresh' ) );
		add_action( 'admin_post_wp_sam_information_masking_check', array( $this, 'handle_information_masking_check' ) );
		add_action( 'admin_post_wp_sam_delivered_policy_check', array( $this, 'handle_delivered_policy_check' ) );
		add_action( 'admin_post_wp_sam_cache_control_cdn_acknowledge', array( $this, 'handle_cache_control_cdn_acknowledge' ) );
		add_action( 'admin_post_wp_sam_geoip_settings_save', array( $this, 'handle_geoip_settings_save' ) );
		add_action( 'admin_post_wp_sam_geoip_country_block_save', array( $this, 'handle_geoip_country_block_save' ) );
		add_action( 'admin_post_wp_sam_network_rule_add', array( $this, 'handle_network_rule_add' ) );
		add_action( 'admin_post_wp_sam_network_rule_delete', array( $this, 'handle_network_rule_delete' ) );
		add_action( 'admin_post_wp_sam_agents_rules_refresh', array( $this, 'handle_agents_rules_refresh' ) );
		add_action( 'admin_post_wp_sam_security_txt_refresh', array( $this, 'handle_security_txt_refresh' ) );
		add_action( 'admin_post_wp_sam_humans_txt_refresh', array( $this, 'handle_humans_txt_refresh' ) );
		add_action( 'admin_post_wp_sam_ads_txt_refresh', array( $this, 'handle_ads_txt_refresh' ) );
		add_action( 'admin_post_wp_sam_app_ads_txt_refresh', array( $this, 'handle_app_ads_txt_refresh' ) );
		add_action( 'admin_post_wp_sam_mta_sts_txt_refresh', array( $this, 'handle_mta_sts_txt_refresh' ) );
		add_action( 'admin_post_wp_sam_traffic_advice_refresh', array( $this, 'handle_traffic_advice_refresh' ) );
		add_action( 'admin_post_wp_sam_well_known_save', array( $this, 'handle_well_known_save' ) );
		add_action( 'admin_post_wp_sam_well_known_remove', array( $this, 'handle_well_known_remove' ) );
		add_action( 'admin_post_wp_sam_save_cert_settings', array( $this, 'handle_save_cert_settings' ) );
		add_action( 'admin_post_wp_sam_issue_certificate', array( $this, 'handle_issue_certificate' ) );
		add_action( 'admin_post_wp_sam_download_certificate', array( $this, 'handle_download_certificate' ) );
		add_action( 'admin_post_wp_sam_export_evidence', array( $this, 'handle_export_evidence' ) );
		add_action( 'admin_post_wp_sam_dismiss_recommendation', array( $this, 'handle_dismiss_recommendation' ) );
		add_action( 'admin_post_wp_sam_save_presentation_preferences', array( $this, 'handle_save_presentation_preferences' ) );
		add_action( 'wp_ajax_wp_sam_manual_scan', array( $this, 'ajax_manual_scan' ) );
		add_action( 'wp_ajax_wp_sam_approve_source', array( $this, 'ajax_approve_source' ) );
		add_action( 'wp_ajax_wp_sam_deny_source', array( $this, 'ajax_deny_source' ) );
		add_action( 'wp_ajax_wp_sam_revert_source', array( $this, 'ajax_revert_source' ) );
		add_action( 'wp_ajax_wp_sam_undo_source_decision', array( $this, 'ajax_undo_source_decision' ) );
		add_action( 'wp_ajax_wp_sam_toggle_mode', array( $this, 'ajax_toggle_mode' ) );
		add_action( 'wp_ajax_wp_sam_set_trusted_types', array( $this, 'ajax_set_trusted_types' ) );
		add_action( 'wp_ajax_wp_sam_set_bypass_flag', array( $this, 'ajax_set_bypass_flag' ) );
		add_action( 'wp_ajax_wp_sam_set_automation_mode', array( $this, 'ajax_set_automation_mode' ) );
		// Checkout is a paid mode's own concern -- its AJAX handler is
		// registered by whichever extension (see includes/extensions/,
		// physically absent from the WordPress.org build) registers a paid
		// automation mode with Automation_Mode_Registry, not here. This
		// file has no knowledge of a payment provider, checkout, or any
		// specific paid mode's identifier.
		add_action( 'wp_ajax_wp_sam_set_pillar_value', array( $this, 'ajax_set_pillar_value' ) );
		add_action( 'wp_ajax_wp_sam_set_permissions_policy_directive', array( $this, 'ajax_set_permissions_policy_directive' ) );
		add_action( 'wp_ajax_wp_sam_set_hsts', array( $this, 'ajax_set_hsts' ) );
		add_action( 'wp_ajax_wp_sam_set_dependency_mode', array( $this, 'ajax_set_dependency_mode' ) );
		add_action( 'wp_ajax_wp_sam_classify_dependency', array( $this, 'ajax_classify_dependency' ) );
		add_action( 'wp_ajax_wp_sam_suggest_dependency_sri', array( $this, 'ajax_suggest_dependency_sri' ) );
		add_action( 'wp_ajax_wp_sam_reapprove_dependency_sri', array( $this, 'ajax_reapprove_dependency_sri' ) );
	}

	// ── Menu registration ─────────────────────────────────────────────────────

	/**
	 * Adds the top-level menu and its sub-pages.
	 *
	 * @return void
	 */
	public function add_menu_pages(): void {
		add_menu_page(
			__( 'Security Automation Manager', 'vcns-security-automation-manager' ),
			__( 'Security Automation Manager', 'vcns-security-automation-manager' ),
			'manage_options',
			'security-automation-manager',
			array( $this, 'render_overview' ),
			'dashicons-shield',
			80
		);

		// Settings is registered FIRST and deliberately so: WordPress's own
		// add_submenu_page() auto-inserts an extra "link back to parent" item
		// (labelled with the top-level menu's own title, not this one's) the
		// very first time a slug DIFFERENT from the parent's is registered
		// while $submenu[parent] is still empty -- confirmed against a real
		// running instance, not assumed. Registering the same-slug-as-parent
		// entry first avoids ever triggering that path, exactly why the
		// original "Overview" entry was pinned first too. It's still the
		// default landing page purely because its slug matches the
		// top-level menu's own slug (verified against WordPress core) --
		// this is unrelated to registration order.
		add_submenu_page(
			'security-automation-manager',
			__( 'Settings', 'vcns-security-automation-manager' ),
			__( 'Settings', 'vcns-security-automation-manager' ),
			'manage_options',
			'security-automation-manager',
			array( $this, 'render_overview' )
		);

		// The remaining four primary lifecycle entries (§6.1), in the
		// roadmap's own stated order.
		add_submenu_page(
			'security-automation-manager',
			__( 'Observe', 'vcns-security-automation-manager' ),
			__( 'Observe', 'vcns-security-automation-manager' ),
			'manage_options',
			'security-automation-manager-observe',
			array( $this, 'render_observe' )
		);

		add_submenu_page(
			'security-automation-manager',
			__( 'Decide', 'vcns-security-automation-manager' ),
			__( 'Decide', 'vcns-security-automation-manager' ),
			'manage_options',
			'security-automation-manager-decide',
			array( $this, 'render_decide' )
		);

		add_submenu_page(
			'security-automation-manager',
			__( 'Control', 'vcns-security-automation-manager' ),
			__( 'Control', 'vcns-security-automation-manager' ),
			'manage_options',
			'security-automation-manager-control',
			array( $this, 'render_control' )
		);

		add_submenu_page(
			'security-automation-manager',
			__( 'Verify', 'vcns-security-automation-manager' ),
			__( 'Verify', 'vcns-security-automation-manager' ),
			'manage_options',
			'security-automation-manager-verify',
			array( $this, 'render_verify' )
		);

		// Welcome / Personal Preferences (Customer-Centred Administration
		// Experience spec §4-§6): a per-user presentation-preference editor,
		// not a sixth lifecycle stage -- hidden from the rendered left-nav
		// the same CSS-only way as the technology-standard pages below, and
		// reached via the "Personal Preferences" link on the five lifecycle
		// pages or the first-run redirect in maybe_redirect_to_welcome().
		add_submenu_page(
			'security-automation-manager',
			__( 'Personal Preferences', 'vcns-security-automation-manager' ),
			__( 'Personal Preferences', 'vcns-security-automation-manager' ),
			'manage_options',
			'security-automation-manager-welcome',
			array( $this, 'render_welcome' )
		);

		add_submenu_page(
			'security-automation-manager',
			__( 'TLS Certificates (ACME)', 'vcns-security-automation-manager' ),
			__( 'Certificates', 'vcns-security-automation-manager' ),
			'manage_options',
			'security-automation-manager-certificates',
			array( $this, 'render_certificates' )
		);

		add_submenu_page(
			'security-automation-manager',
			__( 'Continuous Intelligence', 'vcns-security-automation-manager' ),
			__( 'Continuous Intelligence', 'vcns-security-automation-manager' ),
			'manage_options',
			'security-automation-manager-intelligence',
			array( $this, 'render_intelligence' )
		);

		add_submenu_page(
			'security-automation-manager',
			__( 'Traffic Controls', 'vcns-security-automation-manager' ),
			__( 'Traffic Controls', 'vcns-security-automation-manager' ),
			'manage_options',
			'security-automation-manager-traffic',
			array( $this, 'render_traffic' )
		);

		add_submenu_page(
			'security-automation-manager',
			__( 'Baseline & Drift', 'vcns-security-automation-manager' ),
			__( 'Baseline & Drift', 'vcns-security-automation-manager' ),
			'manage_options',
			'security-automation-manager-baseline',
			array( $this, 'render_baseline' )
		);

		add_submenu_page(
			'security-automation-manager',
			__( 'Advanced Intelligence', 'vcns-security-automation-manager' ),
			__( 'Advanced Intelligence', 'vcns-security-automation-manager' ),
			'manage_options',
			'security-automation-manager-advanced',
			array( $this, 'render_advanced' )
		);

		add_submenu_page(
			'security-automation-manager',
			__( 'Cross-Origin Policies', 'vcns-security-automation-manager' ),
			__( 'Cross-Origin Policies', 'vcns-security-automation-manager' ),
			'manage_options',
			'security-automation-manager-cross-origin',
			array( $this, 'render_cross_origin' )
		);

		add_submenu_page(
			'security-automation-manager',
			__( 'CSP', 'vcns-security-automation-manager' ),
			__( 'CSP', 'vcns-security-automation-manager' ),
			'manage_options',
			'security-automation-manager-dashboard',
			array( $this, 'render_dashboard' )
		);

		add_submenu_page(
			'security-automation-manager',
			__( 'Strict-Transport-Security', 'vcns-security-automation-manager' ),
			__( 'HSTS', 'vcns-security-automation-manager' ),
			'manage_options',
			'security-automation-manager-hsts',
			array( $this, 'render_hsts' )
		);

		add_submenu_page(
			'security-automation-manager',
			__( 'Permissions-Policy', 'vcns-security-automation-manager' ),
			__( 'Permissions-Policy', 'vcns-security-automation-manager' ),
			'manage_options',
			'security-automation-manager-permissions-policy',
			array( $this, 'render_permissions_policy' )
		);

		add_submenu_page(
			'security-automation-manager',
			__( 'Referrer-Policy', 'vcns-security-automation-manager' ),
			__( 'Referrer-Policy', 'vcns-security-automation-manager' ),
			'manage_options',
			'security-automation-manager-referrer-policy',
			array( $this, 'render_referrer_policy' )
		);

		add_submenu_page(
			'security-automation-manager',
			__( 'Reverse Tabnabbing Protection', 'vcns-security-automation-manager' ),
			__( 'Reverse Tabnabbing', 'vcns-security-automation-manager' ),
			'manage_options',
			'security-automation-manager-reverse-tabnabbing',
			array( $this, 'render_reverse_tabnabbing' )
		);

		add_submenu_page(
			'security-automation-manager',
			__( 'Scripts', 'vcns-security-automation-manager' ),
			__( 'Scripts', 'vcns-security-automation-manager' ),
			'manage_options',
			'security-automation-manager-scripts',
			array( $this, 'render_scripts' )
		);

		add_submenu_page(
			'security-automation-manager',
			__( 'X-Content-Type-Options', 'vcns-security-automation-manager' ),
			__( 'X-Content-Type-Options', 'vcns-security-automation-manager' ),
			'manage_options',
			'security-automation-manager-xcto',
			array( $this, 'render_x_content_type_options' )
		);

		add_submenu_page(
			'security-automation-manager',
			__( 'Information Masking', 'vcns-security-automation-manager' ),
			__( 'Information Masking', 'vcns-security-automation-manager' ),
			'manage_options',
			'security-automation-manager-information-masking',
			array( $this, 'render_information_masking' )
		);

		add_submenu_page(
			'security-automation-manager',
			__( 'Cache-Control', 'vcns-security-automation-manager' ),
			__( 'Cache-Control', 'vcns-security-automation-manager' ),
			'manage_options',
			'security-automation-manager-cache-control',
			array( $this, 'render_cache_control' )
		);

		add_submenu_page(
			'security-automation-manager',
			__( 'X-Frame-Options', 'vcns-security-automation-manager' ),
			__( 'X-Frame-Options', 'vcns-security-automation-manager' ),
			'manage_options',
			'security-automation-manager-xfo',
			array( $this, 'render_x_frame_options' )
		);

		// The thirteen technology-standard pages above are visually hidden from
		// the left-nav by print_hidden_menu_css() (hooked to admin_head,
		// unconditionally, in register()) -- NOT by remove_submenu_page().
		// remove_submenu_page() only removes an entry from the $submenu
		// global, but WordPress's own user_can_access_admin_page()
		// (wp-admin/includes/plugin.php) walks that SAME $submenu array to
		// find a requested page's capability -- confirmed directly against a
		// real running instance, not assumed -- so removing an entry there
		// makes the page 403 even by direct URL, breaking the "technical
		// users retain direct access" half of this class's own requirement.
		// A CSS-only hide leaves every WordPress registry untouched, so nothing
		// about capability checks, hook suffixes, or the page's own callback
		// is affected -- only its visibility in the rendered menu changes.
	}

	/**
	 * Hides the thirteen technology-standard pages' entries from the rendered
	 * left-nav, without touching their menu/capability registration -- see
	 * add_menu_pages()'s own comment for why remove_submenu_page() (which
	 * DOES touch that registration) is not used here. Hooked to admin_head
	 * unconditionally (every wp-admin screen, not just this plugin's own
	 * pages) because the left-nav itself renders on every wp-admin screen;
	 * printed in <head> so the CSS applies before the sidebar paints, with
	 * no visible flash of the un-hidden items.
	 */
	public function print_hidden_menu_css(): void {
		$hidden_slugs = array(
			// Not a technology-standard page -- the Welcome/Personal
			// Preferences editor (see add_menu_pages()) -- but hidden from
			// the rendered nav for the same reason: it's reached by its own
			// link/redirect, not meant to sit as a permanent nav entry.
			'security-automation-manager-welcome',
			'security-automation-manager-cache-control',
			'security-automation-manager-certificates',
			'security-automation-manager-intelligence',
			'security-automation-manager-traffic',
			'security-automation-manager-baseline',
			'security-automation-manager-cross-origin',
			'security-automation-manager-dashboard',
			'security-automation-manager-hsts',
			'security-automation-manager-information-masking',
			'security-automation-manager-permissions-policy',
			'security-automation-manager-referrer-policy',
			'security-automation-manager-reverse-tabnabbing',
			'security-automation-manager-scripts',
			'security-automation-manager-xcto',
			'security-automation-manager-xfo',
			// Not a technology-standard page either: its four tabs are each
			// linked from the lifecycle stage they belong to (Timeline from
			// Observe, Campaigns from Decide, Honey Paths from Control,
			// Change Windows from Verify), so a sixth top-level entry beside
			// the lifecycle only split the same navigation in two.
			'security-automation-manager-advanced',
		);

		$rules = '';
		foreach ( $hidden_slugs as $slug ) {
			$rules .= '#adminmenu .wp-submenu li:has(> a[href$="page=' . esc_attr( $slug ) . '"]){display:none}';
		}

		echo '<style>' . $rules . '</style>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- $rules is built entirely from a hardcoded slug list above, no user input.
	}

	// ── Settings API ──────────────────────────────────────────────────────────

	/**
	 * Registers the plugin options with their sanitize callbacks.
	 *
	 * @return void
	 */
	public function register_settings(): void {
		$settings = array(
			'wp_sam_cron_hour'                     => 'absint',
			'wp_sam_notify_email'                  => 'sanitize_email',
			'wp_sam_enforce_gate_violation_window' => 'absint',
			'wp_sam_learning_window_hours'         => 'absint',
			'wp_sam_report_endpoint_url'           => array( $this, 'sanitize_report_endpoint_url' ),
			'wp_sam_reporting_transport'           => array( $this, 'sanitize_reporting_transport' ),
			'wp_sam_policy_header_name'            => array( $this, 'sanitize_policy_header_name' ),
			'wp_sam_automation_config'             => array( $this, 'sanitize_automation_config' ),
			Page_Cache_Purger::OPTION_ENABLED      => array( Page_Cache_Purger::class, 'sanitize_enabled' ),
			// Data retention: days to keep violation reports and visitor
			// records (0 = keep forever). See Data_Retention for why this
			// can't simply be absint().
			\WP_SAM\Data_Retention::OPTION         => array( \WP_SAM\Data_Retention::class, 'sanitize' ),
		);

		foreach ( $settings as $option => $callback ) {
			register_setting( 'wp_sam_settings_group', $option, array( 'sanitize_callback' => $callback ) );
		}

		// Any paid automation mode's own settings (payment-provider
		// configuration, or anything else it needs) are registered by
		// whichever extension registers that mode (see includes/extensions/,
		// physically absent from the WordPress.org build) via its own
		// admin_init hook, entirely independent of this method -- WordPress's
		// Settings API supports more than one admin_init callback
		// registering settings into the same options group. This file has
		// no knowledge of what, if anything, that registration contains.
	}

	/**
	 * First-run redirect for the Welcome / Personal Preferences page
	 * (spec §4.2: "appear when a WordPress user first enters any SAM
	 * administration area and has no stored SAM presentation preference
	 * state"). Deliberately the only hook this behaviour needs -- every SAM
	 * admin page shares the "security-automation-manager*" slug prefix, so
	 * no individual render_*() method needs to know about onboarding state.
	 *
	 * Never redirects a request that couldn't reach a SAM page anyway (no
	 * capability): that request already gets WordPress's own normal 403
	 * handling further down the same admin.php load, and redirecting it to
	 * yet another page it also can't use would only be confusing.
	 */
	public function maybe_redirect_to_welcome(): void {
		if ( wp_doing_ajax() || wp_doing_cron() || ! is_admin() ) {
			return;
		}

		$page = isset( $_GET['page'] ) ? sanitize_text_field( wp_unslash( $_GET['page'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only page-identity check, not a state-changing request.
		if ( '' === $page || 0 !== strpos( $page, 'security-automation-manager' ) ) {
			return;
		}
		if ( 'security-automation-manager-welcome' === $page ) {
			return;
		}
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		if ( Presentation_Preferences::has_completed_onboarding( get_current_user_id() ) ) {
			return;
		}
		if ( $this->has_urgent_admin_notice() ) {
			return;
		}

		wp_safe_redirect( admin_url( 'admin.php?page=security-automation-manager-welcome' ) );
		exit;
	}

	/**
	 * True when a persistent, must-always-show admin notice is currently
	 * active (schema downgrade or certificate-renewal failure -- the same
	 * two conditions display_admin_notices() deliberately shows on every
	 * page load instead of once, see its own comments). The Welcome-page
	 * redirect must never delay either: redirecting first would exit the
	 * request during admin_init, before the admin_notices hook that
	 * actually renders these notices ever runs, hiding a genuinely urgent
	 * condition behind a presentation-preference prompt -- the exact thing
	 * spec section 5.4 already requires for the Action Centre, extended
	 * here to admin notices generally.
	 */
	private function has_urgent_admin_notice(): bool {
		$downgrade_flag = get_option( Rollback_Guard::DOWNGRADE_OPTION, array() );
		if ( is_array( $downgrade_flag ) && ! empty( $downgrade_flag ) ) {
			return true;
		}

		if ( isset( $this->plugin->cert_manager ) && 'failed' === $this->plugin->cert_manager->last_run()['status'] ) {
			return true;
		}

		return false;
	}

	/**
	 * Adds a Settings link to the plugin's row on the Plugins screen.
	 *
	 * @param array $links Existing action links.
	 * @return array Action links including Settings.
	 */
	public function add_plugin_action_links( array $links ): array {
		$settings_link = sprintf(
			'<a href="%1$s">%2$s</a>',
			esc_url( admin_url( 'admin.php?page=security-automation-manager' ) ),
			esc_html__( 'Settings', 'vcns-security-automation-manager' )
		);

		$reset_link = sprintf(
			'<a href="%1$s">%2$s</a>',
			esc_url( admin_url( 'admin.php?page=security-automation-manager&tab=recovery#wp-sam-reset' ) ),
			esc_html__( 'Reset', 'vcns-security-automation-manager' )
		);

		return array(
			'settings' => $settings_link,
			'reset'    => $reset_link,
		) + $links;
	}

	/**
	 * Adds update-channel information to the plugin's row on the Plugins screen.
	 *
	 * @param array  $links Existing row meta links.
	 * @param string $file  Plugin file the row belongs to.
	 * @return array Row meta links.
	 */
	public function add_plugin_row_meta( array $links, string $file ): array {
		if ( plugin_basename( WP_SAM_FILE ) !== $file ) {
			return $links;
		}

		$update_posture = 'github' === WP_SAM_DISTRIBUTION_CHANNEL
			? __( 'Updates: GitHub Releases channel with checksum verification.', 'vcns-security-automation-manager' )
			: __( 'Updates: WordPress.org package; no custom updater runs in this build.', 'vcns-security-automation-manager' );

		$links[] = sprintf(
			'<span class="wp-sam-update-posture">%s</span>',
			esc_html( $update_posture )
		);

		return $links;
	}

	/**
	 * Suppresses the default "Thank you for creating with WordPress." footer
	 * text on this plugin's own admin pages only; every other admin screen is
	 * left untouched.
	 *
	 * FIX: accepts mixed, not string. admin_footer_text runs through every
	 * plugin's filter callbacks in sequence, and WordPress does not enforce
	 * that earlier callbacks return a string -- a misbehaving plugin/theme
	 * returning null (or anything else) here previously fataled every wp-admin
	 * page load with a TypeError, since this method's parameter was typed
	 * `string` under this plugin's own strict_types declaration.
	 *
	 * @param mixed $text Footer text from earlier filter callbacks.
	 * @return string Empty on this plugin's pages, otherwise the footer text (or '' if it is not a string).
	 */
	public function filter_admin_footer_text( mixed $text ): string {
		$screen = function_exists( 'get_current_screen' ) ? get_current_screen() : null;
		if ( $screen && in_array( $screen->id, $this->plugin_page_hooks(), true ) ) {
			return '';
		}

		return is_string( $text ) ? $text : '';
	}

	/**
	 * Sanitizes the custom CSP report endpoint URL.
	 *
	 * @param mixed $url Submitted URL.
	 * @return string A valid URL, or an empty string.
	 */
	public function sanitize_report_endpoint_url( mixed $url ): string {
		$url = trim( (string) $url );
		if ( '' === $url ) {
			return '';
		}

		if ( preg_match( '/[\r\n"\\\\]/', $url ) ) {
			return '';
		}

		$url   = esc_url_raw( $url );
		$parts = wp_parse_url( $url );
		if ( ! is_array( $parts ) ) {
			return '';
		}

		$scheme = strtolower( (string) ( $parts['scheme'] ?? '' ) );
		$host   = (string) ( $parts['host'] ?? '' );
		if ( '' === $host || ! in_array( $scheme, array( 'http', 'https' ), true ) ) {
			return '';
		}

		return $url;
	}

	/**
	 * Sanitizes the custom policy header name.
	 *
	 * @param mixed $header_name Submitted header name.
	 * @return string A valid header name, or an empty string.
	 */
	public function sanitize_policy_header_name( mixed $header_name ): string {
		return Policy_Builder::sanitize_custom_policy_header_name( $header_name );
	}

	// ── Asset enqueue ─────────────────────────────────────────────────────────

	/**
	 * Sanitizes the reporting transport setting.
	 *
	 * @param mixed $transport Submitted transport.
	 * @return string A known transport key.
	 */
	public function sanitize_reporting_transport( mixed $transport ): string {
		return Policy_Builder::sanitize_reporting_transport( $transport );
	}

	/**
	 * Sanitizes the submitted automation configuration and keeps only modes this build can use.
	 *
	 * @param mixed $config Submitted configuration.
	 * @return array The normalised configuration.
	 */
	public function sanitize_automation_config( mixed $config ): array {
		$raw        = is_array( $config ) ? $config : array();
		$normalised = ( new Automation_Config() )->normalise_admin_input( $raw );

		foreach ( $normalised as $surface => $surface_config ) {
			$requested_mode = strtolower( trim( (string) ( $raw[ $surface ]['mode'] ?? '' ) ) );
			// A requested mode this build doesn't even recognise (e.g. the
			// identifier of a mode only some other build's extension
			// registers) is deliberately indistinguishable here from any
			// other unrecognised input -- no notice at all, matching how
			// genuinely-garbage input has always behaved. Only a
			// REGISTERED-but-currently-unavailable mode (Automation_Mode_
			// Registry::is_valid_mode() true) gets this generic notice,
			// using whatever label that mode itself is registered under.
			if ( '' !== $requested_mode && $requested_mode !== $surface_config['mode'] && Automation_Mode_Registry::is_valid_mode( $requested_mode ) ) {
				add_settings_error(
					'wp_sam_automation_config',
					'wp_sam_automation_mode_unavailable',
					sprintf(
						/* translators: 1: the requested mode's label, 2: the mode it was kept on instead */
						__( '"%1$s" mode is not currently available. The affected surface was kept on "%2$s" instead.', 'vcns-security-automation-manager' ),
						Automation_Config::mode_label( $requested_mode ),
						Automation_Config::mode_label( $surface_config['mode'] )
					),
					'warning'
				);
			}
		}

		return $normalised;
	}

	/**
	 * Admin-page hook suffixes this plugin registers, shared by enqueue_assets()
	 * and filter_admin_footer_text() so the list only lives in one place.
	 *
	 * WordPress derives a submenu's hook suffix from sanitize_title() of the
	 * top-level menu's title text, not its slug -- since the top-level menu
	 * title is "Security Automation Manager", every submenu hook is prefixed
	 * "security-automation-manager_page_".
	 */
	private function plugin_page_hooks(): array {
		return array(
			'toplevel_page_security-automation-manager',
			'security-automation-manager_page_security-automation-manager-welcome',
			'security-automation-manager_page_security-automation-manager-observe',
			'security-automation-manager_page_security-automation-manager-decide',
			'security-automation-manager_page_security-automation-manager-control',
			'security-automation-manager_page_security-automation-manager-verify',
			'security-automation-manager_page_security-automation-manager-dashboard',
			'security-automation-manager_page_security-automation-manager-xfo',
			'security-automation-manager_page_security-automation-manager-xcto',
			'security-automation-manager_page_security-automation-manager-information-masking',
			'security-automation-manager_page_security-automation-manager-cache-control',
			'security-automation-manager_page_security-automation-manager-referrer-policy',
			'security-automation-manager_page_security-automation-manager-permissions-policy',
			'security-automation-manager_page_security-automation-manager-hsts',
			'security-automation-manager_page_security-automation-manager-reverse-tabnabbing',
			'security-automation-manager_page_security-automation-manager-scripts',
			'security-automation-manager_page_security-automation-manager-cross-origin',
			'security-automation-manager_page_security-automation-manager-intelligence',
			'security-automation-manager_page_security-automation-manager-traffic',
			'security-automation-manager_page_security-automation-manager-baseline',
			// Missing from 2.9.44 (when the page was added) until 2.11.5: the
			// page rendered without admin.css (every info popover stayed open,
			// stacked down the table) and without admin.js, whose shared
			// Reason field is the only way the Campaigns forms get their
			// required note -- so Acknowledge, Dismiss and Block all silently
			// did nothing. AdminUITest now checks every registered page.
			'security-automation-manager_page_security-automation-manager-advanced',
		);
	}

	/** Hook suffix for the Certificates page -- kept separate from plugin_page_hooks() because this page deliberately does not load the shared wp-sam-admin bundle (see class docblock on page-certificates.php: "self-contained... unrelated to the header pillars beyond sharing the same admin and audit plumbing"). */
	private function certificates_page_hook(): string {
		return 'security-automation-manager_page_security-automation-manager-certificates';
	}

	/**
	 * Loads the admin scripts and styles on this plugin's screens only.
	 *
	 * @param string $hook_suffix Current admin page hook suffix.
	 * @return void
	 */
	public function enqueue_assets( string $hook_suffix ): void {
		$is_shared_admin_page = in_array( $hook_suffix, $this->plugin_page_hooks(), true );
		$is_certificates_page = $this->certificates_page_hook() === $hook_suffix;

		if ( ! $is_shared_admin_page && ! $is_certificates_page ) {
			return;
		}

		if ( $is_shared_admin_page ) {
			wp_enqueue_style(
				'wp-sam-admin',
				WP_SAM_URL . 'assets/css/admin.css',
				array(),
				WP_SAM_VERSION
			);

			wp_enqueue_script(
				'wp-sam-admin',
				WP_SAM_URL . 'assets/js/admin.js',
				array( 'jquery' ),
				WP_SAM_VERSION,
				true
			);

			wp_localize_script(
				'wp-sam-admin',
				'wpSamAdmin',
				array(
					'ajaxUrl'   => admin_url( 'admin-ajax.php' ),
					'restUrl'   => esc_url_raw( rest_url( 'sam/v1/admin/' ) ),
					'nonce'     => wp_create_nonce( 'wp_sam_admin_nonce' ),
					'restNonce' => wp_create_nonce( 'wp_rest' ),
					'i18n'      => array(
						'scanning'               => __( 'Scanning…', 'vcns-security-automation-manager' ),
						'scanDone'               => __( 'Scan complete.', 'vcns-security-automation-manager' ),
						'scanError'              => __( 'Scan failed. Check error log.', 'vcns-security-automation-manager' ),
						'reasonRequired'         => __( 'A decision reason is required.', 'vcns-security-automation-manager' ),
						'enforceReasonPrompt'    => __( 'Reason for promoting this surface to enforce mode:', 'vcns-security-automation-manager' ),
						'enforceAdminMediaNote'  => __( "Enforcing Admin stops WordPress's editing screens working: the block editor's editing area stays blank, and the Media Library grid view and the media window don't open. Keep Admin in report-only on any site where people edit content.", 'vcns-security-automation-manager' ),
						'failedSwitchMode'       => __( 'Failed to switch mode.', 'vcns-security-automation-manager' ),
						'failedSave'             => __( 'Failed to save.', 'vcns-security-automation-manager' ),
						'failedSwitchAutomation' => __( 'Failed to switch automation mode.', 'vcns-security-automation-manager' ),
						'couldNotRecord'         => __( 'Could not record policy decision.', 'vcns-security-automation-manager' ),
						'enterUrl'               => __( 'Enter the exact URL to fetch and hash first.', 'vcns-security-automation-manager' ),
						'couldNotHash'           => __( 'Could not compute a hash for that URL.', 'vcns-security-automation-manager' ),
						'failedHash'             => __( 'Failed to compute hash.', 'vcns-security-automation-manager' ),
						'requestFailed'          => __( 'Request failed.', 'vcns-security-automation-manager' ),
						'invalidPattern'         => __( 'Invalid pattern.', 'vcns-security-automation-manager' ),
						'patternMatches'         => __( 'Matches.', 'vcns-security-automation-manager' ),
						'patternNoMatch'         => __( 'Does not match.', 'vcns-security-automation-manager' ),
						'reasonIsRequired'       => __( 'Reason is required.', 'vcns-security-automation-manager' ),
						'approve'                => __( 'Approve', 'vcns-security-automation-manager' ),
						'reject'                 => __( 'Reject', 'vcns-security-automation-manager' ),
						'revert'                 => __( 'Revert', 'vcns-security-automation-manager' ),
						'undo'                   => __( 'Undo', 'vcns-security-automation-manager' ),
						'approvePrompt'          => __( 'Why should this source be approved?', 'vcns-security-automation-manager' ),
						'rejectPrompt'           => __( 'Why should this source be rejected and suppressed?', 'vcns-security-automation-manager' ),
						'revertPrompt'           => __( 'Why should this approved source be reverted and suppressed?', 'vcns-security-automation-manager' ),
						'undoPrompt'             => __( 'Why should this decision be undone?', 'vcns-security-automation-manager' ),
						'stateApproved'          => __( 'Approved', 'vcns-security-automation-manager' ),
						'stateDenied'            => __( 'Denied', 'vcns-security-automation-manager' ),
						'statePending'           => __( 'Pending', 'vcns-security-automation-manager' ),
					),
				)
			);
		}

		if ( $is_certificates_page ) {
			// No dependencies, no localised data -- pure DOM behaviour (see
			// assets/js/certificates.js's own header comment).
			wp_enqueue_script(
				'wp-sam-certificates',
				WP_SAM_URL . 'assets/js/certificates.js',
				array(),
				WP_SAM_VERSION,
				true
			);
		}
	}

	// ── Page renderers ────────────────────────────────────────────────────────

	/**
	 * Renders the Overview admin page for users who can manage options.
	 *
	 * @return void
	 */
	public function render_overview(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to view this page.', 'vcns-security-automation-manager' ) );
		}
		$readiness = ( new Readiness_Checker() )->get_report();
		require WP_SAM_DIR . 'includes/admin/views/page-overview.php';
	}

	/**
	 * Renders the CSP dashboard admin page for users who can manage options.
	 *
	 * @return void
	 */
	public function render_dashboard(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to view this page.', 'vcns-security-automation-manager' ) );
		}
		require WP_SAM_DIR . 'includes/admin/views/page-csp-dashboard.php';
	}

	/**
	 * Renders the X-Frame-Options admin page.
	 *
	 * @return void
	 */
	public function render_x_frame_options(): void {
		$this->render_pillar_page(
			X_Frame_Options_Builder::PILLAR_KEY,
			__( 'X-Frame-Options', 'vcns-security-automation-manager' ),
			'X-Frame-Options',
			'<p>' . esc_html__( 'Controls whether this site may be embedded in a frame or iframe on another site, as a defense against clickjacking -- an attack that hides this site inside an invisible frame on another page, so a visitor who thinks they are clicking something on that page is actually clicking a button or link on this site underneath. CSP\'s frame-ancestors directive supersedes this header in browsers that support it; X-Frame-Options remains a fallback for older browsers that don\'t.', 'vcns-security-automation-manager' ) . '</p>',
			array(
				'DENY'       => __( 'DENY -- never allow framing', 'vcns-security-automation-manager' ),
				'SAMEORIGIN' => __( 'SAMEORIGIN -- allow framing only by pages on this same site', 'vcns-security-automation-manager' ),
			)
		);
	}

	/**
	 * Renders the X-Content-Type-Options admin page.
	 *
	 * @return void
	 */
	public function render_x_content_type_options(): void {
		$this->render_pillar_page(
			X_Content_Type_Options_Builder::PILLAR_KEY,
			__( 'X-Content-Type-Options', 'vcns-security-automation-manager' ),
			'X-Content-Type-Options',
			'<p>' . esc_html__( 'Stops browsers from guessing ("MIME-sniffing") a response\'s content type away from what the server declared. Without it, a browser can decide on its own that a response is actually HTML or a script -- based on what its content looks like, not the type the server sent -- and run it as code; a classic case is a file a visitor uploads (an image, a document) that gets served back and executed instead of staying inert data. nosniff is the only defined value for this header, so each surface is simply on or off.', 'vcns-security-automation-manager' ) . '</p>',
			null
		);
	}

	/**
	 * Renders the Information Masking admin page for users who can manage options.
	 *
	 * @return void
	 */
	public function render_information_masking(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to view this page.', 'vcns-security-automation-manager' ) );
		}
		require WP_SAM_DIR . 'includes/admin/views/page-information-masking.php';
	}

	/**
	 * Renders the Cache-Control admin page for users who can manage options.
	 *
	 * @return void
	 */
	public function render_cache_control(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to view this page.', 'vcns-security-automation-manager' ) );
		}
		require WP_SAM_DIR . 'includes/admin/views/page-cache-control.php';
	}

	/**
	 * Renders the Cross-Origin admin page for users who can manage options.
	 *
	 * @return void
	 */
	public function render_cross_origin(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to view this page.', 'vcns-security-automation-manager' ) );
		}
		require WP_SAM_DIR . 'includes/admin/views/page-cross-origin.php';
	}

	/**
	 * Renders the Intelligence admin page for users who can manage options.
	 *
	 * @return void
	 */
	public function render_intelligence(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to view this page.', 'vcns-security-automation-manager' ) );
		}
		require WP_SAM_DIR . 'includes/admin/views/page-intelligence.php';
	}

	/**
	 * Renders the Traffic admin page for users who can manage options.
	 *
	 * @return void
	 */
	public function render_traffic(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to view this page.', 'vcns-security-automation-manager' ) );
		}
		require WP_SAM_DIR . 'includes/admin/views/page-traffic.php';
	}

	/**
	 * Renders the Baseline admin page for users who can manage options.
	 *
	 * @return void
	 */
	public function render_baseline(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to view this page.', 'vcns-security-automation-manager' ) );
		}
		require WP_SAM_DIR . 'includes/admin/views/page-baseline.php';
	}

	/**
	 * Renders the Advanced admin page for users who can manage options.
	 *
	 * @return void
	 */
	public function render_advanced(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to view this page.', 'vcns-security-automation-manager' ) );
		}
		require WP_SAM_DIR . 'includes/admin/views/page-advanced.php';
	}

	/**
	 * Renders the Observe admin page for users who can manage options.
	 *
	 * @return void
	 */
	public function render_observe(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to view this page.', 'vcns-security-automation-manager' ) );
		}
		require WP_SAM_DIR . 'includes/admin/views/page-observe.php';
	}

	/**
	 * Renders the Decide admin page for users who can manage options.
	 *
	 * @return void
	 */
	public function render_decide(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to view this page.', 'vcns-security-automation-manager' ) );
		}
		require WP_SAM_DIR . 'includes/admin/views/page-decide.php';
	}

	/**
	 * Renders the Control admin page for users who can manage options.
	 *
	 * @return void
	 */
	public function render_control(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to view this page.', 'vcns-security-automation-manager' ) );
		}
		require WP_SAM_DIR . 'includes/admin/views/page-control.php';
	}

	/**
	 * Renders the Verify admin page for users who can manage options.
	 *
	 * @return void
	 */
	public function render_verify(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to view this page.', 'vcns-security-automation-manager' ) );
		}
		require WP_SAM_DIR . 'includes/admin/views/page-verify.php';
	}

	/**
	 * Renders the Welcome / Personal Preferences editor. $is_first_run only
	 * changes the page's intro copy (view still shows the same four
	 * questions either way) -- true when the current user has not yet
	 * completed or skipped onboarding, so the view can greet a first-time
	 * visitor differently from someone deliberately revisiting their
	 * preferences later.
	 */
	public function render_welcome(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to view this page.', 'vcns-security-automation-manager' ) );
		}
		$is_first_run = ! Presentation_Preferences::has_completed_onboarding( get_current_user_id() );
		$wp_sam_prefs = Presentation_Preferences::get_for_user();
		require WP_SAM_DIR . 'includes/admin/views/page-welcome.php';
	}

	/**
	 * Renders the Referrer-Policy admin page.
	 *
	 * @return void
	 */
	public function render_referrer_policy(): void {
		// Values the spec itself singles out as risky get a short warning
		// suffix rather than appearing as a bare token indistinguishable
		// from the safe options around it -- unsafe-url always sends the
		// full URL, including path and query string, even cross-origin and
		// even on a downgrade from HTTPS to plain HTTP. The full
		// explanation lives in the intro copy below, not the option label
		// itself, so the dropdown stays a sensible width.
		$risky_value_labels = array(
			/* translators: %s: policy value token */
			'unsafe-url' => __( '%s (not recommended)', 'vcns-security-automation-manager' ),
		);

		$options = array();
		foreach ( Referrer_Policy_Builder::VALID_VALUES as $value ) {
			if ( Referrer_Policy_Builder::DEFAULT_VALUE === $value ) {
				$options[ $value ] = sprintf(
					/* translators: %s: policy value token */
					__( '%s (recommended)', 'vcns-security-automation-manager' ),
					$value
				);
			} elseif ( isset( $risky_value_labels[ $value ] ) ) {
				$options[ $value ] = sprintf( $risky_value_labels[ $value ], $value );
			} else {
				$options[ $value ] = $value;
			}
		}

		$this->render_pillar_page(
			Referrer_Policy_Builder::PILLAR_KEY,
			__( 'Referrer-Policy', 'vcns-security-automation-manager' ),
			'Referrer-Policy',
			'<p>' . esc_html__( 'Controls how much of this site\'s URL is sent as the Referer header when a user follows a link away from it. Sent as an HTTP header only -- this plugin does not inject a <meta name="referrer"> tag into page content.', 'vcns-security-automation-manager' ) . '</p>'
			. '<p class="description">' . esc_html__( '"unsafe-url" is marked not recommended because it always sends the full URL -- including the query string -- to every destination, even a different origin, even one reached over plain HTTP after a downgrade from HTTPS.', 'vcns-security-automation-manager' ) . '</p>',
			$options
		);
	}

	/**
	 * Renders the Permissions-Policy admin page for users who can manage options.
	 *
	 * @return void
	 */
	public function render_permissions_policy(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to view this page.', 'vcns-security-automation-manager' ) );
		}
		require WP_SAM_DIR . 'includes/admin/views/page-permissions-policy.php';
	}

	/**
	 * Shared renderer for the "simple" per-surface pillar pages -- see
	 * includes/admin/views/page-pillar-simple.php for the shared template.
	 *
	 * @param string                    $pillar_key    Pillar key, as registered in Pillar_Registry.
	 * @param string                    $page_title    Page heading.
	 * @param string                    $header_name   HTTP header the pillar sends.
	 * @param string                    $intro_html    Pre-escaped introductory HTML shown under the heading.
	 * @param array<string,string>|null $value_options Value => label options, or null for no picker (e.g. X-Content-Type-Options).
	 * @param string                    $warning_html  Optional prominent warning notice for a pillar with real breakage risk (e.g. Cross-Origin-Opener-Policy); '' for none.
	 * @return void
	 */
	private function render_pillar_page( string $pillar_key, string $page_title, string $header_name, string $intro_html, ?array $value_options, string $warning_html = '' ): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to view this page.', 'vcns-security-automation-manager' ) );
		}
		require WP_SAM_DIR . 'includes/admin/views/page-pillar-simple.php';
	}

	/**
	 * Renders the HSTS admin page for users who can manage options.
	 *
	 * @return void
	 */
	public function render_hsts(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to view this page.', 'vcns-security-automation-manager' ) );
		}
		require WP_SAM_DIR . 'includes/admin/views/page-hsts.php';
	}

	/**
	 * Renders the Reverse Tabnabbing admin page for users who can manage options.
	 *
	 * @return void
	 */
	public function render_reverse_tabnabbing(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to view this page.', 'vcns-security-automation-manager' ) );
		}
		require WP_SAM_DIR . 'includes/admin/views/page-reverse-tabnabbing.php';
	}

	/**
	 * Renders the Scripts admin page for users who can manage options.
	 *
	 * @return void
	 */
	public function render_scripts(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to view this page.', 'vcns-security-automation-manager' ) );
		}
		require WP_SAM_DIR . 'includes/admin/views/page-scripts.php';
	}

	/**
	 * Handles the Reset Data form post: checks the nonce, the capability and the current password, resets plugin data, then redirects to `security-automation-manager&tab=recovery`.
	 *
	 * @return void
	 */
	public function handle_reset_data(): void {
		check_admin_referer( 'wp_sam_reset_data' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to reset plugin data.', 'vcns-security-automation-manager' ) );
		}

		$password     = (string) wp_unslash( $_POST['wp_sam_current_password'] ?? '' ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- a password must be compared verbatim and is never stored or echoed.
		$confirmation = sanitize_text_field( wp_unslash( $_POST['wp_sam_reset_confirmation'] ?? '' ) );

		if ( 'RESET SAM PLUGIN DATA' !== $confirmation || ! $this->current_user_password_is_valid( $password ) ) {
			$this->redirect_to_recovery( 'failed' );
		}

		$result = ( new Data_Resetter() )->reset();

		$this->redirect_to_recovery(
			empty( $result['tables_failed'] ) ? 'success' : 'partial'
		);
	}

	/**
	 * Restores a pre-migration configuration snapshot. Overwrites current
	 * CSP policy profiles, source/hash approvals, pillar profiles,
	 * dependency classifications, and certificate records with the
	 * snapshotted values -- a meaningfully destructive action (a previously
	 * blocked source could become approved again, for example), so it
	 * requires the same explicit confirmation checkbox pattern as other
	 * state-changing actions on this page, short of the full reset flow's
	 * heavier password+typed-phrase requirement since this only replaces
	 * plugin configuration, not all plugin data.
	 */
	public function handle_restore_snapshot(): void {
		check_admin_referer( 'wp_sam_restore_snapshot' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to restore plugin configuration.', 'vcns-security-automation-manager' ) );
		}

		$snapshot_id = intval( wp_unslash( $_POST['wp_sam_snapshot_id'] ?? 0 ) );
		$confirmed   = ! empty( $_POST['wp_sam_restore_confirmation'] );

		if ( $snapshot_id <= 0 || ! $confirmed ) {
			$this->redirect_to_recovery_restore( 'failed', __( 'Confirmation checkbox was not checked.', 'vcns-security-automation-manager' ) );
		}

		$result = Rollback_Guard::restore_snapshot( $snapshot_id );

		if ( ! $result['ok'] ) {
			$this->redirect_to_recovery_restore( 'failed', (string) ( $result['reason'] ?? '' ) );
		}

		$this->redirect_to_recovery_restore(
			! empty( $result['partial'] ) ? 'partial' : 'success',
			! empty( $result['partial'] ) ? implode( ', ', $result['tables_skipped'] ?? array() ) : ''
		);
	}

	/**
	 * Streams a JSON configuration export as a file download. Read-only --
	 * unlike the other handlers on this page, nothing here is destructive,
	 * so this only needs capability + nonce, no typed confirmation.
	 */
	public function handle_export_config(): void {
		check_admin_referer( 'wp_sam_export_config' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to export plugin configuration.', 'vcns-security-automation-manager' ) );
		}

		$export   = ( new Config_Portability( $this->plugin->audit ) )->export();
		$filename = sprintf( 'security-automation-manager-config-%s.json', gmdate( 'Y-m-d' ) );

		nocache_headers();
		header( 'Content-Type: application/json; charset=utf-8' );
		header( 'Content-Disposition: attachment; filename="' . $filename . '"' );
		echo wp_json_encode( $export, JSON_PRETTY_PRINT );
		exit;
	}

	/**
	 * Imports a previously-exported configuration file. The uploaded file
	 * is read directly from PHP's temp upload path and decoded in memory --
	 * never written into the uploads directory, so there's nothing left
	 * behind to clean up or that a direct URL could later serve.
	 * Config_Portability::apply() only ever writes option/table names it
	 * already allowlists by name; nothing here trusts the file's contents
	 * beyond that.
	 */
	public function handle_import_config(): void {
		check_admin_referer( 'wp_sam_import_config' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to import plugin configuration.', 'vcns-security-automation-manager' ) );
		}

		if ( empty( $_POST['wp_sam_import_confirmation'] ) ) {
			$this->redirect_to_recovery_import( 'failed', __( 'Confirmation checkbox was not checked.', 'vcns-security-automation-manager' ) );
		}

		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized,WordPress.Security.ValidatedSanitizedInput.InputNotValidated -- PHP-generated upload temp path, verified with is_uploaded_file() before use.
		if ( empty( $_FILES['wp_sam_import_file']['tmp_name'] ) || ! is_uploaded_file( $_FILES['wp_sam_import_file']['tmp_name'] ) ) {
			$this->redirect_to_recovery_import( 'failed', __( 'No file was uploaded.', 'vcns-security-automation-manager' ) );
		}

		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_read_file_get_contents,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized,WordPressVIPMinimum.Performance.FetchingRemoteData.FileGetContentsUnknown -- a temp upload path, not a plugin-tree file; WP_Filesystem is unavailable this early and unnecessary for a one-shot read of PHP's own upload temp file.
		$contents = file_get_contents( $_FILES['wp_sam_import_file']['tmp_name'] );
		$decoded  = false !== $contents ? json_decode( $contents, true ) : null;

		$portability = new Config_Portability( $this->plugin->audit );
		$validation  = $portability->validate( $decoded );
		if ( ! $validation['ok'] ) {
			$this->redirect_to_recovery_import( 'failed', (string) ( $validation['reason'] ?? '' ) );
		}

		$portability->apply( $decoded );

		$this->redirect_to_recovery_import( 'success' );
	}

	/**
	 * Redirects to `security-automation-manager&tab=recovery` with the result of a snapshot restore, then exits.
	 *
	 * @param string $result Result code.
	 * @param string $reason Optional failure reason.
	 * @return void
	 */
	private function redirect_to_recovery_restore( string $result, string $reason = '' ): void {
		$args = array(
			'tab'            => 'recovery',
			'wp_sam_restore' => $result,
		);
		if ( '' !== $reason ) {
			$args['wp_sam_restore_reason'] = rawurlencode( $reason );
		}

		$url = add_query_arg( $args, admin_url( 'admin.php?page=security-automation-manager#wp-sam-rollback' ) );

		wp_safe_redirect( $url );
		exit;
	}

	/**
	 * Dismisses the competing-CSP-header banner on the CSP dashboard by
	 * recording the dismissal moment. The banner query only shows audit
	 * findings newer than this timestamp, so everything logged so far is
	 * hidden while the audit log itself is left untouched; a NEW finding
	 * (Conflict_Detector or Violation_Reporter both throttle at the source,
	 * so a still-live conflict re-logs within about an hour of new traffic)
	 * brings the banner back on its own.
	 */
	public function handle_dismiss_conflicts(): void {
		check_admin_referer( 'wp_sam_dismiss_conflicts' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to dismiss these notices.', 'vcns-security-automation-manager' ) );
		}

		update_option( 'wp_sam_conflict_dismissed_at', current_time( 'mysql', true ), false );

		$url = admin_url( 'admin.php?page=security-automation-manager-dashboard' );
		$tab = sanitize_key( wp_unslash( $_POST['wp_sam_return_tab'] ?? '' ) );
		if ( '' !== $tab ) {
			$url = add_query_arg( 'tab', $tab, $url ); // Unknown values fall back to the default tab in the view.
		}

		wp_safe_redirect( $url );
		exit;
	}

	// ── Continuous Intelligence: scanner/vendor identity (Phase 3D) ──────────

	/**
	 * Handles the scanner identity decision form post: checks the nonce and the manage_options capability, records an authorise, deny or clear decision with a note, then redirects to `security-automation-manager-intelligence&tab=identities`.
	 *
	 * @return void
	 */
	public function handle_scanner_identity_decide(): void {
		check_admin_referer( 'wp_sam_scanner_identity_decide' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to make this decision.', 'vcns-security-automation-manager' ) );
		}

		$id       = intval( wp_unslash( $_POST['identity_id'] ?? 0 ) );
		$decision = sanitize_key( wp_unslash( $_POST['decision'] ?? '' ) );
		$note     = sanitize_text_field( wp_unslash( $_POST['note'] ?? '' ) );

		if ( $id > 0 && '' !== trim( $note ) ) {
			$store = new Scanner_Identity_Store();
			$user  = get_current_user_id();

			if ( 'authorise' === $decision ) {
				$store->authorise( $id, $user, $note );
			} elseif ( 'deny' === $decision ) {
				$store->deny( $id, $user, $note );
			} elseif ( 'clear' === $decision ) {
				$store->clear_decision( $id, $user, $note );
			}
		}

		$url = admin_url( 'admin.php?page=security-automation-manager-intelligence&tab=identities' );
		wp_safe_redirect( $url );
		exit;
	}

	/**
	 * Handles the scanner vendor form post: checks the nonce and the manage_options capability, adds or updates a vendor in the catalogue, then redirects to `security-automation-manager-intelligence&tab=vendors`.
	 *
	 * @return void
	 */
	public function handle_scanner_vendor_upsert(): void {
		check_admin_referer( 'wp_sam_scanner_vendor_upsert' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to manage the vendor catalogue.', 'vcns-security-automation-manager' ) );
		}

		$store = new Scanner_Vendor_Store();
		$store->upsert(
			sanitize_text_field( wp_unslash( $_POST['vendor_key'] ?? '' ) ),
			sanitize_text_field( wp_unslash( $_POST['vendor_name'] ?? '' ) ),
			sanitize_key( wp_unslash( $_POST['category'] ?? '' ) ),
			sanitize_text_field( wp_unslash( $_POST['ua_pattern'] ?? '' ) ),
			$this->split_lines( sanitize_textarea_field( wp_unslash( is_scalar( $_POST['rdns_suffixes'] ?? null ) ? $_POST['rdns_suffixes'] : '' ) ) ),
			$this->split_lines( sanitize_textarea_field( wp_unslash( is_scalar( $_POST['cidr_ranges'] ?? null ) ? $_POST['cidr_ranges'] : '' ) ) ),
			sanitize_text_field( wp_unslash( $_POST['source_url'] ?? '' ) ),
			sanitize_key( wp_unslash( $_POST['verification_method'] ?? '' ) ),
			sanitize_textarea_field( wp_unslash( $_POST['notes'] ?? '' ) )
		);

		wp_safe_redirect( admin_url( 'admin.php?page=security-automation-manager-intelligence&tab=vendors' ) );
		exit;
	}

	/**
	 * Handles the scanner vendor delete form post: checks the nonce and the manage_options capability, removes a vendor from the catalogue, then redirects to `security-automation-manager-intelligence&tab=vendors`.
	 *
	 * @return void
	 */
	public function handle_scanner_vendor_delete(): void {
		check_admin_referer( 'wp_sam_scanner_vendor_delete' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to manage the vendor catalogue.', 'vcns-security-automation-manager' ) );
		}

		$vendor_key = sanitize_text_field( wp_unslash( $_POST['vendor_key'] ?? '' ) );
		if ( '' !== $vendor_key ) {
			( new Scanner_Vendor_Store() )->delete( $vendor_key );
		}

		wp_safe_redirect( admin_url( 'admin.php?page=security-automation-manager-intelligence&tab=vendors' ) );
		exit;
	}

	/**
	 * Splits a textarea's raw value into lines.
	 *
	 * @param string $raw Raw textarea value.
	 * @return array<string> Non-empty, trimmed lines from a textarea's raw value.
	 */
	private function split_lines( string $raw ): array {
		$lines = preg_split( '/\r\n|\r|\n/', $raw );
		$lines = false !== $lines ? $lines : array();
		return array_values( array_filter( array_map( 'trim', $lines ) ) );
	}

	// ── Traffic Controls (Phase 3E) ───────────────────────────────────────────

	/**
	 * Handles the traffic policy form post: checks the nonce and the manage_options capability, saves the rate limit and login lockout settings for a surface, then redirects to `security-automation-manager-traffic&tab=policy`.
	 *
	 * @return void
	 */
	public function handle_traffic_policy_update(): void {
		check_admin_referer( 'wp_sam_traffic_policy_update' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to manage traffic controls.', 'vcns-security-automation-manager' ) );
		}

		$surface = sanitize_key( wp_unslash( $_POST['surface'] ?? '' ) );
		( new Traffic_Policy_Store() )->update(
			$surface,
			sanitize_key( wp_unslash( $_POST['mode'] ?? 'observe' ) ),
			intval( wp_unslash( $_POST['rate_limit_max_requests'] ?? 0 ) ),
			intval( wp_unslash( $_POST['rate_limit_window_seconds'] ?? 0 ) ),
			intval( wp_unslash( $_POST['login_max_failed_attempts'] ?? 0 ) ),
			intval( wp_unslash( $_POST['login_lockout_seconds'] ?? 0 ) )
		);

		wp_safe_redirect( admin_url( 'admin.php?page=security-automation-manager-traffic&tab=policy' ) );
		exit;
	}

	/**
	 * Adds an IP allow/block rule. A block rule covering the requesting
	 * administrator's own current address is held for confirmation first,
	 * the same way handle_network_rule_add() holds an ASN or country rule
	 * (see network_rule_lockout_warning()): Traffic_Guard applies an explicit
	 * IP block even to a logged-in administrator, and a block always wins
	 * over an allow for the same address, so nothing else would stop it.
	 */
	public function handle_ip_rule_add(): void {
		check_admin_referer( 'wp_sam_ip_rule_add' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to manage traffic controls.', 'vcns-security-automation-manager' ) );
		}

		$list_type  = sanitize_key( wp_unslash( $_POST['list_type'] ?? 'block' ) );
		$cidr       = sanitize_text_field( wp_unslash( $_POST['cidr'] ?? '' ) );
		$surface    = sanitize_key( wp_unslash( $_POST['surface'] ?? '' ) );
		$reason     = sanitize_textarea_field( wp_unslash( $_POST['reason'] ?? '' ) );
		$expires_in = isset( $_POST['expires_in_hours'] ) ? absint( $_POST['expires_in_hours'] ) : 0;
		$user_id    = get_current_user_id();

		if ( 'block' === $list_type && empty( $_POST['confirm_lockout_risk'] ) ) {
			$lockout_message = $this->ip_rule_lockout_warning( $cidr );
			if ( null !== $lockout_message ) {
				set_transient(
					self::IP_RULE_LOCKOUT_TRANSIENT_PREFIX . $user_id,
					array(
						'list_type'        => $list_type,
						'cidr'             => $cidr,
						'surface'          => $surface,
						'reason'           => $reason,
						'expires_in_hours' => $expires_in,
						'message'          => $lockout_message,
					),
					5 * MINUTE_IN_SECONDS
				);

				wp_safe_redirect( admin_url( 'admin.php?page=security-automation-manager-traffic&tab=ip-rules#wp-sam-ip-rule-add' ) );
				exit;
			}
		}

		( new Ip_Rule_Store() )->add(
			$list_type,
			$cidr,
			$surface,
			$reason,
			$user_id,
			$expires_in > 0 ? $expires_in * HOUR_IN_SECONDS : null
		);

		delete_transient( self::IP_RULE_LOCKOUT_TRANSIENT_PREFIX . $user_id );

		wp_safe_redirect( admin_url( 'admin.php?page=security-automation-manager-traffic&tab=ip-rules' ) );
		exit;
	}

	/**
	 * Checks whether a block rule would lock out the requesting administrator.
	 *
	 * @param string $cidr IP address or CIDR range about to be blocked.
	 * @return string|null A warning when blocking $cidr would block the requesting administrator's own current address, otherwise null.
	 */
	private function ip_rule_lockout_warning( string $cidr ): ?string {
		$own_ip = Ip_Resolver::resolve();
		if ( '' === $own_ip || ! ( new Ip_Rule_Store() )->covers( $cidr, $own_ip ) ) {
			return null;
		}

		return sprintf(
			/* translators: 1: the administrator's own IP address, 2: the IP address or range being blocked */
			__( 'Your own current IP address (%1$s) is inside %2$s, so this rule would block you too. A block rule applies even to a logged-in administrator, and an allow rule for the same address does not override it. Tick the box below and add it anyway if you\'re sure (e.g. you have another way to reach this site).', 'vcns-security-automation-manager' ),
			$own_ip,
			trim( $cidr )
		);
	}

	/**
	 * Handles the IP rule delete form post: checks the nonce and the manage_options capability, deletes an IP rule, then redirects to `security-automation-manager-traffic&tab=ip-rules`.
	 *
	 * @return void
	 */
	public function handle_ip_rule_delete(): void {
		check_admin_referer( 'wp_sam_ip_rule_delete' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to manage traffic controls.', 'vcns-security-automation-manager' ) );
		}

		( new Ip_Rule_Store() )->delete( intval( wp_unslash( $_POST['rule_id'] ?? 0 ) ) );

		wp_safe_redirect( admin_url( 'admin.php?page=security-automation-manager-traffic&tab=ip-rules' ) );
		exit;
	}

	/**
	 * Handles the "this site's own addresses" save form post: checks the nonce and the manage_options capability, saves the address list, relabels recorded identities to match, then redirects to `security-automation-manager-traffic&tab=ip-rules` (anchored at the own-addresses panel).
	 *
	 * @return void
	 */
	public function handle_own_addresses_save(): void {
		check_admin_referer( 'wp_sam_own_addresses_save' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to manage traffic controls.', 'vcns-security-automation-manager' ) );
		}

		$result = Own_Address_Store::save( sanitize_textarea_field( wp_unslash( $_POST['own_addresses'] ?? '' ) ) );

		// Rows already on Observe → Continuous Intelligence → Identities
		// would otherwise keep their old label until each address returned.
		$relabelled = ( new Scanner_Identity_Store() )->relabel_own_addresses( new Identity_Resolver( new Scanner_Vendor_Store() ) );

		// Exempting an address from automatic blocking is worth a record of who did it.
		$this->plugin->audit->log(
			'traffic_controls',
			'own_addresses_saved',
			sprintf( 'This site\'s own addresses set to: %s. %d recorded identities relabelled to match.', empty( $result['saved'] ) ? '(none)' : implode( ', ', $result['saved'] ), $relabelled ),
			'info'
		);

		if ( ! empty( $result['rejected'] ) ) {
			set_transient( 'wp_sam_own_addresses_rejected_' . get_current_user_id(), $result['rejected'], 5 * MINUTE_IN_SECONDS );
		}

		wp_safe_redirect( admin_url( 'admin.php?page=security-automation-manager-traffic&tab=ip-rules&own_saved=1&own_relabelled=' . $relabelled . '#wp-sam-own-addresses' ) );
		exit;
	}

	/**
	 * Handles the block release form post: checks the nonce and the manage_options capability, releases a traffic block, then redirects to `security-automation-manager-traffic&tab=blocks`.
	 *
	 * @return void
	 */
	public function handle_traffic_block_release(): void {
		check_admin_referer( 'wp_sam_traffic_block_release' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to manage traffic controls.', 'vcns-security-automation-manager' ) );
		}

		( new Traffic_Block_Store() )->release( intval( wp_unslash( $_POST['block_id'] ?? 0 ) ) );

		wp_safe_redirect( admin_url( 'admin.php?page=security-automation-manager-traffic&tab=blocks' ) );
		exit;
	}

	/**
	 * Handles the block persist form post: checks the nonce and the manage_options capability, makes a traffic block persistent, then redirects to `security-automation-manager-traffic&tab=blocks`.
	 *
	 * @return void
	 */
	public function handle_traffic_block_persist(): void {
		check_admin_referer( 'wp_sam_traffic_block_persist' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to manage traffic controls.', 'vcns-security-automation-manager' ) );
		}

		( new Traffic_Block_Store() )->set_persistent( intval( wp_unslash( $_POST['block_id'] ?? 0 ) ), get_current_user_id() );

		wp_safe_redirect( admin_url( 'admin.php?page=security-automation-manager-traffic&tab=blocks' ) );
		exit;
	}

	/**
	 * Saves the submitted enabled/control_action choice for every currently
	 * registered detector (Phase 4B). Iterates Detector_Registry -- the
	 * canonical set of what exists -- rather than trusting which keys the
	 * submitted form happened to include; a detector missing from $_POST
	 * (an unchecked "Enabled" checkbox never submits its field) is treated
	 * as disabled, standard HTML checkbox semantics.
	 */
	public function handle_detector_policy_update(): void {
		check_admin_referer( 'wp_sam_detector_policy_update' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to manage traffic controls.', 'vcns-security-automation-manager' ) );
		}

		$submitted = isset( $_POST['detector'] ) && is_array( $_POST['detector'] ) ? wp_unslash( $_POST['detector'] ) : array(); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- each row is read through the detector registry's own field allowlist below.
		$policies  = new Detector_Policy_Store();

		foreach ( Detector_Registry::all() as $detector ) {
			$row            = $submitted[ $detector->id() ] ?? array();
			$is_enabled     = ! empty( $row['enabled'] );
			$control_action = isset( $row['control_action'] ) ? sanitize_key( (string) $row['control_action'] ) : $detector->default_control_action();

			$policies->set( $detector->id(), $is_enabled, $control_action, $detector->allowed_control_actions() );
		}

		wp_safe_redirect( admin_url( 'admin.php?page=security-automation-manager-traffic&tab=detectors' ) );
		exit;
	}

	/**
	 * Creates or updates a custom regex detection rule (Phase 4C extension).
	 * On validation failure (e.g. a pattern that doesn't compile), the
	 * errors and the admin's submitted values are stashed in short-lived,
	 * per-user transients so the redirected-to form can show what went
	 * wrong and not lose what was typed -- Custom_Rule_Store::create()/
	 * update() never partially save, so there is nothing to roll back here.
	 */
	public function handle_custom_rule_save(): void {
		check_admin_referer( 'wp_sam_custom_rule_save' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to manage traffic controls.', 'vcns-security-automation-manager' ) );
		}

		$input = array(
			'name'          => sanitize_text_field( wp_unslash( $_POST['name'] ?? '' ) ),
			'pattern'       => wp_unslash( $_POST['pattern'] ?? '' ), // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- a regular expression; sanitizing would corrupt it. Validated by Custom_Rule_Store before saving.
			'subject_field' => sanitize_text_field( wp_unslash( $_POST['subject_field'] ?? '' ) ),
			'severity'      => sanitize_text_field( wp_unslash( $_POST['severity'] ?? '' ) ),
			'surfaces'      => isset( $_POST['surfaces'] ) && is_array( $_POST['surfaces'] ) ? array_map( 'sanitize_text_field', wp_unslash( $_POST['surfaces'] ) ) : array(),
			'description'   => sanitize_textarea_field( wp_unslash( $_POST['description'] ?? '' ) ),
		);

		$rule_store = new Custom_Rule_Store();
		$rule_id    = isset( $_POST['rule_id'] ) ? absint( $_POST['rule_id'] ) : 0;
		$result     = $rule_id > 0 ? $rule_store->update( $rule_id, $input ) : $rule_store->create( $input );

		if ( ! $result['success'] ) {
			set_transient( 'wp_sam_custom_rule_errors_' . get_current_user_id(), $result['errors'], MINUTE_IN_SECONDS );
			set_transient( 'wp_sam_custom_rule_input_' . get_current_user_id(), $input, MINUTE_IN_SECONDS );
			$redirect = admin_url( 'admin.php?page=security-automation-manager-traffic&tab=custom-rules' );
			if ( $rule_id > 0 ) {
				$redirect = add_query_arg( 'edit', $rule_id, $redirect );
			}
			wp_safe_redirect( $redirect );
			exit;
		}

		wp_safe_redirect( admin_url( 'admin.php?page=security-automation-manager-traffic&tab=custom-rules' ) );
		exit;
	}

	/**
	 * Handles the custom rule delete form post: checks the nonce and the manage_options capability, deletes a custom detector rule, then redirects to `security-automation-manager-traffic&tab=custom-rules`.
	 *
	 * @return void
	 */
	public function handle_custom_rule_delete(): void {
		check_admin_referer( 'wp_sam_custom_rule_delete' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to manage traffic controls.', 'vcns-security-automation-manager' ) );
		}

		( new Custom_Rule_Store() )->delete( intval( wp_unslash( $_POST['rule_id'] ?? 0 ) ) );

		wp_safe_redirect( admin_url( 'admin.php?page=security-automation-manager-traffic&tab=custom-rules' ) );
		exit;
	}

	/**
	 * "Test a pattern" tool on the Custom Rules tab -- compiles $pattern
	 * against $sample without persisting anything. Returns null (rendered
	 * as neither a match nor a non-match) for an invalid pattern, exactly
	 * like Custom_Rule_Store::test()'s own contract.
	 */
	public function ajax_test_custom_rule(): void {
		check_ajax_referer( 'wp_sam_admin_nonce', 'nonce' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( null, 403 );
		}

		$pattern = (string) wp_unslash( $_POST['pattern'] ?? '' ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- a regular expression under test; sanitizing would corrupt it. Only compiled for a match preview, never stored.
		$sample  = (string) wp_unslash( $_POST['sample'] ?? '' ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- sample text matched against the pattern for a preview; sanitizing would change the result.

		$matched = ( new Custom_Rule_Store() )->test( $pattern, $sample );

		wp_send_json_success( array( 'matched' => $matched ) );
	}

	// ── Time-bound exceptions (GitHub issue #177) ─────────────────────────────

	/**
	 * Handles the exception form post: checks the nonce and the manage_options capability, creates a security exception, then redirects to `security-automation-manager&tab=exceptions`.
	 *
	 * @return void
	 */
	public function handle_exception_create(): void {
		check_admin_referer( 'wp_sam_exception_create' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to manage exceptions.', 'vcns-security-automation-manager' ) );
		}

		$input = array(
			'control'                 => sanitize_text_field( wp_unslash( $_POST['control'] ?? '' ) ),
			'surface'                 => sanitize_text_field( wp_unslash( $_POST['surface'] ?? '' ) ),
			'weaker_value'            => sanitize_textarea_field( wp_unslash( $_POST['weaker_value'] ?? '' ) ),
			'business_justification'  => sanitize_textarea_field( wp_unslash( $_POST['business_justification'] ?? '' ) ),
			'technical_justification' => sanitize_textarea_field( wp_unslash( $_POST['technical_justification'] ?? '' ) ),
			'owner'                   => sanitize_text_field( wp_unslash( $_POST['owner'] ?? '' ) ),
			'approver'                => sanitize_text_field( wp_unslash( $_POST['approver'] ?? '' ) ),
			'compensating_control'    => sanitize_textarea_field( wp_unslash( $_POST['compensating_control'] ?? '' ) ),
			'risk_classification'     => sanitize_text_field( wp_unslash( $_POST['risk_classification'] ?? '' ) ),
			'reference'               => sanitize_text_field( wp_unslash( $_POST['reference'] ?? '' ) ),
			'is_privileged_override'  => ! empty( $_POST['is_privileged_override'] ),
			'expiry_date'             => sanitize_text_field( wp_unslash( $_POST['expiry_date'] ?? '' ) ),
		);

		$result = ( new Exception_Store() )->create( $input );

		$redirect = admin_url( 'admin.php?page=security-automation-manager&tab=exceptions' );
		if ( ! $result['success'] ) {
			set_transient( 'wp_sam_exception_errors_' . get_current_user_id(), $result['errors'], MINUTE_IN_SECONDS );
			set_transient( 'wp_sam_exception_input_' . get_current_user_id(), $input, MINUTE_IN_SECONDS );
		}
		wp_safe_redirect( $redirect );
		exit;
	}

	/**
	 * Handles the exception extend form post: checks the nonce and the manage_options capability, extends an exception's expiry date, then redirects to `security-automation-manager&tab=exceptions`.
	 *
	 * @return void
	 */
	public function handle_exception_extend(): void {
		check_admin_referer( 'wp_sam_exception_extend' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to manage exceptions.', 'vcns-security-automation-manager' ) );
		}

		$id              = intval( wp_unslash( $_POST['exception_id'] ?? 0 ) );
		$new_expiry_date = sanitize_text_field( wp_unslash( $_POST['new_expiry_date'] ?? '' ) );
		$reason          = sanitize_textarea_field( wp_unslash( $_POST['reason'] ?? '' ) );

		$result = ( new Exception_Store() )->extend( $id, $new_expiry_date, $reason );

		if ( ! $result['success'] ) {
			set_transient( 'wp_sam_exception_errors_' . get_current_user_id(), $result['errors'], MINUTE_IN_SECONDS );
		}
		wp_safe_redirect( admin_url( 'admin.php?page=security-automation-manager&tab=exceptions' ) );
		exit;
	}

	/**
	 * Handles the exception revoke form post: checks the nonce and the manage_options capability, revokes an exception, then redirects to `security-automation-manager&tab=exceptions`.
	 *
	 * @return void
	 */
	public function handle_exception_revoke(): void {
		check_admin_referer( 'wp_sam_exception_revoke' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to manage exceptions.', 'vcns-security-automation-manager' ) );
		}

		$id       = intval( wp_unslash( $_POST['exception_id'] ?? 0 ) );
		$reason   = sanitize_textarea_field( wp_unslash( $_POST['reason'] ?? '' ) );
		$user     = get_userdata( get_current_user_id() );
		$username = $user ? $user->user_login : '';

		$result = ( new Exception_Store() )->revoke( $id, $reason, $username );

		if ( ! $result['success'] ) {
			set_transient( 'wp_sam_exception_errors_' . get_current_user_id(), $result['errors'], MINUTE_IN_SECONDS );
		}
		wp_safe_redirect( admin_url( 'admin.php?page=security-automation-manager&tab=exceptions' ) );
		exit;
	}

	// ── Baseline and Drift (Phase 3F) ─────────────────────────────────────────

	/**
	 * Handles the baseline capture form post: checks the nonce and the manage_options capability, captures the current security state as a new baseline, then redirects to `security-automation-manager-baseline&tab=history`.
	 *
	 * @return void
	 */
	public function handle_baseline_capture(): void {
		check_admin_referer( 'wp_sam_baseline_capture' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to manage the security baseline.', 'vcns-security-automation-manager' ) );
		}

		$builder = new Baseline_State_Builder( $this->plugin->policy_builder );
		$state   = $builder->build();

		( new Baseline_Store() )->approve(
			$state,
			$builder->hash( $state ),
			get_current_user_id(),
			sanitize_textarea_field( wp_unslash( $_POST['note'] ?? '' ) )
		);

		wp_safe_redirect( admin_url( 'admin.php?page=security-automation-manager-baseline&tab=history' ) );
		exit;
	}

	/**
	 * Handles the drift scan form post: checks the nonce and the manage_options capability, scans for drift from the baseline, then redirects to `security-automation-manager-baseline&tab=drift`.
	 *
	 * @return void
	 */
	public function handle_drift_scan(): void {
		check_admin_referer( 'wp_sam_drift_scan' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to run a drift scan.', 'vcns-security-automation-manager' ) );
		}

		$scanner = new Drift_Scanner(
			new Baseline_State_Builder( $this->plugin->policy_builder ),
			new Baseline_Store(),
			new Drift_Store(),
			new Change_Log_Store()
		);
		$scanner->scan();

		wp_safe_redirect( admin_url( 'admin.php?page=security-automation-manager-baseline&tab=drift' ) );
		exit;
	}

	/**
	 * Handles the drift disposition form post: checks the nonce and the manage_options capability, records a disposition and note for a drift record, then redirects to `security-automation-manager-baseline&tab=drift`.
	 *
	 * @return void
	 */
	public function handle_drift_disposition(): void {
		check_admin_referer( 'wp_sam_drift_disposition' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to manage drift records.', 'vcns-security-automation-manager' ) );
		}

		( new Drift_Store() )->disposition(
			intval( wp_unslash( $_POST['drift_id'] ?? 0 ) ),
			sanitize_key( wp_unslash( $_POST['disposition'] ?? '' ) ),
			get_current_user_id(),
			sanitize_textarea_field( wp_unslash( $_POST['note'] ?? '' ) )
		);

		wp_safe_redirect( admin_url( 'admin.php?page=security-automation-manager-baseline&tab=drift' ) );
		exit;
	}

	// ── Advanced Intelligence (Phase 3J) ──────────────────────────────────────

	/**
	 * Handles the campaign scan form post: checks the nonce and the manage_options capability, scans recent events for attack campaigns, then redirects to `security-automation-manager-advanced&tab=campaigns`.
	 *
	 * @return void
	 */
	public function handle_campaign_scan(): void {
		check_admin_referer( 'wp_sam_campaign_scan' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to run a campaign scan.', 'vcns-security-automation-manager' ) );
		}

		( new Campaign_Detector( new Event_Store(), new Campaign_Store() ) )->scan();

		wp_safe_redirect( admin_url( 'admin.php?page=security-automation-manager-advanced&tab=campaigns' ) );
		exit;
	}

	/**
	 * Handles the campaign disposition form post: checks the nonce and the manage_options capability, records a disposition and note for a campaign, then redirects to `security-automation-manager-advanced&tab=campaigns`.
	 *
	 * @return void
	 */
	public function handle_campaign_disposition(): void {
		check_admin_referer( 'wp_sam_campaign_disposition' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to manage campaigns.', 'vcns-security-automation-manager' ) );
		}

		( new Campaign_Store() )->disposition(
			intval( wp_unslash( $_POST['campaign_id'] ?? 0 ) ),
			sanitize_key( wp_unslash( $_POST['disposition'] ?? '' ) ),
			get_current_user_id(),
			sanitize_textarea_field( wp_unslash( $_POST['note'] ?? '' ) )
		);

		wp_safe_redirect( admin_url( 'admin.php?page=security-automation-manager-advanced&tab=campaigns' ) );
		exit;
	}

	/**
	 * The one Advanced Intelligence action with a real side effect: adds
	 * every currently-live campaign participant IP as an explicit block.
	 * Requires a note, same as every other disposition action here -- see
	 * Campaign_Detector::block_participants()'s own docblock for why this
	 * is never triggered automatically from a scan.
	 */
	public function handle_campaign_block(): void {
		check_admin_referer( 'wp_sam_campaign_block' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to block campaign participants.', 'vcns-security-automation-manager' ) );
		}

		$campaign = ( new Campaign_Store() )->get( intval( wp_unslash( $_POST['campaign_id'] ?? 0 ) ) );
		$note     = sanitize_textarea_field( wp_unslash( $_POST['note'] ?? '' ) );

		if ( null !== $campaign && '' !== trim( $note ) ) {
			( new Campaign_Detector( new Event_Store(), new Campaign_Store() ) )->block_participants(
				$campaign,
				get_current_user_id(),
				$note,
				new Ip_Rule_Store(),
				Campaign_Detector::DEFAULT_WINDOW_HOURS,
				Ip_Resolver::resolve()
			);
		}

		wp_safe_redirect( admin_url( 'admin.php?page=security-automation-manager-advanced&tab=campaigns' ) );
		exit;
	}

	/**
	 * Handles the honey path form post: checks the nonce and the manage_options capability, adds a honey path, then redirects to `security-automation-manager-advanced&tab=honeypaths`.
	 *
	 * @return void
	 */
	public function handle_honeypath_add(): void {
		check_admin_referer( 'wp_sam_honeypath_add' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to manage honey paths.', 'vcns-security-automation-manager' ) );
		}

		( new Honeypath_Store() )->add(
			sanitize_text_field( wp_unslash( $_POST['path'] ?? '' ) ),
			sanitize_text_field( wp_unslash( $_POST['description'] ?? '' ) ),
			get_current_user_id()
		);

		wp_safe_redirect( admin_url( 'admin.php?page=security-automation-manager-advanced&tab=honeypaths' ) );
		exit;
	}

	/**
	 * Handles the honey path delete form post: checks the nonce and the manage_options capability, deletes a honey path, then redirects to `security-automation-manager-advanced&tab=honeypaths`.
	 *
	 * @return void
	 */
	public function handle_honeypath_delete(): void {
		check_admin_referer( 'wp_sam_honeypath_delete' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to manage honey paths.', 'vcns-security-automation-manager' ) );
		}

		( new Honeypath_Store() )->delete( intval( wp_unslash( $_POST['honeypath_id'] ?? 0 ) ) );

		wp_safe_redirect( admin_url( 'admin.php?page=security-automation-manager-advanced&tab=honeypaths' ) );
		exit;
	}

	/**
	 * Handles the change window form post: checks the nonce and the manage_options capability, opens a change window, optionally limited to a number of hours, then redirects to `security-automation-manager-advanced&tab=change-windows`.
	 *
	 * @return void
	 */
	public function handle_change_window_open(): void {
		check_admin_referer( 'wp_sam_change_window_open' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to open a change window.', 'vcns-security-automation-manager' ) );
		}

		$current  = ( new Baseline_Store() )->get_current();
		$duration = intval( wp_unslash( $_POST['duration_hours'] ?? 0 ) );

		( new Change_Window_Store() )->open(
			sanitize_text_field( wp_unslash( $_POST['description'] ?? '' ) ),
			get_current_user_id(),
			$duration > 0 ? $duration : null,
			null !== $current ? (int) $current['id'] : null
		);

		wp_safe_redirect( admin_url( 'admin.php?page=security-automation-manager-advanced&tab=change-windows' ) );
		exit;
	}

	/**
	 * Runs a fresh drift scan before closing so the delta shown genuinely
	 * reflects the state at close time, then closes the window -- accepting
	 * the new state as baseline stays a separate, explicit "Capture
	 * Baseline" action (Baseline & Drift page), never automatic here.
	 */
	public function handle_change_window_close(): void {
		check_admin_referer( 'wp_sam_change_window_close' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to close a change window.', 'vcns-security-automation-manager' ) );
		}

		$scanner = new Drift_Scanner(
			new Baseline_State_Builder( $this->plugin->policy_builder ),
			new Baseline_Store(),
			new Drift_Store(),
			new Change_Log_Store()
		);
		$scanner->scan();

		$current = ( new Baseline_Store() )->get_current();

		( new Change_Window_Store() )->close(
			intval( wp_unslash( $_POST['window_id'] ?? 0 ) ),
			get_current_user_id(),
			sanitize_textarea_field( wp_unslash( $_POST['note'] ?? '' ) ),
			null !== $current ? (int) $current['id'] : null
		);

		wp_safe_redirect( admin_url( 'admin.php?page=security-automation-manager-advanced&tab=change-windows' ) );
		exit;
	}

	/**
	 * Manual, on-demand equivalent of the daily Tor exit-list refresh cron
	 * (Phase 4A). Same store, same failure handling -- a failed fetch
	 * leaves existing data untouched and the admin sees the failure
	 * message via the redirected notice.
	 */
	public function handle_tor_list_refresh(): void {
		check_admin_referer( 'wp_sam_tor_list_refresh' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to refresh the Tor exit list.', 'vcns-security-automation-manager' ) );
		}

		( new Tor_Exit_List_Store() )->refresh();

		wp_safe_redirect( admin_url( 'admin.php?page=security-automation-manager-traffic&tab=network-intelligence&subtab=tor' ) );
		exit;
	}

	/**
	 * Handles the robots.txt rules refresh form post: checks the nonce and the manage_options capability, refreshes the robots.txt rules, then redirects to `security-automation-manager-traffic&tab=network-intelligence&subtab=well-known`.
	 *
	 * @return void
	 */
	public function handle_robots_rules_refresh(): void {
		check_admin_referer( 'wp_sam_robots_rules_refresh' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to refresh robots.txt rules.', 'vcns-security-automation-manager' ) );
		}

		( new Robots_Rules_Store() )->refresh();

		wp_safe_redirect( admin_url( 'admin.php?page=security-automation-manager-traffic&tab=network-intelligence&subtab=well-known' ) );
		exit;
	}

	/**
	 * Manual "Refresh Now" handlers for the four well-known files tracked
	 * alongside robots.txt (Phase 4C extension, user-requested). Same shape
	 * as handle_robots_rules_refresh() above -- see each store's own
	 * docblock.
	 */
	public function handle_agents_rules_refresh(): void {
		check_admin_referer( 'wp_sam_agents_rules_refresh' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to refresh agents.txt rules.', 'vcns-security-automation-manager' ) );
		}

		( new Agents_Rules_Store() )->refresh();

		wp_safe_redirect( admin_url( 'admin.php?page=security-automation-manager-traffic&tab=network-intelligence&subtab=well-known' ) );
		exit;
	}

	/**
	 * Handles the security.txt refresh form post: checks the nonce and the manage_options capability, refreshes security.txt, then redirects to `security-automation-manager-traffic&tab=network-intelligence&subtab=well-known`.
	 *
	 * @return void
	 */
	public function handle_security_txt_refresh(): void {
		check_admin_referer( 'wp_sam_security_txt_refresh' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to refresh security.txt.', 'vcns-security-automation-manager' ) );
		}

		( new Security_Txt_Store() )->refresh();

		wp_safe_redirect( admin_url( 'admin.php?page=security-automation-manager-traffic&tab=network-intelligence&subtab=well-known' ) );
		exit;
	}

	/**
	 * Handles the humans.txt refresh form post: checks the nonce and the manage_options capability, refreshes humans.txt, then redirects to `security-automation-manager-traffic&tab=network-intelligence&subtab=well-known`.
	 *
	 * @return void
	 */
	public function handle_humans_txt_refresh(): void {
		check_admin_referer( 'wp_sam_humans_txt_refresh' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to refresh humans.txt.', 'vcns-security-automation-manager' ) );
		}

		( new Humans_Txt_Store() )->refresh();

		wp_safe_redirect( admin_url( 'admin.php?page=security-automation-manager-traffic&tab=network-intelligence&subtab=well-known' ) );
		exit;
	}

	/**
	 * Handles the ads.txt refresh form post: checks the nonce and the manage_options capability, refreshes ads.txt, then redirects to `security-automation-manager-traffic&tab=network-intelligence&subtab=well-known`.
	 *
	 * @return void
	 */
	public function handle_ads_txt_refresh(): void {
		check_admin_referer( 'wp_sam_ads_txt_refresh' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to refresh ads.txt.', 'vcns-security-automation-manager' ) );
		}

		( new Ads_Txt_Store() )->refresh();

		wp_safe_redirect( admin_url( 'admin.php?page=security-automation-manager-traffic&tab=network-intelligence&subtab=well-known' ) );
		exit;
	}

	/**
	 * Handles the app-ads.txt refresh form post: checks the nonce and the manage_options capability, refreshes app-ads.txt, then redirects to `security-automation-manager-traffic&tab=network-intelligence&subtab=well-known`.
	 *
	 * @return void
	 */
	public function handle_app_ads_txt_refresh(): void {
		check_admin_referer( 'wp_sam_app_ads_txt_refresh' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to refresh app-ads.txt.', 'vcns-security-automation-manager' ) );
		}

		( new App_Ads_Txt_Store() )->refresh();

		wp_safe_redirect( admin_url( 'admin.php?page=security-automation-manager-traffic&tab=network-intelligence&subtab=well-known' ) );
		exit;
	}

	/**
	 * Handles the MTA-STS policy refresh form post: checks the nonce and the manage_options capability, refreshes the policy reading, then redirects to `security-automation-manager-traffic&tab=network-intelligence&subtab=well-known`.
	 *
	 * @return void
	 */
	public function handle_mta_sts_txt_refresh(): void {
		check_admin_referer( 'wp_sam_mta_sts_txt_refresh' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to refresh the MTA-STS policy.', 'vcns-security-automation-manager' ) );
		}

		( new Mta_Sts_Txt_Store() )->refresh();

		wp_safe_redirect( admin_url( 'admin.php?page=security-automation-manager-traffic&tab=network-intelligence&subtab=well-known' ) );
		exit;
	}

	/**
	 * Handles the traffic-advice refresh form post: checks the nonce and the manage_options capability, refreshes the reading, then redirects to `security-automation-manager-traffic&tab=network-intelligence&subtab=well-known`.
	 *
	 * @return void
	 */
	public function handle_traffic_advice_refresh(): void {
		check_admin_referer( 'wp_sam_traffic_advice_refresh' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to refresh the traffic advice.', 'vcns-security-automation-manager' ) );
		}

		( new Traffic_Advice_Store() )->refresh();

		wp_safe_redirect( admin_url( 'admin.php?page=security-automation-manager-traffic&tab=network-intelligence&subtab=well-known' ) );
		exit;
	}

	/**
	 * The editor for one file on Control → Traffic Controls → Network Intelligence → Well-Known Files.
	 *
	 * @param string $key  Well-known file catalogue key.
	 * @param array  $args Extra query arguments to add to the URL.
	 * @return string Editor URL.
	 */
	public static function well_known_editor_url( string $key, array $args = array() ): string {
		return add_query_arg(
			array_merge(
				array(
					'tab'    => 'network-intelligence',
					'subtab' => 'well-known',
					'file'   => $key,
				),
				$args
			),
			admin_url( 'admin.php?page=security-automation-manager-traffic' )
		);
	}

	/**
	 * Saves this plugin's version of a well-known file, which it then
	 * serves. The text skips sanitize_textarea_field() on purpose: that
	 * strips %XX escapes, which are valid in robots.txt paths and
	 * security.txt URLs. Well_Known_File_Catalog::sanitize() normalises it
	 * instead, and Well_Known_File_Server only ever sends it as text/plain
	 * with nosniff.
	 */
	public function handle_well_known_save(): void {
		check_admin_referer( 'wp_sam_well_known_save' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to manage well-known files.', 'vcns-security-automation-manager' ) );
		}

		$key = sanitize_key( wp_unslash( $_POST['file'] ?? '' ) );
		if ( ! Well_Known_File_Catalog::has( $key ) || ! Well_Known_File_Catalog::can_serve( $key ) ) {
			wp_die( esc_html__( 'This file can\'t be served from this site.', 'vcns-security-automation-manager' ) );
		}

		$raw    = isset( $_POST['content'] ) ? (string) wp_unslash( $_POST['content'] ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- normalised by Well_Known_File_Catalog::sanitize() inside save(); see this method's docblock.
		$result = ( new Well_Known_File_Editor() )->save( $key, $raw, get_current_user_id() );

		if ( ! $result['saved'] ) {
			set_transient( 'wp_sam_well_known_errors_' . get_current_user_id(), $result['problems'], 5 * MINUTE_IN_SECONDS );
			set_transient( 'wp_sam_well_known_input_' . get_current_user_id(), $result['content'], 5 * MINUTE_IN_SECONDS );
			wp_safe_redirect( self::well_known_editor_url( $key ) );
			exit;
		}

		$this->plugin->audit->log(
			'well_known_files',
			'file_saved',
			sprintf( '%1$s saved (%2$d bytes) and served by this plugin. Check after saving: %3$s.', Well_Known_File_Catalog::files()[ $key ]['paths'][0], strlen( $result['content'] ), $result['check'] ),
			'info'
		);

		wp_safe_redirect( self::well_known_editor_url( $key, array( 'saved' => $result['check'] ) ) );
		exit;
	}

	/** Stops serving this plugin's version, so visitors get whatever the site served before. */
	public function handle_well_known_remove(): void {
		check_admin_referer( 'wp_sam_well_known_remove' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to manage well-known files.', 'vcns-security-automation-manager' ) );
		}

		$key = sanitize_key( wp_unslash( $_POST['file'] ?? '' ) );
		if ( ! Well_Known_File_Catalog::has( $key ) ) {
			wp_die( esc_html__( 'Unknown well-known file.', 'vcns-security-automation-manager' ) );
		}

		( new Well_Known_File_Editor() )->remove( $key );

		$this->plugin->audit->log(
			'well_known_files',
			'file_removed',
			sprintf( '%s is no longer served by this plugin.', Well_Known_File_Catalog::files()[ $key ]['paths'][0] ),
			'info'
		);

		wp_safe_redirect( admin_url( 'admin.php?page=security-automation-manager-traffic&tab=network-intelligence&subtab=well-known&removed=' . rawurlencode( $key ) ) );
		exit;
	}

	/**
	 * Runs Information_Masking_Diagnostic's live self-probe against this
	 * site's own front page and persists the result -- see that class's own
	 * docblock for why a "present" result for Server specifically is not
	 * necessarily a bug (issue #220's documented technical ceiling).
	 */
	public function handle_information_masking_check(): void {
		check_admin_referer( 'wp_sam_information_masking_check' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to run this check.', 'vcns-security-automation-manager' ) );
		}

		( new Information_Masking_Diagnostic() )->check();

		wp_safe_redirect( admin_url( 'admin.php?page=security-automation-manager-information-masking' ) );
		exit;
	}

	/**
	 * Settings → Security Health's "Check now" on the What visitors
	 * receive row: fetches this site's home page and compares its policy
	 * with the current one (see Delivered_Policy_Check).
	 */
	public function handle_delivered_policy_check(): void {
		check_admin_referer( 'wp_sam_delivered_policy_check' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to run this check.', 'vcns-security-automation-manager' ) );
		}

		( new Delivered_Policy_Check( null, null, $this->plugin->audit ) )->run();

		wp_safe_redirect( admin_url( 'admin.php?page=security-automation-manager&tab=health' ) );
		exit;
	}

	/**
	 * Saves the admin's manual "I use a CDN/edge cache" acknowledgement --
	 * GitHub issue #221's own explicit escape hatch for a caching mechanism
	 * this plugin cannot detect automatically from a single PHP request
	 * (see Cache_Control_Conflict_Detector's own docblock). An unchecked
	 * checkbox means the field is simply absent from $_POST, not sent as
	 * '0', so its presence/absence is what's stored.
	 */
	public function handle_cache_control_cdn_acknowledge(): void {
		check_admin_referer( 'wp_sam_cache_control_cdn_acknowledge' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to change this setting.', 'vcns-security-automation-manager' ) );
		}

		update_option( Cache_Control_Conflict_Detector::CDN_ACKNOWLEDGED_OPTION, ! empty( $_POST['cdn_acknowledged'] ) );

		wp_safe_redirect( admin_url( 'admin.php?page=security-automation-manager-cache-control' ) );
		exit;
	}

	/**
	 * Saves the Geo-IP settings dialog (the cog on the Geo-IP sub-tab): the
	 * administrator's own IPinfo API token, and "Where does this website
	 * operate?", which only narrows the sanctions lists the Country Block
	 * List's "Select by group" offers (see Site_Country).
	 *
	 * The token is sealed via Credential_Vault -- see Geo_Ip_Store's own
	 * docblock for why it is never a shared VCNS credential. A blank token
	 * field keeps the saved one; only the dialog's "Remove token" button
	 * clears it and turns Geo-IP off. An unknown country code is ignored and
	 * the previous choice kept.
	 */
	public function handle_geoip_settings_save(): void {
		check_admin_referer( 'wp_sam_geoip_settings_save' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to change Geo-IP settings.', 'vcns-security-automation-manager' ) );
		}

		$geo_store = new Geo_Ip_Store();
		$token     = isset( $_POST['ipinfo_token'] ) ? (string) wp_unslash( $_POST['ipinfo_token'] ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- an API token is an opaque secret; sanitizing could alter it. Geo_Ip_Store::save_token() seals it with Credential_Vault and it is never echoed.
		if ( isset( $_POST['remove_token'] ) ) {
			$geo_store->save_token( '' );
		} elseif ( '' !== trim( $token ) ) {
			$geo_store->save_token( $token );
		}

		if ( isset( $_POST['site_country'] ) ) {
			Site_Country::save( sanitize_text_field( wp_unslash( $_POST['site_country'] ) ) );
		}

		wp_safe_redirect( admin_url( 'admin.php?page=security-automation-manager-traffic&tab=network-intelligence&subtab=geoip&settings_saved=1' ) );
		exit;
	}

	/**
	 * Shared transient-key prefixes for the self-lockout warning flows (see
	 * network_rule_lockout_warning() and ip_rule_lockout_warning()) -- public so
	 * page-traffic.php's view can read the same pending state this class
	 * writes, without a second, independently-typo-able copy of the string.
	 */
	public const GEOIP_LOCKOUT_TRANSIENT_PREFIX        = 'wp_sam_geoip_lockout_pending_';
	public const NETWORK_RULE_LOCKOUT_TRANSIENT_PREFIX = 'wp_sam_network_rule_lockout_pending_';
	public const IP_RULE_LOCKOUT_TRANSIENT_PREFIX      = 'wp_sam_ip_rule_lockout_pending_';

	/**
	 * Saves the administrator's Geo-IP country block/allow selections
	 * (Phase 4A extension, user-requested friendlier alternative to typing
	 * codes into the generic Network Rule form) as a batch of Network_Rule_
	 * Store rows scoped to every surface -- nothing is written until this
	 * single Save is clicked.
	 *
	 * Before writing a newly-blocked country, uses network_rule_lockout_
	 * warning() (shared with handle_network_rule_add() below) to check
	 * whether it would lock the requesting administrator out. If so, the
	 * save is held (nothing is written) and the admin is shown a warning
	 * with a "save anyway" checkbox, rather than silently locking them out
	 * of wp-admin.
	 *
	 * Only ever adds/removes rows whose value is one of Iso_Countries::
	 * all()'s known codes: a pre-existing all-surfaces country rule added
	 * via the generic form with a value outside that list (e.g. a non-
	 * standard code some Geo-IP providers return) can never be rendered as
	 * checked in this grid, so it must never be treated as "unchecked" and
	 * silently deleted just because a save touched something else.
	 */
	public function handle_geoip_country_block_save(): void {
		check_admin_referer( 'wp_sam_geoip_country_block_save' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to manage traffic controls.', 'vcns-security-automation-manager' ) );
		}

		$valid_codes = array_keys( Iso_Countries::all() );
		$raw         = isset( $_POST['blocked_countries'] ) && is_array( $_POST['blocked_countries'] ) ? wp_unslash( $_POST['blocked_countries'] ) : array(); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- wp_unslash() is applied here; each element is still sanitized below.
		$submitted   = array_unique( array_intersect( array_map( 'strtoupper', array_map( 'sanitize_text_field', $raw ) ), $valid_codes ) );

		$network_rules  = new Network_Rule_Store();
		$existing_by_id = array();
		foreach ( $network_rules->all() as $rule ) {
			if ( 'country' === $rule['rule_type'] && '' === (string) $rule['surface'] && in_array( (string) $rule['value'], $valid_codes, true ) ) {
				$existing_by_id[ (string) $rule['value'] ] = (int) $rule['id'];
			}
		}
		$existing = array_keys( $existing_by_id );

		$to_add  = array_values( array_diff( $submitted, $existing ) );
		$user_id = get_current_user_id();

		if ( ! empty( $to_add ) && empty( $_POST['confirm_lockout_risk'] ) ) {
			$lockout_message = null;
			foreach ( $to_add as $code ) {
				$lockout_message = $this->network_rule_lockout_warning( 'country', $code, '' );
				if ( null !== $lockout_message ) {
					break;
				}
			}

			if ( null !== $lockout_message ) {
				set_transient(
					self::GEOIP_LOCKOUT_TRANSIENT_PREFIX . $user_id,
					array(
						'countries' => array_values( $submitted ),
						'message'   => $lockout_message,
					),
					5 * MINUTE_IN_SECONDS
				);

				wp_safe_redirect( admin_url( 'admin.php?page=security-automation-manager-traffic&tab=network-intelligence&subtab=geoip' ) );
				exit;
			}
		}

		foreach ( $to_add as $code ) {
			$network_rules->add( 'country', $code, '', __( 'Blocked via Geo-IP country list', 'vcns-security-automation-manager' ), $user_id );
		}

		foreach ( array_diff( $existing, $submitted ) as $code ) {
			$network_rules->delete( $existing_by_id[ $code ] );
		}

		delete_transient( self::GEOIP_LOCKOUT_TRANSIENT_PREFIX . $user_id );

		wp_safe_redirect( admin_url( 'admin.php?page=security-automation-manager-traffic&tab=network-intelligence&subtab=geoip' ) );
		exit;
	}

	/**
	 * Adds an ASN/country block-list entry (Phase 4A extension, user-
	 * requested -- the "traffic control filtering" half of Geo-IP/ASN/Tor
	 * awareness Phase 4A itself shipped as evidence-only). See Network_Rule_
	 * Store's own docblock.
	 *
	 * Runs the same network_rule_lockout_warning() check as the Geo-IP
	 * country grid above before writing a country or ASN rule -- this
	 * generic form is a second, still-present entry point into the same
	 * table, and offering the friendlier grid's protection there but not
	 * here would leave an administrator just as able to lock themselves out
	 * through this form with no warning at all.
	 */
	public function handle_network_rule_add(): void {
		check_admin_referer( 'wp_sam_network_rule_add' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to manage traffic controls.', 'vcns-security-automation-manager' ) );
		}

		$rule_type = sanitize_key( wp_unslash( $_POST['rule_type'] ?? 'asn' ) );
		$value     = sanitize_text_field( wp_unslash( $_POST['value'] ?? '' ) );
		$surface   = sanitize_key( wp_unslash( $_POST['surface'] ?? '' ) );
		$reason    = sanitize_textarea_field( wp_unslash( $_POST['reason'] ?? '' ) );
		$user_id   = get_current_user_id();

		if ( empty( $_POST['confirm_lockout_risk'] ) ) {
			$lockout_message = $this->network_rule_lockout_warning( $rule_type, $value, $surface );
			if ( null !== $lockout_message ) {
				set_transient(
					self::NETWORK_RULE_LOCKOUT_TRANSIENT_PREFIX . $user_id,
					array(
						'rule_type' => $rule_type,
						'value'     => $value,
						'surface'   => $surface,
						'reason'    => $reason,
						'message'   => $lockout_message,
					),
					5 * MINUTE_IN_SECONDS
				);

				wp_safe_redirect( admin_url( 'admin.php?page=security-automation-manager-traffic&tab=network-intelligence&subtab=network-rules' ) );
				exit;
			}
		}

		( new Network_Rule_Store() )->add( $rule_type, $value, $surface, $reason, $user_id );

		delete_transient( self::NETWORK_RULE_LOCKOUT_TRANSIENT_PREFIX . $user_id );

		wp_safe_redirect( admin_url( 'admin.php?page=security-automation-manager-traffic&tab=network-intelligence&subtab=network-rules' ) );
		exit;
	}

	/**
	 * Checks whether writing a Network_Rule_Store row of the given type/
	 * value/surface would block the requesting administrator's own current
	 * network, with no covering Ip_Rule_Store allow entry -- shared by
	 * handle_geoip_country_block_save() and handle_network_rule_add() so
	 * both entry points into the same table get the same protection.
	 *
	 * A covering allow rule must itself apply to every surface $surface
	 * would apply to: an allow rule scoped to a single surface (e.g.
	 * 'admin') does not protect a DIFFERENT surface (e.g. 'login') the same
	 * rule would also affect. Querying Ip_Rule_Store::match() with $surface
	 * itself (rather than a fixed 'admin') mirrors exactly what Traffic_
	 * Guard::decide() will actually check against a real request to that
	 * surface.
	 *
	 * A country lookup that fails to resolve (Geo_Ip_Store::resolve()
	 * returning a null country -- an API outage, an invalid token, or a
	 * rate limit, cached for that store's own full TTL) is treated as its
	 * own reason to warn, not as "safe": silently trusting an inconclusive
	 * result would defeat the point of this check for as long as that
	 * cached failure lasts. An ASN lookup failure is not held to the same
	 * standard -- Asn_Lookup_Store's free, unauthenticated DNS-based lookup
	 * has no comparable failure-caching or rate-limit exposure, so a rare
	 * lookup failure here is treated as inconclusive-but-not-worth-blocking,
	 * same as "no rule configured" would be.
	 *
	 * @param string $rule_type Network rule type, e.g. 'country' or 'asn'.
	 * @param string $value     Rule value, e.g. a country code or an ASN.
	 * @param string $surface   Surface the rule would apply to.
	 * @return string|null A warning message if this save should be held for confirmation, or null if it's safe to proceed (or the check can't run at all, e.g. Geo-IP unconfigured for a country rule -- a documented limitation stated in the admin UI, not a silent bypass).
	 */
	private function network_rule_lockout_warning( string $rule_type, string $value, string $surface ): ?string {
		$own_ip = Ip_Resolver::resolve();
		if ( '' === $own_ip ) {
			return null;
		}

		$own_rule = ( new Ip_Rule_Store() )->match( $own_ip, $surface );
		if ( null !== $own_rule && 'allow' === $own_rule['list_type'] ) {
			return null;
		}

		if ( 'country' === $rule_type ) {
			$geo_store = new Geo_Ip_Store();
			if ( ! $geo_store->is_configured() ) {
				return null;
			}

			$own_country = $geo_store->resolve( $own_ip )['country'];
			if ( null === $own_country ) {
				return __( "Your own current IP address couldn't be resolved to a country just now (the Geo-IP lookup failed or is rate-limited), so this save can't be confirmed safe. Tick the box below and save again if you're sure, or add an IP-allow rule for your own address on the IP Rules tab first.", 'vcns-security-automation-manager' );
			}

			if ( strtoupper( $own_country ) !== strtoupper( trim( $value ) ) ) {
				return null;
			}

			$country_name = Iso_Countries::all()[ strtoupper( $own_country ) ] ?? strtoupper( $own_country );

			return sprintf(
				/* translators: 1: country name, 2: IP address */
				__( 'Your own current IP address (%2$s) resolves to %1$s, the country you just selected to block, and no IP-allow rule covering this surface protects it -- saving this would lock you out. Tick the box below and save again if you\'re sure (e.g. you have another way to reach this site), or add an IP-allow rule for your own address on the IP Rules tab first.', 'vcns-security-automation-manager' ),
				$country_name,
				$own_ip
			);
		}

		if ( 'asn' === $rule_type ) {
			$own_asn = ( new Asn_Lookup_Store() )->resolve( $own_ip )['asn'];
			if ( null === $own_asn ) {
				return null;
			}

			$submitted_asn = ltrim( strtoupper( trim( $value ) ), 'AS' );
			if ( ! ctype_digit( $submitted_asn ) || (int) $submitted_asn !== $own_asn ) {
				return null;
			}

			return sprintf(
				/* translators: 1: ASN number, 2: IP address */
				__( 'Your own current IP address (%2$s) belongs to AS%1$d, the network you just selected to block, and no IP-allow rule covering this surface protects it -- saving this would lock you out. Tick the box below and save again if you\'re sure (e.g. you have another way to reach this site), or add an IP-allow rule for your own address on the IP Rules tab first.', 'vcns-security-automation-manager' ),
				$own_asn,
				$own_ip
			);
		}

		return null;
	}

	/**
	 * Handles the network rule delete form post: checks the nonce and the manage_options capability, deletes a network rule, then redirects to `security-automation-manager-traffic&tab=network-intelligence&subtab=network-rules`.
	 *
	 * @return void
	 */
	public function handle_network_rule_delete(): void {
		check_admin_referer( 'wp_sam_network_rule_delete' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to manage traffic controls.', 'vcns-security-automation-manager' ) );
		}

		( new Network_Rule_Store() )->delete( intval( wp_unslash( $_POST['rule_id'] ?? 0 ) ) );

		wp_safe_redirect( admin_url( 'admin.php?page=security-automation-manager-traffic&tab=network-intelligence&subtab=network-rules' ) );
		exit;
	}

	// ── Certificates (ACME) ───────────────────────────────────────────────────

	/**
	 * Renders the Certificates admin page for users who can manage options.
	 *
	 * @return void
	 */
	public function render_certificates(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to view this page.', 'vcns-security-automation-manager' ) );
		}
		require WP_SAM_DIR . 'includes/admin/views/page-certificates.php';
	}

	/**
	 * Saves certificate settings a tab at a time: the Configuration and
	 * Install tabs each post their own form with a wp_sam_cert_section
	 * marker, and only that section's keys are overridden -- the rest of the
	 * stored configuration is carried forward untouched (secrets included,
	 * via Certificate_Store's keep-when-blank sealing semantics).
	 */
	public function handle_save_cert_settings(): void {
		check_admin_referer( 'wp_sam_save_cert_settings' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to change certificate settings.', 'vcns-security-automation-manager' ) );
		}

		$store   = new \WP_SAM\Certificates\Certificate_Store();
		$config  = $store->get_config();
		$section = sanitize_key( wp_unslash( $_POST['wp_sam_cert_section'] ?? 'configuration' ) );

		if ( 'install' === $section ) {
			$deployment = sanitize_key( wp_unslash( $_POST['wp_sam_cert_deployment'] ?? 'download' ) );
			if ( ! in_array( $deployment, array( 'download', 'export', 'cpanel' ), true ) ) {
				$deployment = 'download';
			}

			$config['deployment']  = $deployment;
			$config['export_path'] = sanitize_text_field( wp_unslash( $_POST['wp_sam_cert_export_path'] ?? '' ) );
			$config['cpanel_host'] = sanitize_text_field( wp_unslash( $_POST['wp_sam_cert_cpanel_host'] ?? '' ) );
			$config['cpanel_user'] = sanitize_text_field( wp_unslash( $_POST['wp_sam_cert_cpanel_user'] ?? '' ) );
			// phpcs:disable WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- an API token is an opaque secret; sanitizing could alter it.
			$config['cpanel_token'] = '' !== (string) wp_unslash( $_POST['wp_sam_cert_cpanel_token'] ?? '' )
				? (string) wp_unslash( $_POST['wp_sam_cert_cpanel_token'] )
				: $config['cpanel_token']; // Blank = keep stored token.
			// phpcs:enable WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
		} else {
			$section       = 'configuration';
			$domains_raw   = sanitize_textarea_field( wp_unslash( $_POST['wp_sam_cert_domains'] ?? '' ) );
			$domains_split = preg_split( '/[\s,]+/', $domains_raw );
			$domains       = array_values(
				array_filter(
					array_map(
						static fn( string $d ): string => strtolower( trim( $d ) ),
						false === $domains_split ? array() : $domains_split
					),
					// Hostnames plus the leading-wildcard form. sanitize_text_field
					// alone would wave through things a CSR must never contain.
					static fn( string $d ): bool => (bool) preg_match( '/^(\*\.)?[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/', $d )
				)
			);

			$providers = \WP_SAM\Certificates\Dns_Provider::providers();
			$provider  = sanitize_key( wp_unslash( $_POST['wp_sam_cert_provider'] ?? '' ) );
			if ( '' !== $provider && ! isset( $providers[ $provider ] ) ) {
				$provider = '';
			}

			// Only the selected provider's credential fields are read; an empty
			// submitted value keeps the stored secret and a non-empty one replaces
			// it, so redisplayed forms never round-trip plaintext. Fields the
			// provider marks as not secret (plain values such as an
			// account/zone name or endpoint host, never an API key or token)
			// get real sanitization; fields without that flag default to
			// secret and are only unslashed, never run through
			// sanitize_text_field(), which would alter characters that can
			// legitimately appear in a credential before it's used for
			// authentication.
			$credentials = (array) $config['dns_credentials'];
			if ( '' !== $provider ) {
				foreach ( $providers[ $provider ]::fields() as $field_key => $field_meta ) {
					$submitted = (string) wp_unslash( $_POST[ 'wp_sam_cert_cred_' . $field_key ] ?? '' ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- credentials may be opaque secrets; non-secret fields are sanitized on the next lines.
					if ( false === ( $field_meta['secret'] ?? true ) ) {
						$submitted = sanitize_text_field( $submitted );
					}
					if ( '' !== $submitted ) {
						$credentials[ $field_key ] = $submitted;
					}
				}
			}

			$country = strtoupper( sanitize_text_field( wp_unslash( $_POST['wp_sam_cert_country'] ?? '' ) ) );

			$challenge = sanitize_key( wp_unslash( $_POST['wp_sam_cert_challenge'] ?? 'dns-01' ) );
			if ( ! in_array( $challenge, array( 'dns-01', 'http-01' ), true ) ) {
				$challenge = 'dns-01';
			}

			// Bring-your-own private key: blank keeps the stored key, the clear
			// checkbox removes it, and a pasted PEM must load before we accept
			// it (a broken key would otherwise only surface mid-order).
			$custom_key = trim( (string) wp_unslash( $_POST['wp_sam_cert_custom_key'] ?? '' ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- a PEM private key; sanitizing would corrupt it. It is loaded and validated before it is accepted.
			if ( ! empty( $_POST['wp_sam_cert_clear_custom_key'] ) ) {
				$custom_key_value = null; // Explicit clear (Certificate_Store sentinel).
			} elseif ( '' !== $custom_key ) {
				if ( function_exists( 'openssl_pkey_get_private' ) && false === openssl_pkey_get_private( $custom_key ) ) {
					wp_safe_redirect(
						add_query_arg(
							array(
								'tab'       => 'configuration',
								'key_error' => '1',
							),
							admin_url( 'admin.php?page=security-automation-manager-certificates' )
						)
					);
					exit;
				}
				$custom_key_value = $custom_key;
			} else {
				$custom_key_value = '';
			}

			$config = array_merge(
				$config,
				array(
					'domains'             => $domains,
					'contact_email'       => sanitize_email( wp_unslash( $_POST['wp_sam_cert_email'] ?? '' ) ),
					'provider'            => $provider,
					'challenge'           => $challenge,
					'custom_key_pem'      => $custom_key_value,
					'key_type'            => 'rsa-2048' === sanitize_text_field( wp_unslash( $_POST['wp_sam_cert_key_type'] ?? '' ) ) ? 'rsa-2048' : 'ec-256',
					'staging'             => ! empty( $_POST['wp_sam_cert_staging'] ),
					'dns_credentials'     => $credentials,
					'organization'        => sanitize_text_field( wp_unslash( $_POST['wp_sam_cert_organization'] ?? '' ) ),
					'organizational_unit' => sanitize_text_field( wp_unslash( $_POST['wp_sam_cert_org_unit'] ?? '' ) ),
					'country'             => (bool) preg_match( '/^[A-Z]{2}$/', $country ) ? $country : '',
					'state'               => sanitize_text_field( wp_unslash( $_POST['wp_sam_cert_state'] ?? '' ) ),
					'locality'            => sanitize_text_field( wp_unslash( $_POST['wp_sam_cert_locality'] ?? '' ) ),
				)
			);
		}

		$store->save_config( $config );

		$this->plugin->audit->log( 'certificates', 'cert_settings_saved', "Certificate settings updated ({$section} tab).", 'info' );

		wp_safe_redirect(
			add_query_arg(
				array(
					'tab'   => 'install' === $section ? 'install' : 'configuration',
					'saved' => '1',
				),
				admin_url( 'admin.php?page=security-automation-manager-certificates' )
			)
		);
		exit;
	}

	/**
	 * Handles the certificate issue form post: checks the nonce and the manage_options capability, queues a certificate issue, then redirects to `security-automation-manager-certificates&queued=1`.
	 *
	 * @return void
	 */
	public function handle_issue_certificate(): void {
		check_admin_referer( 'wp_sam_issue_certificate' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to issue certificates.', 'vcns-security-automation-manager' ) );
		}

		$this->plugin->cert_schedule->queue_issue_now();

		wp_safe_redirect( add_query_arg( 'queued', '1', admin_url( 'admin.php?page=security-automation-manager-certificates' ) ) );
		exit;
	}

	/**
	 * Sends the latest certificate chain or private key as a PEM download after checking the nonce and capability, and logs the download.
	 *
	 * @return void
	 */
	public function handle_download_certificate(): void {
		check_admin_referer( 'wp_sam_download_certificate' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to download certificates.', 'vcns-security-automation-manager' ) );
		}

		$which  = sanitize_key( wp_unslash( $_GET['file'] ?? '' ) );
		$latest = ( new \WP_SAM\Certificates\Certificate_Store() )->latest_certificate();
		if ( null === $latest || ! in_array( $which, array( 'fullchain', 'privkey' ), true ) ) {
			wp_die( esc_html__( 'No issued certificate available.', 'vcns-security-automation-manager' ) );
		}

		$content = 'privkey' === $which ? (string) $latest['key_pem'] : (string) $latest['fullchain_pem'];

		$this->plugin->audit->log( 'certificates', 'cert_downloaded', "Certificate {$which}.pem downloaded by an administrator.", 'privkey' === $which ? 'warning' : 'info' );

		nocache_headers();
		header( 'Content-Type: application/x-pem-file' );
		header( 'Content-Disposition: attachment; filename="' . $which . '.pem"' );
		echo $content; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- PEM file download, not an HTML context.
		exit;
	}

	/** Phase 3I: downloads a read-only evidence bundle -- see Intelligence\Evidence_Exporter's own docblock for why this is distinct from Config_Portability. */
	public function handle_export_evidence(): void {
		check_admin_referer( 'wp_sam_export_evidence' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to export evidence.', 'vcns-security-automation-manager' ) );
		}

		$period = array(
			'from' => sanitize_text_field( wp_unslash( $_POST['period_from'] ?? '' ) ),
			'to'   => sanitize_text_field( wp_unslash( $_POST['period_to'] ?? '' ) ),
		);
		$bundle = ( new \WP_SAM\Intelligence\Evidence_Exporter() )->build( $period );
		$json   = wp_json_encode( $bundle, JSON_PRETTY_PRINT );

		$this->plugin->audit->log( 'assurance', 'evidence_exported', 'An administrator downloaded an evidence export.', 'info' );

		nocache_headers();
		header( 'Content-Type: application/json' );
		header( 'Content-Disposition: attachment; filename="security-evidence-export-' . gmdate( 'Y-m-d' ) . '.json"' );
		echo false !== $json ? $json : '{}'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- JSON file download, not an HTML context.
		exit;
	}

	// ── Recommendations (Phase 4F) ────────────────────────────────────────────

	/**
	 * Handles the recommendation dismissal form post: checks the nonce and the manage_options capability, dismisses a recommendation with a reason, then redirects to `security-automation-manager&tab=recommendations`.
	 *
	 * @return void
	 */
	public function handle_dismiss_recommendation(): void {
		check_admin_referer( 'wp_sam_dismiss_recommendation' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to manage recommendations.', 'vcns-security-automation-manager' ) );
		}

		( new Recommendation_Dismissal_Store() )->dismiss(
			sanitize_key( wp_unslash( $_POST['recommendation_key'] ?? '' ) ),
			get_current_user_id(),
			sanitize_textarea_field( wp_unslash( $_POST['reason'] ?? '' ) )
		);

		wp_safe_redirect( admin_url( 'admin.php?page=security-automation-manager&tab=recommendations' ) );
		exit;
	}

	// ── Personal Preferences (Customer-Centred Administration Experience) ─────

	/**
	 * Saves or skips the current user's presentation preferences. Always
	 * operates on get_current_user_id() -- the request can never target
	 * another user's preferences (spec §16.3). Deliberately touches nothing
	 * but the wp_sam_* user-meta keys Presentation_Preferences owns: no
	 * option, pillar profile, or policy store is read or written here.
	 */
	public function handle_save_presentation_preferences(): void {
		check_admin_referer( 'wp_sam_save_presentation_preferences' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to manage your preferences.', 'vcns-security-automation-manager' ) );
		}

		$user_id       = get_current_user_id();
		$wp_sam_action = sanitize_key( wp_unslash( $_POST['wp_sam_action'] ?? '' ) );

		if ( 'skip' === $wp_sam_action ) {
			Presentation_Preferences::skip_for_user( $user_id );
		} else {
			Presentation_Preferences::save_for_user(
				$user_id,
				array(
					'relationship'         => sanitize_key( wp_unslash( $_POST['relationship'] ?? '' ) ),
					'security_familiarity' => sanitize_key( wp_unslash( $_POST['security_familiarity'] ?? '' ) ),
					'presentation_depth'   => sanitize_key( wp_unslash( $_POST['presentation_depth'] ?? '' ) ),
					'landing_emphasis'     => sanitize_key( wp_unslash( $_POST['landing_emphasis'] ?? '' ) ),
				)
			);
		}

		wp_safe_redirect( admin_url( 'admin.php?page=security-automation-manager' ) );
		exit;
	}

	/**
	 * Checks a password against the current user's stored hash.
	 *
	 * @param string $password Password to check.
	 * @return bool True when it matches.
	 */
	private function current_user_password_is_valid( string $password ): bool {
		if ( '' === $password || ! function_exists( 'wp_get_current_user' ) || ! function_exists( 'wp_check_password' ) ) {
			return false;
		}

		$user = wp_get_current_user();
		if ( ! is_object( $user ) || empty( $user->ID ) || empty( $user->user_pass ) ) {
			return false;
		}

		return wp_check_password( $password, (string) $user->user_pass, (int) $user->ID );
	}

	/**
	 * Redirects to `security-automation-manager&tab=recovery` with the result of a data reset, then exits.
	 *
	 * @param string $result Result code.
	 * @return void
	 */
	private function redirect_to_recovery( string $result ): void {
		$url = add_query_arg(
			array(
				'tab'          => 'recovery',
				'wp_sam_reset' => $result,
			),
			admin_url( 'admin.php?page=security-automation-manager#wp-sam-reset' )
		);

		wp_safe_redirect( $url );
		exit;
	}

	/**
	 * Redirects to `security-automation-manager&tab=recovery` with the result of a configuration import, then exits.
	 *
	 * @param string $result Result code.
	 * @param string $reason Optional failure reason.
	 * @return void
	 */
	private function redirect_to_recovery_import( string $result, string $reason = '' ): void {
		$args = array(
			'tab'           => 'recovery',
			'wp_sam_import' => $result,
		);
		if ( '' !== $reason ) {
			$args['wp_sam_import_reason'] = rawurlencode( $reason );
		}

		$url = add_query_arg( $args, admin_url( 'admin.php?page=security-automation-manager#wp-sam-portability' ) );

		wp_safe_redirect( $url );
		exit;
	}

	// ── Admin notices ─────────────────────────────────────────────────────────

	/**
	 * Prints the plugin's admin warnings and any stored notices.
	 *
	 * @return void
	 */
	public function display_admin_notices(): void {
		// admin_notices fires on every wp-admin screen, including a
		// subscriber's own profile.php, and the queue below is drained the
		// first time it renders -- so only a user who can open SAM's own
		// pages (manage_options, see add_menu_pages()) may see or clear it.
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}

		// Platform constraint warning (R9): wp-admin strict CSP is best-effort because
		// WordPress core Trac #59446 is unresolved. Only show when the admin surface
		// profile is in enforce mode, and only once per session per user.
		$this->maybe_show_admin_csp_warning();

		// Schema-downgrade warning: deliberately NOT routed through the FIFO
		// wp_sam_admin_notices queue below, which shows an entry once and
		// discards it. This condition persists until the site is either
		// reinstalled on newer code or a database backup is restored, so the
		// notice needs to keep reappearing on every admin page load for as
		// long as Rollback_Guard::DOWNGRADE_OPTION stays set, not just once.
		$this->maybe_show_schema_downgrade_warning();

		// Certificate failure warning: deliberately NOT routed through the FIFO
		// wp_sam_admin_notices queue either -- same reasoning as the
		// schema-downgrade warning above. A failed ACME run (manual or via the
		// daily WP-Cron renewal check) can otherwise go completely unnoticed
		// until the certificate actually expires, since nothing else prompts
		// an admin to visit the Certificates page.
		$this->maybe_show_cert_failure_warning();

		// One-shot, like the queue below, but a success notice rather than
		// a warning, so it isn't routed through Audit_Log's queue (which
		// only carries warnings and errors).
		$this->maybe_show_page_cache_purged_notice();

		$notices = get_option( 'wp_sam_admin_notices', array() );
		if ( ! is_array( $notices ) || empty( $notices ) ) {
			return;
		}
		$is_technical = 'technical' === Presentation_Preferences::get_for_user()['presentation_depth'];
		$held         = array();
		foreach ( $notices as $notice ) {
			$key = $notice['component'] . '/' . $notice['event'];
			if ( ! $is_technical && in_array( $key, self::TECHNICAL_ONLY_NOTICES, true ) ) {
				$held[] = $notice;
				continue;
			}

			$type    = 'error' === $notice['severity'] ? 'error' : 'warning';
			$summary = self::ADMIN_NOTICE_SUMMARIES[ $key ] ?? null;
			$action  = $this->admin_notice_action( (string) $notice['component'], (string) $notice['event'] );
			$link    = null === $action
				? ''
				: sprintf( ' <a href="%1$s">%2$s</a>', esc_url( $action['url'] ), esc_html( $action['label'] ) );

			if ( null === $summary ) {
				printf(
					'<div class="notice notice-%1$s is-dismissible"><p><strong>%2$s</strong> [%3$s] %4$s%5$s</p></div>',
					esc_attr( $type ),
					esc_html__( 'Security Automation Manager:', 'vcns-security-automation-manager' ),
					esc_html( $key ),
					esc_html( $notice['detail'] ),
					$link // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- URL and label escaped while building $link above.
				);
				continue;
			}

			printf(
				'<div class="notice notice-%1$s is-dismissible"><p><strong>%2$s</strong> %3$s%6$s</p><details><summary>%4$s</summary><p class="description"><code>%5$s</code></p></details></div>',
				esc_attr( $type ),
				esc_html__( 'Security Automation Manager:', 'vcns-security-automation-manager' ),
				esc_html( $summary ),
				esc_html__( 'Technical detail (for a developer)', 'vcns-security-automation-manager' ),
				esc_html( $key . ': ' . $notice['detail'] ),
				$link // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- URL and label escaped while building $link above.
			);
		}

		if ( empty( $held ) ) {
			delete_option( 'wp_sam_admin_notices' );
		} else {
			update_option( 'wp_sam_admin_notices', $held, false );
		}
	}

	/**
	 * The admin page (and tab) where a queued notice can be acted on, so
	 * the notice links straight there instead of only naming the page in
	 * its text. Covers every component that logs at warning/error severity
	 * (the only severities Audit_Log queues as notices); returns null for
	 * anything else.
	 *
	 * Labels name the route as staff actually see it: the left-hand menu
	 * shows only Settings, Observe, Decide, Control and Verify, and every
	 * other SAM page (CSP, Scripts, Traffic Controls, Certificates, ...) is
	 * hidden from it by print_hidden_menu_css() and reached through a link
	 * on one of those five. Each label below uses the stage and the link
	 * text that stage's own page shows; URLs match those links. See the
	 * "Admin navigation" section of CLAUDE.md.
	 *
	 * @param string $component Audit log component that queued the notice.
	 * @param string $event     Audit log event name.
	 * @return array{url: string, label: string}|null
	 */
	private function admin_notice_action( string $component, string $event ): ?array {
		$csp     = static fn ( string $tab ): string => admin_url( 'admin.php?page=security-automation-manager-dashboard&tab=' . $tab );
		$network = static fn ( string $subtab ): string => admin_url( 'admin.php?page=security-automation-manager-traffic&tab=network-intelligence&subtab=' . $subtab );

		switch ( $component ) {
			case 'dependency_integrity_monitor':
				return array(
					'url'   => admin_url( 'admin.php?page=security-automation-manager-scripts&tab=external' ),
					'label' => __( 'Open Decide → Dependency Classification', 'vcns-security-automation-manager' ),
				);

			case 'discovery':
				return array(
					'url'   => $csp( 'scan-log' ),
					'label' => __( 'Open Observe → Scan Log', 'vcns-security-automation-manager' ),
				);

			case 'conflict_detector':
				// The competing-header banner shows above every CSP tab.
				return array(
					'url'   => $csp( 'profiles' ),
					'label' => __( 'Open Control → CSP Profiles', 'vcns-security-automation-manager' ),
				);

			case 'policy_builder':
			case 'hash_manager':
				return array(
					'url'   => $csp( 'policy-audit' ),
					'label' => __( 'Open Verify → CSP Policy Audit', 'vcns-security-automation-manager' ),
				);

			case 'policy_change':
				if ( in_array( $event, array( 'admin_csp_held_report_only', 'admin_csp_held_for_editing' ), true ) ) {
					return array(
						'url'   => $csp( 'profiles' ),
						'label' => __( 'Open Control → CSP Profiles', 'vcns-security-automation-manager' ),
					);
				}
				return array(
					'url'   => $csp( 'sources' ),
					'label' => __( 'Open Decide → For Review', 'vcns-security-automation-manager' ),
				);

			case 'certificates':
				return array(
					'url'   => admin_url( 'admin.php?page=security-automation-manager-certificates&tab=renew' ),
					'label' => __( 'Open Control → Certificates', 'vcns-security-automation-manager' ),
				);

			case 'delivered_policy':
				return array(
					'url'   => admin_url( 'admin.php?page=security-automation-manager&tab=health' ),
					'label' => __( 'Open Settings → Security Health', 'vcns-security-automation-manager' ),
				);

			case 'page_cache':
				return array(
					'url'   => $csp( 'settings' ),
					'label' => __( 'Open Control → Automation Settings', 'vcns-security-automation-manager' ),
				);

			case 'config_portability':
				return array(
					'url'   => admin_url( 'admin.php?page=security-automation-manager&tab=recovery#wp-sam-portability' ),
					'label' => __( 'Open Settings → Recovery', 'vcns-security-automation-manager' ),
				);

			case 'rollback':
				return array(
					'url'   => admin_url( 'admin.php?page=security-automation-manager&tab=recovery' ),
					'label' => __( 'Open Settings → Recovery', 'vcns-security-automation-manager' ),
				);

			case 'scheduler':
				if ( 'retention_repaired' === $event ) {
					return array(
						'url'   => $csp( 'settings' ) . '#wp-sam-data-retention',
						'label' => __( 'Open Control → Automation Settings', 'vcns-security-automation-manager' ),
					);
				}
				if ( str_starts_with( $event, 'tor_exit_list_' ) ) {
					return array(
						'url'   => $network( 'tor' ),
						'label' => __( 'Open Control → Traffic Controls → Tor Exit List', 'vcns-security-automation-manager' ),
					);
				}
				// The eight well-known-file refreshes (robots_rules_, agents_rules_,
				// security_txt_, humans_txt_, ads_txt_, app_ads_txt_, mta_sts_txt_,
				// traffic_advice_).
				if ( 1 === preg_match( '/^(robots_rules|agents_rules|security_txt|humans_txt|ads_txt|app_ads_txt|mta_sts_txt|traffic_advice)_/', $event ) ) {
					return array(
						'url'   => $network( 'well-known' ),
						'label' => __( 'Open Control → Traffic Controls → Well-Known Files', 'vcns-security-automation-manager' ),
					);
				}
				// scan_exception / manual_scan_exception.
				return array(
					'url'   => $csp( 'scan-log' ),
					'label' => __( 'Open Observe → Scan Log', 'vcns-security-automation-manager' ),
				);
		}

		return null;
	}

	/**
	 * Shows a persistent (not one-shot) notice for as long as
	 * Rollback_Guard::DOWNGRADE_OPTION is set -- the underlying condition
	 * (older plugin code running against a newer database schema) doesn't
	 * resolve itself, so unlike the FIFO wp_sam_admin_notices queue this
	 * has to keep reappearing on every admin page load until it's fixed.
	 */
	private function maybe_show_schema_downgrade_warning(): void {
		$flag = get_option( Rollback_Guard::DOWNGRADE_OPTION, array() );
		if ( ! is_array( $flag ) || empty( $flag ) ) {
			return;
		}

		printf(
			'<div class="notice notice-error"><p><strong>%1$s</strong> %2$s <a href="%3$s">%4$s</a></p></div>',
			esc_html__( 'Security Automation Manager: database schema is newer than the running plugin code.', 'vcns-security-automation-manager' ),
			esc_html(
				sprintf(
					/* translators: 1: installed database schema version, 2: currently running plugin code's schema version */
					__( 'The installed database is at schema v%1$d, but this plugin version only knows schema v%2$d. No automatic migration has been attempted. This usually means an older plugin version was installed over a site a newer version already upgraded.', 'vcns-security-automation-manager' ),
					(int) ( $flag['installed'] ?? 0 ),
					(int) ( $flag['code'] ?? 0 )
				)
			),
			esc_url( admin_url( 'admin.php?page=security-automation-manager&tab=recovery' ) ),
			esc_html__( 'View recovery guidance', 'vcns-security-automation-manager' )
		);
	}

	/**
	 * Shows a persistent (not one-shot) notice for as long as the most recent
	 * ACME certificate run ended in failure -- like the schema-downgrade
	 * warning above, this condition doesn't resolve itself on its own, so it
	 * has to keep reappearing on every admin page load (not just on the
	 * Certificates page) until an administrator fixes it or a later run
	 * succeeds.
	 */
	private function maybe_show_cert_failure_warning(): void {
		if ( ! isset( $this->plugin->cert_manager ) ) {
			return; // Not yet bootstrapped (e.g. a test double built without going through Plugin::init()).
		}

		$run = $this->plugin->cert_manager->last_run();
		if ( 'failed' !== $run['status'] ) {
			return;
		}

		printf(
			'<div class="notice notice-error"><p><strong>%1$s</strong> %2$s <a href="%3$s">%4$s</a></p></div>',
			esc_html__( 'Security Automation Manager: the last TLS certificate run failed.', 'vcns-security-automation-manager' ),
			esc_html(
				sprintf(
					/* translators: 1: failure detail/exception message, 2: UTC timestamp of the failed run */
					__( '%1$s (%2$s UTC)', 'vcns-security-automation-manager' ),
					$run['detail'],
					$run['at']
				)
			),
			esc_url( admin_url( 'admin.php?page=security-automation-manager-certificates&tab=renew' ) ),
			esc_html__( 'View details and retry', 'vcns-security-automation-manager' )
		);
	}

	/**
	 * Says once, after Page_Cache_Purger cleared page caches, which ones
	 * it cleared, and that a CDN in front of the site is not among them.
	 */
	private function maybe_show_page_cache_purged_notice(): void {
		$record = get_option( Page_Cache_Purger::OPTION_NOTICE, array() );
		if ( ! is_array( $record ) || empty( $record['caches'] ) ) {
			return;
		}
		delete_option( Page_Cache_Purger::OPTION_NOTICE );

		printf(
			'<div class="notice notice-success is-dismissible"><p><strong>%1$s</strong> %2$s <a href="%3$s">%4$s</a></p></div>',
			esc_html__( 'Security Automation Manager:', 'vcns-security-automation-manager' ),
			esc_html(
				sprintf(
					/* translators: %s: comma-separated names of page cache plugins, e.g. "LiteSpeed Cache" */
					__( 'The frontend Content Security Policy changed, so these page caches were cleared and visitors get the new policy from their next page load: %s. If a CDN such as Cloudflare also caches your pages, clear it there too.', 'vcns-security-automation-manager' ),
					implode( ', ', array_map( 'strval', (array) $record['caches'] ) )
				)
			),
			esc_url( admin_url( 'admin.php?page=security-automation-manager&tab=health' ) ),
			esc_html__( 'Open Settings → Security Health', 'vcns-security-automation-manager' )
		);
	}

	/**
	 * Shows a one-per-session notice when the admin surface CSP is in enforce mode.
	 * WordPress core Trac #59446 means some admin UI components may break under
	 * strict nonce-based CSP. This warns the admin to monitor violations first.
	 */
	private function maybe_show_admin_csp_warning(): void {
		$user_id  = get_current_user_id();
		$transkey = 'wp_sam_admin59446_warned_' . $user_id;
		if ( get_transient( $transkey ) ) {
			return;
		}

		global $wpdb;
		$table = $wpdb->prefix . 'csp_policy_profiles';
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$mode = $wpdb->get_var( $wpdb->prepare( "SELECT mode FROM {$table} WHERE surface = %s LIMIT 1", 'admin' ) );

		if ( 'enforce' !== $mode ) {
			return;
		}

		set_transient( $transkey, 1, DAY_IN_SECONDS );
		printf(
			'<div class="notice notice-info is-dismissible"><p>%s</p></div>',
			wp_kses(
				sprintf(
					/* translators: %s: URL to WordPress core Trac ticket */
					__( '<strong>Security Automation Manager:</strong> The wp-admin CSP surface is in <strong>enforce mode</strong>. WordPress core <a href="%s" target="_blank" rel="noopener">Trac #59446</a> is unresolved - some admin UI components may be blocked. Monitor violation reports before keeping enforce mode active.', 'vcns-security-automation-manager' ),
					'https://core.trac.wordpress.org/ticket/59446'
				),
				array(
					'strong' => array(),
					'a'      => array(
						'href'   => array(),
						'target' => array(),
						'rel'    => array(),
					),
				)
			)
		);
	}

	// ── AJAX: manual scan ─────────────────────────────────────────────────────

	/**
	 * AJAX handler that runs a manual scan and returns the results.
	 *
	 * @return void
	 */
	public function ajax_manual_scan(): void {
		check_ajax_referer( 'wp_sam_admin_nonce', 'nonce' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( array( 'message' => __( 'Insufficient permissions.', 'vcns-security-automation-manager' ) ), 403 );
		}

		$scheduler = new Scheduler( $this->plugin->audit );
		$results   = $scheduler->run_manual_scan();

		if ( isset( $results['error'] ) ) {
			wp_send_json_error( array( 'message' => $results['error'] ) );
		} else {
			wp_send_json_success( $results );
		}
	}

	// ── AJAX: approve/deny source ─────────────────────────────────────────────

	/**
	 * AJAX handler that approves a proposed source.
	 *
	 * @return void
	 */
	public function ajax_approve_source(): void {
		check_ajax_referer( 'wp_sam_admin_nonce', 'nonce' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( null, 403 );
		}
		$this->decide_source( intval( wp_unslash( $_POST['source_id'] ?? 0 ) ), 'approved' );
	}

	/**
	 * AJAX handler that rejects a proposed source.
	 *
	 * @return void
	 */
	public function ajax_deny_source(): void {
		check_ajax_referer( 'wp_sam_admin_nonce', 'nonce' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( null, 403 );
		}
		$this->decide_source( intval( wp_unslash( $_POST['source_id'] ?? 0 ) ), 'rejected' );
	}

	/**
	 * AJAX handler that reverts an approved source.
	 *
	 * @return void
	 */
	public function ajax_revert_source(): void {
		check_ajax_referer( 'wp_sam_admin_nonce', 'nonce' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( null, 403 );
		}
		$this->decide_source( intval( wp_unslash( $_POST['source_id'] ?? 0 ) ), 'reverted' );
	}

	/**
	 * AJAX handler that undoes a source decision.
	 *
	 * @return void
	 */
	public function ajax_undo_source_decision(): void {
		check_ajax_referer( 'wp_sam_admin_nonce', 'nonce' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( null, 403 );
		}
		$this->decide_source( intval( wp_unslash( $_POST['source_id'] ?? 0 ) ), 'undone' );
	}

	/**
	 * Applies a source decision from an AJAX request and sends the JSON result.
	 *
	 * @param int    $id     Source inventory id.
	 * @param string $action Decision to apply: approved, rejected, reverted or undone.
	 * @return void
	 */
	private function decide_source( int $id, string $action ): void {
		if ( $id <= 0 ) {
			wp_send_json_error( array( 'message' => __( 'Invalid source ID.', 'vcns-security-automation-manager' ) ) );
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- every caller (ajax_*_source) runs check_ajax_referer() and current_user_can() first.
		$reason = sanitize_text_field( wp_unslash( $_POST['reason'] ?? '' ) );
		if ( '' === trim( $reason ) ) {
			wp_send_json_error( array( 'message' => __( 'A decision reason is required.', 'vcns-security-automation-manager' ) ) );
		}

		$manager = new Policy_Change_Manager( $this->plugin->audit, null, new Policy_Version_Manager( $this->plugin->policy_builder ) );
		if ( 'approved' === $action ) {
			$ok = $manager->approve_source( $id, $reason );
		} elseif ( 'reverted' === $action ) {
			$ok = $manager->revert_source( $id, $reason );
		} elseif ( 'undone' === $action ) {
			$ok = $manager->undo_source_decision( $id, $reason );
		} else {
			$ok = $manager->reject_source( $id, $reason );
		}

		if ( ! $ok ) {
			wp_send_json_error( array( 'message' => __( 'Could not record policy decision.', 'vcns-security-automation-manager' ) ) );
		}
		wp_send_json_success();
	}

	// ── AJAX: toggle surface mode ─────────────────────────────────────────────

	/**
	 * AJAX handler that sets a surface to report-only, enforce or disabled.
	 *
	 * @return void
	 */
	public function ajax_toggle_mode(): void {
		check_ajax_referer( 'wp_sam_admin_nonce', 'nonce' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( null, 403 );
		}

		$surface = sanitize_text_field( wp_unslash( $_POST['surface'] ?? '' ) );
		$mode    = sanitize_text_field( wp_unslash( $_POST['mode'] ?? '' ) );

		if ( ! in_array( $surface, Csp_Surfaces::ALL, true ) ) {
			wp_send_json_error( array( 'message' => 'Invalid surface.' ) );
		}
		if ( ! in_array( $mode, array( 'report-only', 'enforce', 'disabled' ), true ) ) {
			wp_send_json_error( array( 'message' => __( 'Invalid mode.', 'vcns-security-automation-manager' ) ) );
		}

		// Full promotion gate: enforce requires passing all configured checks
		// plus a recorded reason -- "recorded administrator reason" is one of
		// the roadmap's own listed promotion gates (GitHub issue #179).
		$reason = '';
		if ( 'enforce' === $mode ) {
			$reason = sanitize_textarea_field( wp_unslash( $_POST['reason'] ?? '' ) );
			if ( '' === $reason ) {
				wp_send_json_error( array( 'message' => __( 'A reason is required to promote a surface to enforce mode.', 'vcns-security-automation-manager' ) ) );
			}

			$gate_result = $this->gate_allows_enforce( $surface );
			if ( true !== $gate_result ) {
				wp_send_json_error( array( 'message' => $gate_result ) );
			}
		}

		global $wpdb;
		$wpdb->update(
			$wpdb->prefix . 'csp_policy_profiles',
			array(
				'mode'       => $mode,
				'updated_at' => current_time( 'mysql', true ),
			),
			array( 'surface' => $surface ),
			array( '%s', '%s' ),
			array( '%s' )
		);

		if ( 'enforce' === $mode ) {
			$this->plugin->audit->log( 'promotion_gate', 'enforce_promoted', "Surface '{$surface}' promoted to enforce mode: {$reason}", 'info' );
		}

		wp_send_json_success();
	}

	/**
	 * AJAX handler that turns Trusted Types on or off for a surface.
	 *
	 * @return void
	 */
	public function ajax_set_trusted_types(): void {
		check_ajax_referer( 'wp_sam_admin_nonce', 'nonce' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( null, 403 );
		}

		$surface = sanitize_text_field( wp_unslash( $_POST['surface'] ?? '' ) );
		$enabled = ! empty( $_POST['enabled'] );

		if ( ! in_array( $surface, Csp_Surfaces::ALL, true ) ) {
			wp_send_json_error( array( 'message' => __( 'Invalid surface.', 'vcns-security-automation-manager' ) ) );
		}

		global $wpdb;
		$wpdb->update(
			$wpdb->prefix . 'csp_policy_profiles',
			array(
				'trusted_types' => $enabled ? 1 : 0,
				'updated_at'    => current_time( 'mysql', true ),
			),
			array( 'surface' => $surface ),
			array( '%d', '%s' ),
			array( '%s' )
		);
		wp_send_json_success();
	}

	/**
	 * Toggles one "Bypass Best Practices" flag (Profiles tab) for a surface.
	 *
	 * $_POST['flag'] is validated against Policy_Builder::BYPASS_CATALOG's
	 * keys -- never taken from request input directly -- before being
	 * added to or removed from the surface's bypass_flags JSON array, so
	 * this can never be used to write an arbitrary value via a crafted
	 * request.
	 */
	public function ajax_set_bypass_flag(): void {
		check_ajax_referer( 'wp_sam_admin_nonce', 'nonce' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( null, 403 );
		}

		$surface = sanitize_text_field( wp_unslash( $_POST['surface'] ?? '' ) );
		$flag    = sanitize_key( wp_unslash( $_POST['flag'] ?? '' ) );
		$enabled = ! empty( $_POST['enabled'] );

		if ( ! in_array( $surface, Csp_Surfaces::ALL, true ) ) {
			wp_send_json_error( array( 'message' => __( 'Invalid surface.', 'vcns-security-automation-manager' ) ) );
		}

		if ( ! isset( Policy_Builder::BYPASS_CATALOG[ $flag ] ) ) {
			wp_send_json_error( array( 'message' => __( 'Invalid bypass flag.', 'vcns-security-automation-manager' ) ) );
		}

		global $wpdb;
		$table = $wpdb->prefix . 'csp_policy_profiles';

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$current_flags_json = $wpdb->get_var( $wpdb->prepare( "SELECT bypass_flags FROM {$table} WHERE surface = %s LIMIT 1", $surface ) );
		$flags              = json_decode( (string) $current_flags_json, true );
		$flags              = is_array( $flags ) ? $flags : array();

		if ( $enabled ) {
			if ( ! in_array( $flag, $flags, true ) ) {
				$flags[] = $flag;
			}
		} else {
			$flags = array_values( array_diff( $flags, array( $flag ) ) );
		}

		$wpdb->update(
			$table,
			array(
				'bypass_flags' => wp_json_encode( $flags ),
				'updated_at'   => current_time( 'mysql', true ),
			),
			array( 'surface' => $surface ),
			array( '%s', '%s' ),
			array( '%s' )
		);
		wp_send_json_success();
	}

	/**
	 * AJAX handler that sets a surface's automation mode.
	 *
	 * @return void
	 */
	public function ajax_set_automation_mode(): void {
		check_ajax_referer( 'wp_sam_admin_nonce', 'nonce' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( null, 403 );
		}

		$surface = sanitize_text_field( wp_unslash( $_POST['surface'] ?? '' ) );
		$mode    = sanitize_text_field( wp_unslash( $_POST['mode'] ?? '' ) );

		if ( ! in_array( $surface, Csp_Surfaces::ALL, true ) ) {
			wp_send_json_error( array( 'message' => __( 'Invalid surface.', 'vcns-security-automation-manager' ) ) );
		}

		if ( ! Automation_Mode_Registry::is_valid_mode( $mode ) ) {
			wp_send_json_error( array( 'message' => __( 'Invalid automation mode.', 'vcns-security-automation-manager' ) ) );
		}

		if ( ! Automation_Mode_Registry::is_available( $mode ) ) {
			wp_send_json_error(
				array(
					/* translators: %s: the requested mode's label */
					'message' => sprintf( __( '"%s" mode is not currently available.', 'vcns-security-automation-manager' ), Automation_Config::mode_label( $mode ) ),
				)
			);
		}

		( new Automation_Config() )->update_surface_mode( $surface, $mode );

		wp_send_json_success(
			array(
				'mode'  => $mode,
				'label' => Automation_Config::mode_label( $mode ),
			)
		);
	}

	// Any paid automation mode's own checkout AJAX handler is registered by
	// whichever extension registers that mode (see includes/extensions/,
	// physically absent from the WordPress.org build) -- this file has no
	// knowledge of a payment provider, checkout, or any specific paid
	// mode's identifier.

	// ── AJAX: simple pillar profiles ──────────────────────────────────────────

	/**
	 * AJAX handler that saves a pillar's setting for a surface.
	 *
	 * @return void
	 */
	public function ajax_set_pillar_value(): void {
		check_ajax_referer( 'wp_sam_admin_nonce', 'nonce' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( null, 403 );
		}

		$pillar  = sanitize_text_field( wp_unslash( $_POST['pillar'] ?? '' ) );
		$surface = sanitize_text_field( wp_unslash( $_POST['surface'] ?? '' ) );
		$enabled = ! empty( $_POST['enabled'] );
		$value   = sanitize_text_field( wp_unslash( $_POST['value'] ?? '' ) );
		// Only COOP/COEP currently have a mode concept (disabled/report-only/
		// enforce); every other pillar leaves this unset and the payload never
		// gains a 'mode' key, so their behaviour is completely unchanged.
		$mode = sanitize_text_field( wp_unslash( $_POST['mode'] ?? '' ) );

		if ( ! in_array( $surface, array( 'frontend', 'admin', 'login', 'api' ), true ) ) {
			wp_send_json_error( array( 'message' => __( 'Invalid surface.', 'vcns-security-automation-manager' ) ) );
		}

		$sanitized_value = '';
		$sanitized_mode  = '';
		switch ( $pillar ) {
			case X_Content_Type_Options_Builder::PILLAR_KEY:
				// No configurable value -- nosniff is the only defined value.
				break;

			case Information_Masking_Builder::PILLAR_KEY:
				// No configurable value -- an enabled surface removes every
				// deliverable-from-PHP item (X-Powered-By, Server, X-Pingback).
				break;

			case Reverse_Tabnabbing_Builder::PILLAR_KEY:
				// No configurable value -- rel=noopener is either injected or it isn't.
				break;

			case Internal_Script_Integrity_Builder::PILLAR_KEY:
				// No configurable value -- the SRI hash is always freshly computed
				// from the file being served, never admin-supplied.
				break;

			case X_Frame_Options_Builder::PILLAR_KEY:
				$sanitized_value = X_Frame_Options_Builder::sanitize_value( $value );
				if ( $enabled && '' === $sanitized_value ) {
					wp_send_json_error( array( 'message' => __( 'Invalid X-Frame-Options value.', 'vcns-security-automation-manager' ) ) );
				}
				break;

			case Referrer_Policy_Builder::PILLAR_KEY:
				$sanitized_value = Referrer_Policy_Builder::sanitize_value( $value );
				if ( $enabled && '' === $sanitized_value ) {
					wp_send_json_error( array( 'message' => __( 'Invalid Referrer-Policy value.', 'vcns-security-automation-manager' ) ) );
				}
				break;

			case Cache_Control_Builder::PILLAR_KEY:
				$sanitized_value = Cache_Control_Builder::sanitize_value( $value );
				if ( $enabled && '' === $sanitized_value ) {
					wp_send_json_error( array( 'message' => __( 'Invalid Cache-Control value.', 'vcns-security-automation-manager' ) ) );
				}
				break;

			case Cross_Origin_Resource_Policy_Builder::PILLAR_KEY:
				$sanitized_value = Cross_Origin_Resource_Policy_Builder::sanitize_value( $value );
				if ( $enabled && '' === $sanitized_value ) {
					wp_send_json_error( array( 'message' => __( 'Invalid Cross-Origin-Resource-Policy value.', 'vcns-security-automation-manager' ) ) );
				}
				break;

			case X_Permitted_Cross_Domain_Policies_Builder::PILLAR_KEY:
				$sanitized_value = X_Permitted_Cross_Domain_Policies_Builder::sanitize_value( $value );
				if ( $enabled && '' === $sanitized_value ) {
					wp_send_json_error( array( 'message' => __( 'Invalid X-Permitted-Cross-Domain-Policies value.', 'vcns-security-automation-manager' ) ) );
				}
				break;

			case Cross_Origin_Opener_Policy_Builder::PILLAR_KEY:
				$sanitized_value = Cross_Origin_Opener_Policy_Builder::sanitize_value( $value );
				if ( $enabled && '' === $sanitized_value ) {
					wp_send_json_error( array( 'message' => __( 'Invalid Cross-Origin-Opener-Policy value.', 'vcns-security-automation-manager' ) ) );
				}
				if ( '' !== $mode ) {
					$sanitized_mode = Cross_Origin_Opener_Policy_Builder::sanitize_mode( $mode );
					if ( '' === $sanitized_mode ) {
						wp_send_json_error( array( 'message' => __( 'Invalid Cross-Origin-Opener-Policy mode.', 'vcns-security-automation-manager' ) ) );
					}
				}
				break;

			case Cross_Origin_Embedder_Policy_Builder::PILLAR_KEY:
				$sanitized_value = Cross_Origin_Embedder_Policy_Builder::sanitize_value( $value );
				if ( $enabled && '' === $sanitized_value ) {
					wp_send_json_error( array( 'message' => __( 'Invalid Cross-Origin-Embedder-Policy value.', 'vcns-security-automation-manager' ) ) );
				}
				if ( '' !== $mode ) {
					$sanitized_mode = Cross_Origin_Embedder_Policy_Builder::sanitize_mode( $mode );
					if ( '' === $sanitized_mode ) {
						wp_send_json_error( array( 'message' => __( 'Invalid Cross-Origin-Embedder-Policy mode.', 'vcns-security-automation-manager' ) ) );
					}
				}
				break;

			default:
				wp_send_json_error( array( 'message' => __( 'Invalid pillar.', 'vcns-security-automation-manager' ) ) );
		}

		global $wpdb;
		$table        = $wpdb->prefix . 'sam_pillar_profiles';
		$now          = current_time( 'mysql', true );
		$payload_data = array( 'value' => $sanitized_value );
		if ( '' !== $sanitized_mode ) {
			$payload_data['mode'] = $sanitized_mode;
		}
		$payload = wp_json_encode( $payload_data );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.PreparedSQL.NotPrepared,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$wpdb->query(
			$wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
				"INSERT INTO {$table} (pillar, surface, enabled, payload, created_at, updated_at)
				 VALUES (%s, %s, %d, %s, %s, %s)
				 ON DUPLICATE KEY UPDATE enabled = VALUES(enabled), payload = VALUES(payload), updated_at = VALUES(updated_at)",
				$pillar,
				$surface,
				$enabled ? 1 : 0,
				$payload,
				$now,
				$now
			)
		);

		wp_send_json_success();
	}

	/**
	 * Permissions-Policy has multiple independently-configurable directives
	 * per surface (a directive => allowlist-token map in payload), unlike
	 * the other simple pillars' single scalar value -- so it can't share
	 * ajax_set_pillar_value(), which always overwrites the whole payload.
	 * This does a read-modify-write: load the existing directive map for
	 * the surface, apply at most one directive change (if any was sent),
	 * and persist the current enabled state alongside it.
	 */
	public function ajax_set_permissions_policy_directive(): void {
		check_ajax_referer( 'wp_sam_admin_nonce', 'nonce' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( null, 403 );
		}

		$surface   = sanitize_text_field( wp_unslash( $_POST['surface'] ?? '' ) );
		$directive = sanitize_text_field( wp_unslash( $_POST['directive'] ?? '' ) );
		$value     = sanitize_text_field( wp_unslash( $_POST['value'] ?? '' ) );
		$enabled   = ! empty( $_POST['enabled'] );

		if ( ! in_array( $surface, array( 'frontend', 'admin', 'login', 'api' ), true ) ) {
			wp_send_json_error( array( 'message' => __( 'Invalid surface.', 'vcns-security-automation-manager' ) ) );
		}

		global $wpdb;
		$table = $wpdb->prefix . 'sam_pillar_profiles';

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$existing_payload = $wpdb->get_var( $wpdb->prepare( "SELECT payload FROM {$table} WHERE pillar = %s AND surface = %s LIMIT 1", Permissions_Policy_Builder::PILLAR_KEY, $surface ) );
		$directives       = Permissions_Policy_Builder::extract_directives( array( 'payload' => (string) $existing_payload ) );

		if ( '' !== $directive ) {
			if ( ! in_array( $directive, Permissions_Policy_Builder::KNOWN_DIRECTIVES, true ) ) {
				wp_send_json_error( array( 'message' => __( 'Invalid directive.', 'vcns-security-automation-manager' ) ) );
			}

			$sanitized_token = Permissions_Policy_Builder::sanitize_token( $value );
			if ( '' === $sanitized_token ) {
				unset( $directives[ $directive ] ); // "(browser default)" -- stop emitting this directive.
			} else {
				$directives[ $directive ] = $sanitized_token;
			}
		}

		$table   = $wpdb->prefix . 'sam_pillar_profiles';
		$now     = current_time( 'mysql', true );
		$payload = wp_json_encode( array( 'directives' => $directives ) );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.PreparedSQL.NotPrepared,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$wpdb->query(
			$wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
				"INSERT INTO {$table} (pillar, surface, enabled, payload, created_at, updated_at)
				 VALUES (%s, %s, %d, %s, %s, %s)
				 ON DUPLICATE KEY UPDATE enabled = VALUES(enabled), payload = VALUES(payload), updated_at = VALUES(updated_at)",
				Permissions_Policy_Builder::PILLAR_KEY,
				$surface,
				$enabled ? 1 : 0,
				$payload,
				$now,
				$now
			)
		);

		wp_send_json_success();
	}

	/**
	 * HSTS has three independently-configurable fields per surface
	 * (max-age, includeSubDomains, preload), unlike the other simple
	 * pillars' single scalar value -- so it can't share ajax_set_pillar_value().
	 * preload is re-validated server-side against the same eligibility rule
	 * the admin view uses to disable the checkbox client-side, since a
	 * disabled control is only a UI hint, not enforcement.
	 */
	public function ajax_set_hsts(): void {
		check_ajax_referer( 'wp_sam_admin_nonce', 'nonce' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( null, 403 );
		}

		$surface            = sanitize_text_field( wp_unslash( $_POST['surface'] ?? '' ) );
		$enabled            = ! empty( $_POST['enabled'] );
		$max_age            = Strict_Transport_Security_Builder::sanitize_max_age( wp_unslash( $_POST['max_age'] ?? Strict_Transport_Security_Builder::DEFAULT_MAX_AGE ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- sanitized by Strict_Transport_Security_Builder::sanitize_max_age().
		$include_subdomains = ! empty( $_POST['include_subdomains'] );
		$preload            = ! empty( $_POST['preload'] ) && Strict_Transport_Security_Builder::preload_eligible( $max_age, $include_subdomains );

		if ( ! in_array( $surface, array( 'frontend', 'admin', 'login', 'api' ), true ) ) {
			wp_send_json_error( array( 'message' => __( 'Invalid surface.', 'vcns-security-automation-manager' ) ) );
		}

		global $wpdb;
		$table   = $wpdb->prefix . 'sam_pillar_profiles';
		$now     = current_time( 'mysql', true );
		$payload = wp_json_encode(
			array(
				'max_age'            => $max_age,
				'include_subdomains' => $include_subdomains,
				'preload'            => $preload,
			)
		);

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.PreparedSQL.NotPrepared,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$wpdb->query(
			$wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
				"INSERT INTO {$table} (pillar, surface, enabled, payload, created_at, updated_at)
				 VALUES (%s, %s, %d, %s, %s, %s)
				 ON DUPLICATE KEY UPDATE enabled = VALUES(enabled), payload = VALUES(payload), updated_at = VALUES(updated_at)",
				Strict_Transport_Security_Builder::PILLAR_KEY,
				$surface,
				$enabled ? 1 : 0,
				$payload,
				$now,
				$now
			)
		);

		wp_send_json_success(
			array(
				'preload_eligible' => Strict_Transport_Security_Builder::preload_eligible( $max_age, $include_subdomains ),
				'preload'          => $preload,
			)
		);
	}

	// ── AJAX: dependency governance ───────────────────────────────────────────

	/**
	 * AJAX handler that sets the dependency monitoring mode for a surface.
	 *
	 * @return void
	 */
	public function ajax_set_dependency_mode(): void {
		check_ajax_referer( 'wp_sam_admin_nonce', 'nonce' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( null, 403 );
		}

		$surface = sanitize_text_field( wp_unslash( $_POST['surface'] ?? '' ) );
		$enabled = ! empty( $_POST['enabled'] );
		$mode    = sanitize_text_field( wp_unslash( $_POST['mode'] ?? 'report' ) );
		$mode    = 'enforce' === $mode ? 'enforce' : 'report';

		if ( ! in_array( $surface, array( 'frontend', 'admin', 'login', 'api' ), true ) ) {
			wp_send_json_error( array( 'message' => __( 'Invalid surface.', 'vcns-security-automation-manager' ) ) );
		}

		global $wpdb;
		$table   = $wpdb->prefix . 'sam_pillar_profiles';
		$now     = current_time( 'mysql', true );
		$payload = wp_json_encode( array( 'mode' => $mode ) );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.PreparedSQL.NotPrepared,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$wpdb->query(
			$wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
				"INSERT INTO {$table} (pillar, surface, enabled, payload, created_at, updated_at)
				 VALUES (%s, %s, %d, %s, %s, %s)
				 ON DUPLICATE KEY UPDATE enabled = VALUES(enabled), payload = VALUES(payload), updated_at = VALUES(updated_at)",
				Dependency_Governance_Builder::PILLAR_KEY,
				$surface,
				$enabled ? 1 : 0,
				$payload,
				$now,
				$now
			)
		);

		wp_send_json_success();
	}

	/**
	 * Classifies one discovered origin, and -- only for 'immutable_pinned' --
	 * records the administrator's own expected SRI hash. expected_sri is
	 * never computed by this plugin on its own initiative: it is only ever
	 * what the administrator explicitly typed/pasted in directly, or what
	 * ajax_suggest_dependency_sri() computed for a URL the administrator
	 * themselves supplied. The admin UI's "Suggest" button calls this
	 * endpoint automatically as soon as ajax_suggest_dependency_sri()
	 * returns a hash (see admin.js) -- there is no separate confirmation
	 * step between "fetch and hash" and "save as the pinned value."
	 *
	 * Also records pinned_url (schema v48), the exact URL whose content the
	 * hash was taken from, which Pinned_Dependency_Checker re-fetches daily:
	 * the URL Suggest hashed (posted as pinned_url, same-origin checked), or
	 * on a manual pin the row's last_seen_url at that moment. A new hash, or
	 * leaving immutable_pinned, clears any recorded drift.
	 */
	public function ajax_classify_dependency(): void {
		check_ajax_referer( 'wp_sam_admin_nonce', 'nonce' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( null, 403 );
		}

		$id             = intval( wp_unslash( $_POST['id'] ?? 0 ) );
		$classification = sanitize_text_field( wp_unslash( $_POST['classification'] ?? '' ) );
		$expected_sri   = sanitize_text_field( wp_unslash( $_POST['expected_sri'] ?? '' ) );
		$posted_pin_url = esc_url_raw( trim( (string) wp_unslash( $_POST['pinned_url'] ?? '' ) ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- cast to string first so an array-shaped pinned_url[] cannot raise a TypeError; sanitized by esc_url_raw().

		if ( $id <= 0 ) {
			wp_send_json_error( array( 'message' => __( 'Invalid entry.', 'vcns-security-automation-manager' ) ) );
		}

		if ( ! in_array( $classification, Dependency_Governance_Builder::CLASSIFICATIONS, true ) ) {
			wp_send_json_error( array( 'message' => __( 'Invalid classification.', 'vcns-security-automation-manager' ) ) );
		}

		$sanitized_sri = null;
		if ( 'immutable_pinned' === $classification && '' !== trim( $expected_sri ) ) {
			if ( null === Dependency_Sri_Fetcher::algorithm_of( $expected_sri ) ) {
				wp_send_json_error( array( 'message' => __( 'Expected SRI hash must look like sha256-…, sha384-… or sha512-… (base64).', 'vcns-security-automation-manager' ) ) );
			}
			$sanitized_sri = trim( $expected_sri );
		}

		global $wpdb;
		$table = $wpdb->prefix . 'sam_dependency_inventory';
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$row = $wpdb->get_row( $wpdb->prepare( "SELECT origin, expected_sri, last_seen_url, pinned_url FROM {$table} WHERE id = %d", $id ), ARRAY_A );
		if ( empty( $row ) ) {
			wp_send_json_error( array( 'message' => __( 'Invalid entry.', 'vcns-security-automation-manager' ) ) );
		}

		$origin      = (string) $row['origin'];
		$sri_changed = trim( (string) ( $row['expected_sri'] ?? '' ) ) !== (string) $sanitized_sri;
		$pinned_url  = null;
		if ( null !== $sanitized_sri ) {
			if ( '' !== $posted_pin_url ) {
				if ( ! Dependency_Sri_Fetcher::is_allowed_url( $posted_pin_url, $origin ) ) {
					wp_send_json_error( array( 'message' => __( 'That URL must be an https:// URL on the same origin already shown for this row.', 'vcns-security-automation-manager' ) ) );
				}
				$pinned_url = $posted_pin_url;
			} elseif ( $sri_changed || '' === trim( (string) ( $row['pinned_url'] ?? '' ) ) ) {
				$last_seen  = trim( (string) ( $row['last_seen_url'] ?? '' ) );
				$pinned_url = Dependency_Sri_Fetcher::is_allowed_url( $last_seen, $origin ) ? $last_seen : null;
			} else {
				$pinned_url = (string) $row['pinned_url'];
			}
		}

		$data = array(
			'classification' => $classification,
			'expected_sri'   => $sanitized_sri,
			'pinned_url'     => $pinned_url,
			'updated_at'     => current_time( 'mysql', true ),
		);
		if ( null === $sanitized_sri || $sri_changed ) {
			// A different hash (or no longer pinned) makes any recorded
			// drift and check result stale.
			$data['drift_detected_at']      = null;
			$data['drift_observed_sri']     = null;
			$data['integrity_checked_at']   = null;
			$data['integrity_attempted_at'] = null;
			$data['integrity_check_error']  = null;
		}

		$wpdb->update(
			$table,
			$data,
			array( 'id' => $id ),
			array_fill( 0, count( $data ), '%s' ),
			array( '%d' )
		);

		wp_send_json_success();
	}

	/**
	 * Computes a suggested SRI hash for a URL the administrator explicitly
	 * supplies, to save them running an external hash generator by hand.
	 * This method itself only ever returns the computed hash to the browser
	 * and writes nothing -- but the admin UI's "Suggest" button (admin.js)
	 * immediately posts that returned hash on to ajax_classify_dependency()
	 * (with the URL, as pinned_url) and saves it as the pinned "Expected
	 * SRI" value, with no separate confirmation click in between. The trust
	 * boundary here is "you typed or accepted this exact URL," not "you
	 * separately reviewed the resulting hash before it took effect."
	 *
	 * Deliberately restricted to a URL whose origin already matches an
	 * origin this plugin has itself observed on a real page load (the
	 * inventory row identified by $id) -- see Dependency_Sri_Fetcher, which
	 * holds that guard for both this and the daily drift check.
	 */
	public function ajax_suggest_dependency_sri(): void {
		check_ajax_referer( 'wp_sam_admin_nonce', 'nonce' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( null, 403 );
		}

		$id  = intval( wp_unslash( $_POST['id'] ?? 0 ) );
		$url = esc_url_raw( trim( (string) wp_unslash( $_POST['url'] ?? '' ) ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- cast to string first so an array-shaped url[] cannot raise a TypeError; sanitized by esc_url_raw().

		if ( $id <= 0 || '' === $url ) {
			wp_send_json_error( array( 'message' => __( 'A URL is required.', 'vcns-security-automation-manager' ) ) );
		}

		if ( ! preg_match( '#^https://#i', $url ) ) {
			wp_send_json_error( array( 'message' => __( 'Only https:// URLs can be hashed.', 'vcns-security-automation-manager' ) ) );
		}

		global $wpdb;
		$table = $wpdb->prefix . 'sam_dependency_inventory';
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$row = $wpdb->get_row( $wpdb->prepare( "SELECT origin FROM {$table} WHERE id = %d", $id ), ARRAY_A );
		if ( empty( $row ) ) {
			wp_send_json_error( array( 'message' => __( 'Invalid entry.', 'vcns-security-automation-manager' ) ) );
		}

		$result = Dependency_Sri_Fetcher::fetch_and_hash( $url, (string) $row['origin'] );
		if ( empty( $result['ok'] ) ) {
			$messages = array(
				Dependency_Sri_Fetcher::ERROR_ORIGIN_MISMATCH => __( 'That URL must be on the same origin already shown for this row.', 'vcns-security-automation-manager' ),
				Dependency_Sri_Fetcher::ERROR_FETCH_FAILED => __( 'Could not fetch that URL.', 'vcns-security-automation-manager' ),
				Dependency_Sri_Fetcher::ERROR_HTTP_STATUS  => __( 'That URL did not return a successful response.', 'vcns-security-automation-manager' ),
				Dependency_Sri_Fetcher::ERROR_EMPTY_OR_LARGE => __( 'That URL returned an empty or unexpectedly large response.', 'vcns-security-automation-manager' ),
			);
			$error    = (string) ( $result['error'] ?? '' );
			wp_send_json_error( array( 'message' => $messages[ $error ] ?? __( 'Only https:// URLs can be hashed.', 'vcns-security-automation-manager' ) ) );
		}

		wp_send_json_success(
			array(
				'hash' => $result['hash'],
				'url'  => $url,
			)
		);
	}

	/**
	 * "Re-approve new hash" for a pinned dependency whose file changed at
	 * its source (Pinned_Dependency_Checker recorded drift_observed_sri).
	 * An explicit administrator decision: copies drift_observed_sri into
	 * expected_sri, keeps pinned_url, clears the drift fields, and records
	 * the old and new hash in the audit log.
	 *
	 * This only changes what SAM compares against. The integrity attribute
	 * in the theme/plugin markup that loads the file is not SAM's to change
	 * (SAM never injects one), so the response returns the new hash for the
	 * page to show with a copy button, and the browser keeps blocking the
	 * file until that attribute is updated too.
	 */
	public function ajax_reapprove_dependency_sri(): void {
		check_ajax_referer( 'wp_sam_admin_nonce', 'nonce' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( null, 403 );
		}

		$id = intval( wp_unslash( $_POST['id'] ?? 0 ) );
		if ( $id <= 0 ) {
			wp_send_json_error( array( 'message' => __( 'Invalid entry.', 'vcns-security-automation-manager' ) ) );
		}

		global $wpdb;
		$table = $wpdb->prefix . 'sam_dependency_inventory';
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$row = $wpdb->get_row( $wpdb->prepare( "SELECT surface, resource_type, origin, classification, expected_sri, pinned_url, drift_observed_sri FROM {$table} WHERE id = %d", $id ), ARRAY_A );
		if ( empty( $row ) ) {
			wp_send_json_error( array( 'message' => __( 'Invalid entry.', 'vcns-security-automation-manager' ) ) );
		}

		$observed = trim( (string) ( $row['drift_observed_sri'] ?? '' ) );
		if ( 'immutable_pinned' !== $row['classification'] || null === Dependency_Sri_Fetcher::algorithm_of( $observed ) ) {
			wp_send_json_error( array( 'message' => __( 'There is no changed hash to re-approve for this entry.', 'vcns-security-automation-manager' ) ) );
		}

		$now = current_time( 'mysql', true );
		$wpdb->update(
			$table,
			array(
				'expected_sri'           => $observed,
				'drift_detected_at'      => null,
				'drift_observed_sri'     => null,
				'integrity_checked_at'   => $now,
				'integrity_attempted_at' => $now,
				'integrity_check_error'  => null,
				'updated_at'             => $now,
			),
			array( 'id' => $id ),
			array( '%s', '%s', '%s', '%s', '%s', '%s', '%s' ),
			array( '%d' )
		);

		$url = trim( (string) ( $row['pinned_url'] ?? '' ) );
		$this->plugin->audit->log(
			'dependency_integrity_monitor',
			'pinned_hash_reapproved',
			sprintf(
				'Re-approved the changed %1$s at %2$s (%3$s surface): pinned hash %4$s replaced by %5$s. The integrity attribute in the markup that loads it must be updated to the new value too.',
				(string) $row['resource_type'],
				'' !== $url ? $url : (string) $row['origin'],
				(string) $row['surface'],
				trim( (string) ( $row['expected_sri'] ?? '' ) ),
				$observed
			),
			'info'
		);

		wp_send_json_success( array( 'hash' => $observed ) );
	}

	// ── Promotion gate ────────────────────────────────────────────────────────

	/**
	 * Checks all configured gates before allowing enforce mode promotion.
	 *
	 * Implements §4.12:
	 *   Gate 1 -- At least one approved source or hash must exist for the surface.
	 *   Gate 2 -- No violations recorded within the configured time window.
	 *   Gate 3 -- No active temporary override that has not yet expired.
	 *
	 * @param string $surface CSP surface identifier.
	 * @return true|string  true if all gates pass; a human-readable failure reason string otherwise.
	 */
	private function gate_allows_enforce( string $surface ): bool|string {
		global $wpdb;

		// ── Gate 1: approved source or hash inventory ─────────────────────────
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$src_count = (int) $wpdb->get_var(
			$wpdb->prepare(
				"SELECT COUNT(*) FROM {$wpdb->prefix}csp_source_inventory WHERE surface = %s AND approval_state = 'approved'",
				$surface
			)
		);
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$hash_count = (int) $wpdb->get_var(
			$wpdb->prepare(
				"SELECT COUNT(*) FROM {$wpdb->prefix}csp_hash_inventory WHERE surface = %s AND status = 'active'",
				$surface
			)
		);

		if ( ( $src_count + $hash_count ) === 0 ) {
			return __( 'Cannot promote to enforce: no approved sources or hashes found for this surface. Run a scan and approve at least one source first.', 'vcns-security-automation-manager' );
		}

		// ── Gate 2: no violations within the configured time window ───────────
		$window_hours = max( 1, (int) get_option( 'wp_sam_enforce_gate_violation_window', 24 ) );
		$since        = gmdate( 'Y-m-d H:i:s', time() - ( $window_hours * HOUR_IN_SECONDS ) );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$recent_violations = (int) $wpdb->get_var(
			$wpdb->prepare(
				"SELECT COUNT(*) FROM {$wpdb->prefix}csp_violation_reports
				WHERE profile_surface = %s
				AND reported_at >= %s",
				$surface,
				$since
			)
		);

		if ( $recent_violations > 0 ) {
			return sprintf(
				/* translators: 1: violation count, 2: hours */
				__( 'Cannot promote to enforce: %1$d violation(s) recorded for this surface in the last %2$d hour(s). Resolve violations in report-only mode first, or extend the violation window in Settings.', 'vcns-security-automation-manager' ),
				$recent_violations,
				$window_hours
			);
		}

		// ── Gate 3: no active exception overriding this control/surface ───────
		// Rewired to Exception_Store (GitHub issue #177) -- the previous
		// version read csp_policy_profiles.override_expires_at/override_owner,
		// which nothing has ever written (confirmed dead code); this is now
		// backed by a real, admin-created exception.
		if ( ( new Exception_Store( $this->plugin->audit ) )->has_active_for( 'csp_enforce', $surface ) ) {
			return __( 'Cannot promote to enforce: an active exception exists for this surface. Resolve or revoke it on the Exceptions tab before enabling enforce mode.', 'vcns-security-automation-manager' );
		}

		// ── Gate 4: no unapproved candidate sources awaiting a decision ───────
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$pending_count = (int) $wpdb->get_var(
			$wpdb->prepare(
				"SELECT COUNT(*) FROM {$wpdb->prefix}csp_source_inventory WHERE surface = %s AND approval_state = 'pending'",
				$surface
			)
		);

		if ( $pending_count > 0 ) {
			return sprintf(
				/* translators: %d: number of sources awaiting a decision */
				_n(
					'Cannot promote to enforce: %d source candidate for this surface is still awaiting a decision. Approve or reject it on the For Review tab first.',
					'Cannot promote to enforce: %d source candidates for this surface are still awaiting a decision. Approve or reject them on the For Review tab first.',
					$pending_count,
					'vcns-security-automation-manager'
				),
				$pending_count
			);
		}

		// ── Gate 5: no competing CSP header detected recently ─────────────────
		// Site-wide, not surface-scoped -- see Conflict_Detector::
		// has_recent_conflicts()'s own docblock for why.
		if ( ( new Conflict_Detector( $this->plugin->audit ) )->has_recent_conflicts() ) {
			return __( 'Cannot promote to enforce: a competing Content-Security-Policy header was detected recently. Review the competing-header banner at the top of this page before enabling enforcement.', 'vcns-security-automation-manager' );
		}

		// External verification (roadmap §10.3) is not a gate here -- no
		// external verification service exists yet (GitHub issue #182).

		return true;
	}
}
