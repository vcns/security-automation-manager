<?php
/**
 * Runs when the plugin is deleted from the Plugins screen.
 * Removes all custom database tables and option entries.
 *
 * @package WP_SAM
 */

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

global $wpdb;

// This file runs standalone -- WordPress does not load the plugin's own
// bootstrap for uninstall.php, so an extension (see includes/extensions/,
// physically absent from the WordPress.org build) gets no chance to
// register itself unless required directly here. Only the
// wp_sam_option_names filter registration below (add_filter, a pure
// closure) actually needs to fire in this minimal context -- no autoloaded
// class is ever instantiated during an uninstall run.
$wp_sam_extension_files = glob( __DIR__ . '/includes/extensions/*.php' );
foreach ( false !== $wp_sam_extension_files ? $wp_sam_extension_files : array() as $wp_sam_extension_file ) {
	require $wp_sam_extension_file; // phpcs:ignore WordPressVIPMinimum.Files.IncludingFile.UsingVariable -- glob() of this plugin's own includes/extensions/ directory.
}
unset( $wp_sam_extension_files, $wp_sam_extension_file );

// ── Drop custom tables ────────────────────────────────────────────────────────
$wp_sam_tables = array(
	'csp_policy_profiles',
	'csp_source_inventory',
	'csp_hash_inventory',
	'csp_violation_reports',
	'sam_scan_logs',
	'sam_audit_log',
	'sam_policy_change_decisions',
	'sam_policy_versions',
	'sam_decision_rule_evaluations',
	'sam_pillar_profiles',
	'sam_dependency_inventory',
	'sam_pillar_violation_reports',
	'sam_internal_asset_inventory',
	'sam_migration_snapshots',
	'sam_request_events',
	'sam_scanner_vendors',
	'sam_scanner_identities',
	'sam_traffic_policies',
	'sam_ip_rules',
	'sam_traffic_blocks',
	'sam_security_baselines',
	'sam_drift_records',
	'sam_change_log',
	'sam_campaigns',
	'sam_honeypaths',
	'sam_change_windows',
	'sam_tor_exit_nodes',
	'sam_asn_cache',
	'sam_geoip_cache',
	'sam_detector_policies',
	'sam_custom_detector_rules',
	'sam_network_rules',
	'sam_exceptions',
	'sam_recommendation_dismissals',
	'sam_certificates',
	'sam_network_rule_hits',
);

// Extension-owned tables (e.g. a paid automation mode's own commercial
// service schema) are added here, not named in this file -- see the
// require loop above, which gives an extension the chance to register its
// own suffixes via this same filter Activator::get_all_table_suffixes()
// uses elsewhere.
$wp_sam_tables = apply_filters( 'wp_sam_table_suffixes', $wp_sam_tables );

foreach ( $wp_sam_tables as $wp_sam_table ) {
	// phpcs:ignore WordPress.DB.DirectDatabaseQuery,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
	$wpdb->query( "DROP TABLE IF EXISTS {$wpdb->prefix}{$wp_sam_table}" );
}

// ── Delete options ────────────────────────────────────────────────────────────
$wp_sam_options = array(
	'wp_sam_db_version',
	'wp_sam_enforce_gate_violation_window',
	'wp_sam_cron_hour',
	'wp_sam_notify_email',
	'wp_sam_violation_retention_days',
	'wp_sam_learning_window_hours',
	'wp_sam_policy_header_name',
	'wp_sam_schema_verified_version',
	'wp_sam_last_material_change_at',
	'wp_sam_automation_config',
	'wp_sam_admin_notices',
	'wp_sam_conflict_dismissed_at',
	'wp_sam_cert_config',
	'wp_sam_acme_account_keys',
	'wp_sam_acme_http_tokens',
	'wp_sam_cert_last_run',
	'wp_sam_update_diagnostics',
	'wp_sam_own_addresses',
	'wp_sam_site_country',
	'wp_sam_well_known_files',
	'wp_sam_mta_sts_txt_fields',
	'wp_sam_mta_sts_txt_refreshed_at',
	'wp_sam_mta_sts_txt_last_fetch_status',
	'wp_sam_traffic_advice_content',
	'wp_sam_traffic_advice_refreshed_at',
	'wp_sam_traffic_advice_last_fetch_status',
	'wp_sam_traffic_advice_media_type_ok',
	'wp_sam_purge_page_cache_on_csp_change',
	'wp_sam_frontend_policy_fingerprint',
	'wp_sam_page_cache_last_purge',
	'wp_sam_page_cache_purge_notice',
	'wp_sam_delivered_policy_check',
);

// Extension-owned option names (e.g. a paid automation mode's own
// payment-provider settings) are added here, not named in this file --
// see the require loop above.
$wp_sam_options = apply_filters( 'wp_sam_option_names', $wp_sam_options );

foreach ( $wp_sam_options as $wp_sam_option ) {
	delete_option( $wp_sam_option );
}

// Anything the list above has missed: well-known file stores, one-time
// migration flags and the like all share the wp_sam_ prefix, and so do
// SAM's transients. The list above still runs first so delete_option()'s
// object-cache invalidation applies to the named options.
// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
$wpdb->query(
	$wpdb->prepare(
		"DELETE FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s OR option_name LIKE %s",
		$wpdb->esc_like( 'wp_sam_' ) . '%',
		$wpdb->esc_like( '_transient_wp_sam_' ) . '%',
		$wpdb->esc_like( '_transient_timeout_wp_sam_' ) . '%'
	)
);
wp_cache_delete( 'alloptions', 'options' );
wp_cache_delete( 'notoptions', 'options' );

// ── Remove transients ─────────────────────────────────────────────────────────
delete_transient( 'wp_sam_conflict_probe_ran' );

// ── Clear scheduled hooks ─────────────────────────────────────────────────────
wp_clear_scheduled_hook( 'wp_sam_daily_scan' );
wp_clear_scheduled_hook( 'wp_sam_cert_issue' );
wp_clear_scheduled_hook( 'wp_sam_cert_renewal_check' );
wp_clear_scheduled_hook( 'wp_sam_dependency_hash_check' );
wp_clear_scheduled_hook( 'wp_sam_page_cache_purge_check' );
wp_clear_scheduled_hook( 'wp_sam_delivered_policy_check' );
