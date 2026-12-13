<?php
/**
 * Site Security Health: a non-gamified, at-a-glance operational summary
 * across every pillar this plugin manages (Phase 3I, .roadmap/phase3_
 * early_plan.md §21 Site Security Health, §26 Evidence and Assurance).
 *
 * Deliberately not a numeric score -- §21 is explicit that Phase 3 should
 * avoid "arbitrary gamified security scoring". Each row is a plain
 * {label, value, status, detail} tuple, the same shape Readiness_Checker
 * already uses, reused here for visual consistency even though this
 * class covers security *outcomes* (drift, certificate expiry, open
 * exceptions) rather than Readiness_Checker's plugin-operational checks
 * (schema version, table existence).
 *
 * "External verification" is included as its own row, always 'info',
 * because the roadmap's own example health summary lists it -- but
 * Phase 3G (the central verification service it would report on) is
 * deliberately not built yet, so this honestly says so rather than
 * omitting the row or faking a status.
 *
 * @package WP_SAM
 */

declare( strict_types=1 );

namespace WP_SAM\Intelligence;

use WP_SAM\CSP\Automation_Config;
use WP_SAM\CSP\Client_Side_Media_Guard;
use WP_SAM\CSP\Csp_Surfaces;
use WP_SAM\CSP\Delivered_Policy_Check;
use WP_SAM\Security\Pinned_Dependency_Checker;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Builds the Security Health summary: one status row per security control.
 */
final class Security_Health {

	/**
	 * Bumped whenever the scoring model itself changes shape or principle
	 * (GitHub issue #175's "version the scoring model, record changes in
	 * the changelog" requirement) -- not on every row-content tweak. v1 was
	 * this class's original, unversioned 4-state/8-row model; v2 adds the
	 * per-surface enforcement breakdown and exception-awareness in
	 * enforcement_row(), and the formal-exceptions count in
	 * exceptions_row(), both wiring in real signals GitHub issue #177
	 * (time-bound exceptions) makes possible for the first time. v3 adds
	 * delivered_policy_row(): the policy visitors actually receive, which
	 * a page cache or CDN can hold back for days after a change. v4 adds
	 * admin_editing_row(): which WordPress editing screens stop working while
	 * the admin surface is enforced.
	 */
	public const MODEL_VERSION = 4;

	private const CERT_EXPIRY_WARNING_DAYS = 14;

	private const SCAN_FRESHNESS_WARNING_HOURS = 48;

	/**
	 * Returns every row of the security health summary, keyed by row.
	 *
	 * @return array<string, array{label:string, value:string, status:string, detail:string}>
	 */
	public function get_report(): array {
		return array(
			'enforcement'           => $this->enforcement_row(),
			'delivered_policy'      => $this->delivered_policy_row(),
			'admin_editing'         => $this->admin_editing_row(),
			'drift'                 => $this->drift_row(),
			'certificates'          => $this->certificates_row(),
			'dependencies'          => $this->dependencies_row(),
			'exceptions'            => $this->exceptions_row(),
			'automation'            => $this->automation_row(),
			'evidence_freshness'    => $this->evidence_freshness_row(),
			'external_verification' => $this->external_verification_row(),
		);
	}

	/**
	 * Per-surface CSP breakdown, and exception-awareness (GitHub issue
	 * #175's "distinguish intentional exceptions from failures" principle,
	 * made possible for the first time by #177's real Exception_Store --
	 * previously there was no exceptions concept to check against). A
	 * surface not enforcing because it's still learning and one not
	 * enforcing because an administrator recorded a deliberate, time-bound
	 * exception for it are different situations; this distinguishes them
	 * in the value text and the per_surface detail rather than showing
	 * both identically.
	 */
	private function enforcement_row(): array {
		global $wpdb;

		// CSP's own surfaces -- an older install's 'api' profile row is
		// ignored (see Csp_Surfaces). Traffic Controls, counted below, still
		// cover all four surfaces.
		$surfaces = Csp_Surfaces::ALL;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$csp_rows  = $wpdb->get_results( "SELECT surface, mode FROM {$wpdb->prefix}csp_policy_profiles", ARRAY_A );
		$csp_rows  = ! empty( $csp_rows ) ? $csp_rows : array();
		$csp_modes = array();
		foreach ( $csp_rows as $csp_row ) {
			$csp_modes[ $csp_row['surface'] ] = $csp_row['mode'];
		}

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$traffic_enforcing = (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$wpdb->prefix}sam_traffic_policies WHERE mode = 'enforce'" );

		$exception_store = new Exception_Store();
		$per_surface     = array();
		$csp_enforcing   = 0;
		$exempted        = 0;
		foreach ( $surfaces as $surface ) {
			$mode = (string) ( $csp_modes[ $surface ] ?? 'report-only' );
			if ( 'enforce' === $mode ) {
				++$csp_enforcing;
			}
			$has_exception = 'enforce' !== $mode && $exception_store->has_active_for( 'csp_enforce', $surface );
			if ( $has_exception ) {
				++$exempted;
			}
			$per_surface[ $surface ] = array(
				'mode'             => $mode,
				'exception_active' => $has_exception,
			);
		}

		$value = sprintf(
			/* translators: 1: CSP surfaces enforcing, 2: number of CSP surfaces, 3: traffic-control surfaces enforcing */
			__( 'CSP enforcing on %1$d/%2$d surfaces, Traffic Controls on %3$d/4', 'vcns-security-automation-manager' ),
			$csp_enforcing,
			count( $surfaces ),
			$traffic_enforcing
		);
		if ( $exempted > 0 ) {
			$value .= ' ' . sprintf(
				/* translators: %d: number of surfaces with an active, administrator-recorded exception */
				_n( '(%d exempted via an active exception)', '(%d exempted via active exceptions)', $exempted, 'vcns-security-automation-manager' ),
				$exempted
			);
		}

		return array(
			'label'       => __( 'Enforcement', 'vcns-security-automation-manager' ),
			'value'       => $value,
			'status'      => ( $csp_enforcing > 0 || $traffic_enforcing > 0 ) ? 'pass' : 'info',
			'detail'      => __( 'A surface stays in report-only/observe mode until an administrator explicitly promotes it -- this is expected on a new install. A surface marked as exempted has an active, time-bound exception recorded on the Exceptions tab, rather than simply not having been promoted yet.', 'vcns-security-automation-manager' ),
			'per_surface' => $per_surface,
		);
	}

	/**
	 * Builds the Drift row of the security health summary.
	 *
	 * @return array Row with a label, value, status and detail.
	 */
	/**
	 * What visitors receive, from Delivered_Policy_Check's latest result.
	 * Never fetches anything itself: that check runs from cron and from
	 * this tab's "Check now" button, so the page loads at normal speed.
	 */
	private function delivered_policy_row(): array {
		$label  = __( 'What visitors receive', 'vcns-security-automation-manager' );
		$detail = __( "This site's own server fetches the home page without logging in and compares the Content Security Policy that comes back with the current frontend policy, ignoring nonces and inline hashes. A page cache or CDN can keep serving an older copy for days after a change. SAM clears the page caches it recognises when the policy changes (Control → Automation Settings), but it can't clear a CDN such as Cloudflare: clear that from the CDN's own dashboard. If this server reaches itself without going through the CDN, a stale CDN copy won't show up here. The check runs daily, two minutes after each policy change, and when you select Check now.", 'vcns-security-automation-manager' );
		$result = ( new Delivered_Policy_Check() )->result();

		if ( empty( $result['outcome'] ) ) {
			return array(
				'label'  => $label,
				'value'  => __( 'Not checked yet', 'vcns-security-automation-manager' ),
				'status' => 'info',
				'detail' => $detail,
			);
		}

		$statuses = array(
			Delivered_Policy_Check::OUTCOME_CURRENT    => 'pass',
			Delivered_Policy_Check::OUTCOME_STALE      => 'warning',
			Delivered_Policy_Check::OUTCOME_MISSING    => 'warning',
			Delivered_Policy_Check::OUTCOME_UNEXPECTED => 'warning',
		);

		$value      = Delivered_Policy_Check::describe( $result );
		$checked_at = (int) ( $result['checked_at'] ?? 0 );
		if ( $checked_at > 0 ) {
			$value .= ' ' . sprintf(
				/* translators: %s: how long ago, e.g. "5 mins" */
				__( 'Checked %s ago.', 'vcns-security-automation-manager' ),
				human_time_diff( $checked_at, time() )
			);
		}

		return array(
			'label'  => $label,
			'value'  => $value,
			'status' => $statuses[ $result['outcome'] ] ?? 'info',
			'detail' => $detail,
		);
	}

	/**
	 * What an enforced admin policy does to WordPress's editing screens,
	 * tested on WordPress 6.4, 7.1 and 7.2 (tools/docker-matrix):
	 * - the block editor's editing canvas is an iframe loaded from a blob:
	 *   URL, which the admin frame-src blocks, so it stays blank (7.1, 7.2);
	 *   on 6.4 the editor evaluates strings while loading and doesn't load;
	 * - the Media Library grid view and the media window build their views
	 *   with wp.template() (underscore's _.template, i.e. new Function), so
	 *   they need 'unsafe-eval';
	 * - the Media Library list view works, and on 7.2 so does Media → Add New
	 *   Media File, because Client_Side_Media_Guard sends its uploads to the
	 *   server (on 7.1 that page's own inline scripts are blocked).
	 * This row is where an administrator looking at a blank editor finds
	 * out why.
	 */
	private function admin_editing_row(): array {
		$label = __( 'Admin editing screens', 'vcns-security-automation-manager' );

		if ( ! ( new Client_Side_Media_Guard() )->admin_enforced() ) {
			return array(
				'label'  => $label,
				'value'  => __( "Not affected: the Admin surface isn't enforced", 'vcns-security-automation-manager' ),
				'status' => 'info',
				'detail' => __( "Enforcing the Admin surface stops WordPress's editing screens working: the block editor's editing area stays blank, and the Media Library grid view and the media window don't open. Read the note under Control → CSP Profiles before enforcing Admin.", 'vcns-security-automation-manager' ),
			);
		}

		return array(
			'label'  => $label,
			'value'  => __( "The block editor, the Media Library grid view and the media window don't work while Admin is enforced", 'vcns-security-automation-manager' ),
			'status' => 'warning',
			'detail' => __( "The block editor's editing area is loaded from a blob: address, which the Admin policy blocks, so it stays blank. On older WordPress versions, such as 6.4, the editor needs 'unsafe-eval' and doesn't load at all. The Media Library grid view and the media window need 'unsafe-eval' too. SAM never allows 'unsafe-eval', and no Bypass Best Practices toggle restores these screens. The Media Library's list view keeps working. On WordPress 7.2, uploads from Media → Add New Media File work too, because SAM turns off WordPress's in-browser image processing while Admin is enforced. Keep Admin in report-only on any site where people edit content: switch it back under Control → CSP Profiles.", 'vcns-security-automation-manager' ),
		);
	}

	/**
	 * Builds the Drift row of the security health summary.
	 *
	 * @return array{label:string, value:string, status:string, detail:string}
	 */
	private function drift_row(): array {
		$baseline = ( new Baseline_Store() )->get_current();
		if ( null === $baseline ) {
			return array(
				'label'  => __( 'Drift', 'vcns-security-automation-manager' ),
				'value'  => __( 'No baseline captured yet', 'vcns-security-automation-manager' ),
				'status' => 'info',
				'detail' => __( 'Capture a baseline from Baseline & Drift to start tracking configuration drift.', 'vcns-security-automation-manager' ),
			);
		}

		$open  = ( new Drift_Store() )->all( 'unexplained' );
		$count = count( $open );

		return array(
			'label'  => __( 'Drift', 'vcns-security-automation-manager' ),
			'value'  => sprintf(
				/* translators: %d: number of unexplained drift records */
				_n( '%d item requiring review', '%d items requiring review', $count, 'vcns-security-automation-manager' ),
				$count
			),
			'status' => $count > 0 ? 'warning' : 'pass',
			'detail' => __( 'Review open drift under Verify → Baseline & Drift.', 'vcns-security-automation-manager' ),
		);
	}

	/**
	 * Builds the Certificates row of the security health summary.
	 *
	 * @return array Row with a label, value, status and detail.
	 */
	private function certificates_row(): array {
		global $wpdb;
		$table = $wpdb->prefix . 'sam_certificates';
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
		$certs = $wpdb->get_results(
			$wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
				"SELECT not_after FROM {$table} WHERE status = %s",
				'issued'
			),
			ARRAY_A
		);
		$certs = ! empty( $certs ) ? $certs : array();

		if ( empty( $certs ) ) {
			return array(
				'label'  => __( 'Certificates', 'vcns-security-automation-manager' ),
				'value'  => __( 'None configured', 'vcns-security-automation-manager' ),
				'status' => 'info',
				'detail' => '',
			);
		}

		$now           = time();
		$expired       = 0;
		$expiring_soon = 0;
		foreach ( $certs as $cert ) {
			$not_after = strtotime( (string) $cert['not_after'] );
			if ( false === $not_after ) {
				continue;
			}
			if ( $not_after < $now ) {
				++$expired;
			} elseif ( $not_after < $now + ( self::CERT_EXPIRY_WARNING_DAYS * DAY_IN_SECONDS ) ) {
				++$expiring_soon;
			}
		}

		$status = 'pass';
		if ( $expired > 0 ) {
			$status = 'fail';
		} elseif ( $expiring_soon > 0 ) {
			$status = 'warning';
		}

		return array(
			'label'  => __( 'Certificates', 'vcns-security-automation-manager' ),
			'value'  => $expired > 0
				? sprintf( /* translators: %d: number of expired certificates */ _n( '%d expired', '%d expired', $expired, 'vcns-security-automation-manager' ), $expired )
				: ( $expiring_soon > 0
					? sprintf( /* translators: %d: number of certificates expiring soon */ _n( '%d expiring within 14 days', '%d expiring within 14 days', $expiring_soon, 'vcns-security-automation-manager' ), $expiring_soon )
					: __( 'Healthy', 'vcns-security-automation-manager' ) ),
			'status' => $status,
			'detail' => '',
		);
	}

	/**
	 * Builds the Dependencies row of the security health summary.
	 *
	 * @return array Row with a label, value, status and detail.
	 */
	private function dependencies_row(): array {
		global $wpdb;
		$table = $wpdb->prefix . 'sam_dependency_inventory';
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
		$unclassified = (int) $wpdb->get_var(
			$wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
				"SELECT COUNT(*) FROM {$table} WHERE classification = %s",
				'unclassified'
			)
		);

		// Pinned files whose content no longer matches the approved hash
		// (Pinned_Dependency_Checker). Already failing for visitors, so it
		// outranks an unclassified origin.
		$drifted = Pinned_Dependency_Checker::drifted_count();

		$value = sprintf(
			/* translators: %d: number of unclassified dependencies */
			_n( '%d unclassified', '%d unclassified', $unclassified, 'vcns-security-automation-manager' ),
			$unclassified
		);
		if ( $drifted > 0 ) {
			$value = sprintf(
				/* translators: 1: number of pinned dependencies whose hash has drifted, 2: "N unclassified" */
				_n( '%1$d pinned hash drifted, %2$s', '%1$d pinned hashes drifted, %2$s', $drifted, 'vcns-security-automation-manager' ),
				$drifted,
				$value
			);
		}

		if ( $drifted > 0 ) {
			$status = 'fail';
		} elseif ( $unclassified > 0 ) {
			$status = 'warning';
		} else {
			$status = 'pass';
		}

		return array(
			'label'  => __( 'Third-party dependencies', 'vcns-security-automation-manager' ),
			'value'  => $value,
			'status' => $status,
			'detail' => $drifted > 0
				? __( 'A pinned script or stylesheet has changed at its source, so browsers are refusing it. Review it under Decide → Dependency Classification: re-approve the new hash or allow the origin by host instead.', 'vcns-security-automation-manager' )
				: __( 'Review each origin under Decide → Dependency Classification to approve, pin, or reject it.', 'vcns-security-automation-manager' ),
		);
	}

	/**
	 * Builds the Exceptions row of the security health summary.
	 *
	 * @return array Row with a label, value, status and detail.
	 */
	private function exceptions_row(): array {
		global $wpdb;
		$now = current_time( 'mysql', true );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
		$ip_allow = (int) $wpdb->get_var(
			$wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
				"SELECT COUNT(*) FROM {$wpdb->prefix}sam_ip_rules WHERE list_type = %s",
				'allow'
			)
		);
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$persistent_blocks = (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$wpdb->prefix}sam_traffic_blocks WHERE is_persistent = 1" );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
		$dep_exceptions = (int) $wpdb->get_var(
			$wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
				"SELECT COUNT(*) FROM {$wpdb->prefix}sam_dependency_inventory WHERE classification = %s",
				'exception'
			)
		);
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
		$csp_overrides = (int) $wpdb->get_var(
			$wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
				"SELECT COUNT(*) FROM {$wpdb->prefix}csp_policy_profiles WHERE override_expires_at IS NOT NULL AND override_expires_at > %s",
				$now
			)
		);
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
		$pillar_overrides = (int) $wpdb->get_var(
			$wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
				"SELECT COUNT(*) FROM {$wpdb->prefix}sam_pillar_profiles WHERE override_expires_at IS NOT NULL AND override_expires_at > %s",
				$now
			)
		);
		// GitHub issue #177's real, formal exceptions -- counted alongside,
		// not instead of, the proxy signals above (an IP allow rule isn't
		// the same statement as a declared, time-bound, justified exception).
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
		$formal_exceptions = (int) $wpdb->get_var(
			$wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
				"SELECT COUNT(*) FROM {$wpdb->prefix}sam_exceptions WHERE review_status = %s",
				'active'
			)
		);

		$total = $ip_allow + $persistent_blocks + $dep_exceptions + $csp_overrides + $pillar_overrides + $formal_exceptions;

		return array(
			'label'  => __( 'Exceptions', 'vcns-security-automation-manager' ),
			'value'  => sprintf(
				/* translators: %d: total number of active exceptions across the plugin */
				_n( '%d active', '%d active', $total, 'vcns-security-automation-manager' ),
				$total
			),
			'status' => 'info',
			'detail' => sprintf(
				/* translators: 1: allowed IPs, 2: permanent traffic blocks, 3: dependency exceptions, 4: CSP overrides, 5: pillar overrides, 6: formal, time-bound exceptions */
				__( 'IP allow rules: %1$d. Permanent traffic blocks: %2$d. Dependency exceptions: %3$d. CSP overrides: %4$d. Header overrides: %5$d. Formal exceptions (Exceptions tab): %6$d.', 'vcns-security-automation-manager' ),
				$ip_allow,
				$persistent_blocks,
				$dep_exceptions,
				$csp_overrides,
				$pillar_overrides,
				$formal_exceptions
			),
		);
	}

	/**
	 * Builds the Automation row of the security health summary.
	 *
	 * @return array Row with a label, value, status and detail.
	 */
	private function automation_row(): array {
		$config      = ( new Automation_Config() )->all();
		$mode_counts = array();
		foreach ( $config as $surface_config ) {
			$mode                 = (string) ( $surface_config['mode'] ?? 'manual' );
			$mode_counts[ $mode ] = ( $mode_counts[ $mode ] ?? 0 ) + 1;
		}
		$parts = array();
		foreach ( $mode_counts as $mode => $count ) {
			$parts[] = sprintf( '%d %s', $count, Automation_Config::mode_label( $mode ) );
		}

		return array(
			'label'  => __( 'Automation', 'vcns-security-automation-manager' ),
			'value'  => ! empty( $parts ) ? implode( ', ', $parts ) : __( 'Not configured', 'vcns-security-automation-manager' ),
			'status' => 'info',
			'detail' => __( 'CSP source-approval automation posture, per surface.', 'vcns-security-automation-manager' ),
		);
	}

	/**
	 * Builds the Evidence freshness row of the security health summary.
	 *
	 * @return array Row with a label, value, status and detail.
	 */
	private function evidence_freshness_row(): array {
		global $wpdb;
		$table = $wpdb->prefix . 'sam_scan_logs';
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
		$last_completed = $wpdb->get_var(
			$wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
				"SELECT completed_at FROM {$table} WHERE status = %s ORDER BY completed_at DESC LIMIT 1",
				'completed'
			)
		);

		if ( empty( $last_completed ) ) {
			return array(
				'label'  => __( 'Evidence freshness', 'vcns-security-automation-manager' ),
				'value'  => __( 'No scan has completed yet', 'vcns-security-automation-manager' ),
				'status' => 'warning',
				'detail' => '',
			);
		}

		$age_seconds = time() - strtotime( (string) $last_completed );
		$hours       = max( 0, (int) floor( $age_seconds / HOUR_IN_SECONDS ) );

		return array(
			'label'  => __( 'Evidence freshness', 'vcns-security-automation-manager' ),
			'value'  => sprintf(
				/* translators: %d: hours since the last completed scan */
				__( 'Last scan completed %d hour(s) ago', 'vcns-security-automation-manager' ),
				$hours
			),
			'status' => $hours <= self::SCAN_FRESHNESS_WARNING_HOURS ? 'pass' : 'warning',
			'detail' => '',
		);
	}

	/**
	 * Builds the External verification row of the security health summary.
	 *
	 * @return array Row with a label, value, status and detail.
	 */
	private function external_verification_row(): array {
		return array(
			'label'  => __( 'External verification', 'vcns-security-automation-manager' ),
			'value'  => __( 'Not available yet', 'vcns-security-automation-manager' ),
			'status' => 'info',
			'detail' => __( 'Confirming what an external client actually receives requires a central verification service this build does not include -- a future phase.', 'vcns-security-automation-manager' ),
		);
	}
}
