<?php
/**
 * Action Centre aggregation (Customer-Centred Administration Experience
 * spec §11): a single, consolidated list of everything that needs the
 * administrator's attention, so a user never has to know which SAM
 * subsystem a given issue lives in.
 *
 * This class is a presentation-layer aggregator only -- it reuses existing
 * decision logic (Recommendation_Engine) and existing read-only evidence
 * (CSP pending-source review queue, unclassified dependency count) and
 * normalises them into one shape. It never evaluates new evidence, never
 * invents a recommendation the underlying engine didn't already produce,
 * and never writes anything beyond the existing dismissal path already
 * wired to Admin_UI::handle_dismiss_recommendation().
 *
 * @package WP_SAM
 */

declare( strict_types=1 );

namespace WP_SAM\Admin;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

use WP_SAM\CSP\Csp_Surfaces;
use WP_SAM\Intelligence\Recommendation_Engine;

/**
 * Aggregates recommendations and pending reviews into the single Action Centre list.
 */
class Action_Centre {

	/**
	 * One authored sentence of consequence copy per recommendation key (or
	 * key prefix, for keys suffixed with a surface/pillar/detector id) --
	 * spec §11.2's "What will happen" field. Recommendation_Engine doesn't
	 * supply this field itself; this is presentation copy explaining an
	 * *existing* deterministic action, not a new decision (spec §21: "must
	 * not invent a recommendation").
	 *
	 * @var array<string,string>
	 */
	private const CONSEQUENCE_COPY = array(
		'certificate_renewal_due'       => 'Renewing now keeps this certificate valid with no gap in HTTPS coverage for the domains it covers.',
		'exception_expiring_soon'       => 'Letting this exception expire returns the affected control to its normal, fully-enforced behaviour. Extending it keeps the current temporary weakening in place.',
		'unexplained_high_risk_drift'   => 'Marking this drift as explained (or reverting it) closes the review item; it does not undo the underlying configuration change itself.',
		'csp_enforce_ready_'            => 'Enabling enforcement means browsers will begin rejecting activity that falls outside the approved policy for this surface.',
		'pillar_enforce_ready_'         => 'Enabling enforcement means this control becomes active for real traffic on this surface, instead of only being observed.',
		'detector_disabled_but_firing_' => 'Re-enabling this detector means matching activity is evaluated (and can be acted on) again; it stays silent while disabled.',
		'dependency_sri_drift_'         => 'Re-approving updates the hash SAM expects, but browsers keep blocking the file until the integrity attribute in the markup that loads it is updated too. Allowing by host instead stops SAM comparing hashes for this origin.',
		'google_tag_gateway_'           => 'Turning the gateway on changes where Site Kit loads your Google tags from (this site instead of www.googletagmanager.com), not which tags run.',
	);

	/**
	 * Normalised open items from every reused source, most-severe first
	 * (Recommendation_Engine's own risk ordering is preserved; the two
	 * additional aggregate sources are appended after it since they carry
	 * no per-item risk rating of their own).
	 *
	 * @return array<int, array{what_found:string, why_it_matters:string, recommended_action:string, what_will_happen:string, evidence_url:string, risk:string, dismissible:bool, key:?string, technical_detail:string, docs?:array<int, array{label:string, url:string}>}>
	 */
	public function items(): array {
		$items = array();

		foreach ( ( new Recommendation_Engine() )->get_recommendations() as $recommendation ) {
			$items[] = array(
				'what_found'         => (string) $recommendation['observed'],
				'why_it_matters'     => (string) $recommendation['why_it_matters'],
				'recommended_action' => (string) $recommendation['recommended_action'],
				'what_will_happen'   => $this->describe_consequence( (string) $recommendation['key'] ),
				'evidence_url'       => (string) $recommendation['cta_url'],
				'risk'               => (string) $recommendation['risk'],
				'dismissible'        => (bool) $recommendation['dismissible'],
				'key'                => (string) $recommendation['key'],
				'technical_detail'   => $this->format_evidence( is_array( $recommendation['evidence'] ?? null ) ? $recommendation['evidence'] : array() ),
				'docs'               => is_array( $recommendation['docs'] ?? null ) ? $recommendation['docs'] : array(),
			);
		}

		$pending_sources = $this->pending_csp_source_count();
		if ( $pending_sources > 0 ) {
			$items[] = array(
				'what_found'         => sprintf(
					/* translators: %d: number of discovered content sources awaiting review */
					_n( '%d discovered content source is awaiting review.', '%d discovered content sources are awaiting review.', $pending_sources, 'vcns-security-automation-manager' ),
					$pending_sources
				),
				'why_it_matters'     => __( 'Until each discovered source is approved or rejected, it stays out of the enforced policy -- legitimate sources may be blocked once enforcement is on, and enforcement readiness stays blocked while sources sit unreviewed.', 'vcns-security-automation-manager' ),
				'recommended_action' => __( 'Review each discovered source and approve or reject it.', 'vcns-security-automation-manager' ),
				'what_will_happen'   => __( 'Approving a source adds it to the policy; rejecting one keeps it out. Either decision is recorded with a reason and can be revisited later.', 'vcns-security-automation-manager' ),
				'evidence_url'       => admin_url( 'admin.php?page=security-automation-manager-dashboard&tab=sources' ),
				'risk'               => 'medium',
				'dismissible'        => false,
				'key'                => null,
				'technical_detail'   => sprintf( 'csp_source_inventory: %d row(s) with approval_state = pending.', $pending_sources ),
			);
		}

		$unclassified_dependencies = $this->unclassified_dependency_count();
		if ( $unclassified_dependencies > 0 ) {
			$items[] = array(
				'what_found'         => sprintf(
					/* translators: %d: number of unclassified third-party dependencies */
					_n( '%d third-party script or dependency has not been classified yet.', '%d third-party scripts or dependencies have not been classified yet.', $unclassified_dependencies, 'vcns-security-automation-manager' ),
					$unclassified_dependencies
				),
				'why_it_matters'     => __( 'An unclassified dependency has not been reviewed as expected, pinned, or flagged as suspicious -- that review is what lets SAM tell a routine update apart from an unexpected change.', 'vcns-security-automation-manager' ),
				'recommended_action' => __( 'Classify each dependency under Decide → Dependency Classification.', 'vcns-security-automation-manager' ),
				'what_will_happen'   => __( 'Classifying a dependency records your decision about it; it does not change whether the script currently runs.', 'vcns-security-automation-manager' ),
				'evidence_url'       => admin_url( 'admin.php?page=security-automation-manager-scripts' ),
				'risk'               => 'low',
				'dismissible'        => false,
				'key'                => null,
				'technical_detail'   => sprintf( 'sam_dependency_inventory: %d row(s) with classification = unclassified.', $unclassified_dependencies ),
			);
		}

		return $items;
	}

	/**
	 * Counts the open items in the Action Centre.
	 *
	 * @return int Number of items.
	 */
	public function count_open(): int {
		return count( $this->items() );
	}

	/**
	 * Renders a recommendation's own evidence array (the concrete numbers/
	 * dates behind the observation, per Recommendation_Engine's own
	 * docblock) as one plain "key: value" line per entry -- the Level 3
	 * progressive-disclosure detail for an Action Centre item (spec §12).
	 * Never invents evidence; an empty array renders an empty string.
	 *
	 * @param array<string,mixed> $evidence Recommendation evidence, keyed by field name.
	 */
	private function format_evidence( array $evidence ): string {
		$lines = array();
		foreach ( $evidence as $field => $value ) {
			$lines[] = $field . ': ' . ( is_scalar( $value ) ? (string) $value : wp_json_encode( $value ) );
		}
		return implode( "\n", $lines );
	}

	/**
	 * Returns the consequence text for a recommendation key, matching by prefix where needed.
	 *
	 * @param string $key Recommendation key.
	 * @return string Consequence text, or an empty string.
	 */
	private function describe_consequence( string $key ): string {
		if ( isset( self::CONSEQUENCE_COPY[ $key ] ) ) {
			return self::CONSEQUENCE_COPY[ $key ];
		}

		foreach ( self::CONSEQUENCE_COPY as $prefix => $copy ) {
			if ( str_ends_with( $prefix, '_' ) && str_starts_with( $key, $prefix ) ) {
				return $copy;
			}
		}

		return '';
	}

	/**
	 * Counts CSP sources waiting for approval.
	 *
	 * CSP's own surfaces only, matching what For Review lists -- an older
	 * install's 'api' rows are never counted (see Csp_Surfaces).
	 *
	 * @return int Number of pending sources.
	 */
	private function pending_csp_source_count(): int {
		global $wpdb;
		$table = $wpdb->prefix . 'csp_source_inventory';
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
		return (int) $wpdb->get_var(
			$wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQL.NotPrepared -- Csp_Surfaces::sql_list() is a hard-coded constant list, not input.
				"SELECT COUNT(*) FROM {$table} WHERE approval_state = %s AND surface IN (" . Csp_Surfaces::sql_list() . ')',
				'pending'
			)
		);
	}

	/**
	 * Counts dependencies that have not been classified.
	 *
	 * @return int Number of unclassified dependencies.
	 */
	private function unclassified_dependency_count(): int {
		global $wpdb;
		$table = $wpdb->prefix . 'sam_dependency_inventory';
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
		return (int) $wpdb->get_var(
			$wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
				"SELECT COUNT(*) FROM {$table} WHERE classification = %s",
				'unclassified'
			)
		);
	}
}
