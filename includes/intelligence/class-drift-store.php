<?php
/**
 * CRUD for sam_drift_records: differences Drift_Scanner found between the
 * current approved baseline and current state (Phase 3F,
 * .roadmap/phase3_early_plan.md §19 Baseline and Drift).
 *
 * The record() method upserts on a fingerprint of (category, surface, item_key) only
 * -- not the value -- so a repeatedly-changing item updates the same row
 * (new_value + last_seen_at refreshed, old_value stays anchored to what
 * the baseline actually said) instead of accumulating a new row every
 * scan. disposition() is the only way an administrator's review gets
 * recorded; resolve() is the only way a row is ever marked 'resolved',
 * and only Drift_Scanner calls it, when a previously-drifted item reverts
 * to match the baseline again.
 *
 * @package WP_SAM
 */

declare( strict_types=1 );

namespace WP_SAM\Intelligence;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Stores and reviews drift records found by Drift_Scanner.
 */
final class Drift_Store {

	public const DISPOSITIONS = array( 'unexplained', 'expected', 'approved', 'resolved' );

	public const RISK_LEVELS = array( 'low', 'medium', 'high', 'critical', 'unknown' );

	/**
	 * Returns drift records, critical and high risk first, then most recently seen.
	 *
	 * @param string $disposition_filter Disposition to filter by; empty or unknown returns every record.
	 * @return array<int, array<string, mixed>>
	 */
	public function all( string $disposition_filter = '' ): array {
		global $wpdb;
		$table = $wpdb->prefix . 'sam_drift_records';

		if ( '' !== $disposition_filter && in_array( $disposition_filter, self::DISPOSITIONS, true ) ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.NotPrepared,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
			$rows = $wpdb->get_results(
				$wpdb->prepare(
					// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
					"SELECT * FROM {$table} WHERE disposition = %s ORDER BY risk_level = 'critical' DESC, risk_level = 'high' DESC, last_seen_at DESC",
					$disposition_filter
				),
				ARRAY_A
			);
		} else {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
			$rows = $wpdb->get_results( "SELECT * FROM {$table} ORDER BY risk_level = 'critical' DESC, risk_level = 'high' DESC, last_seen_at DESC", ARRAY_A );
		}

		return ! empty( $rows ) ? $rows : array();
	}

	/**
	 * Records a drift between the baseline and the current state.
	 *
	 * @param string $category          Category.
	 * @param string $surface           Surface slug.
	 * @param string $item_key          Item key.
	 * @param string $old_value         Baseline value.
	 * @param string $new_value         Current value.
	 * @param string $risk_level        Risk level.
	 * @param string $risk_reason       Reason for the risk level.
	 * @param string $correlated_change Description of a correlated recorded change, or null.
	 * @return void
	 */
	public function record(
		string $category,
		string $surface,
		string $item_key,
		string $old_value,
		string $new_value,
		string $risk_level,
		string $risk_reason,
		string $correlated_change
	): void {
		global $wpdb;
		$table       = $wpdb->prefix . 'sam_drift_records';
		$fingerprint = $this->fingerprint( $category, $surface, $item_key );
		$now         = current_time( 'mysql', true );

		if ( ! in_array( $risk_level, self::RISK_LEVELS, true ) ) {
			$risk_level = 'unknown';
		}

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
		$existing_id = $wpdb->get_var(
			$wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
				"SELECT id FROM {$table} WHERE fingerprint = %s",
				$fingerprint
			)
		);

		if ( $existing_id ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
			$wpdb->update(
				$table,
				array(
					'new_value'         => $new_value,
					'risk_level'        => $risk_level,
					'risk_reason'       => $risk_reason,
					'correlated_change' => $correlated_change,
					'last_seen_at'      => $now,
				),
				array( 'id' => (int) $existing_id )
			);
			return;
		}

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
		$wpdb->insert(
			$table,
			array(
				'category'          => $category,
				'surface'           => $surface,
				'item_key'          => substr( $item_key, 0, 191 ),
				'old_value'         => $old_value,
				'new_value'         => $new_value,
				'risk_level'        => $risk_level,
				'risk_reason'       => $risk_reason,
				'correlated_change' => $correlated_change,
				'disposition'       => 'unexplained',
				'fingerprint'       => $fingerprint,
				'first_seen_at'     => $now,
				'last_seen_at'      => $now,
			)
		);
	}

	/**
	 * Count of drift rows first detected within the last $since_hours --
	 * backs the Customer-Centred Administration Experience's Recent
	 * Activity "security changes detected" metric (spec §9). Filters on
	 * first_seen_at, not last_seen_at: a row's first_seen_at is set once on
	 * insert and never touched again (see record()'s own docblock), so this
	 * counts newly-detected changes in the window, not still-open changes
	 * from any time that merely matched again recently.
	 *
	 * @param int $since_hours Window length in hours (minimum 1).
	 * @return int Number of drift rows first seen in the window.
	 */
	public function count_detected_since( int $since_hours ): int {
		global $wpdb;
		$table = $wpdb->prefix . 'sam_drift_records';
		$since = gmdate( 'Y-m-d H:i:s', time() - ( max( 1, $since_hours ) * HOUR_IN_SECONDS ) );

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
		return (int) $wpdb->get_var(
			$wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
				"SELECT COUNT(*) FROM {$table} WHERE first_seen_at >= %s",
				$since
			)
		);
	}

	/**
	 * Marks a still-open drift row resolved -- only Drift_Scanner calls this, when an item reverts to match the baseline.
	 *
	 * @param string $category Category.
	 * @param string $surface  Surface slug.
	 * @param string $item_key Item key.
	 * @return void
	 */
	public function resolve( string $category, string $surface, string $item_key ): void {
		global $wpdb;
		$table = $wpdb->prefix . 'sam_drift_records';

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
		$wpdb->update(
			$table,
			array( 'disposition' => 'resolved' ),
			array(
				'fingerprint' => $this->fingerprint( $category, $surface, $item_key ),
			)
		);
	}

	/**
	 * Sets an administrator's disposition on a drift record; a note is required.
	 *
	 * @param int    $id          Drift record id.
	 * @param string $disposition New disposition: expected or approved.
	 * @param int    $admin_id    Administrator user id.
	 * @param string $note        Reason note.
	 * @return bool True when the disposition was stored.
	 */
	public function disposition( int $id, string $disposition, int $admin_id, string $note ): bool {
		if ( ! in_array( $disposition, array( 'expected', 'approved' ), true ) ) {
			return false; // 'unexplained' is the default state, never re-set by an admin; 'resolved' is scanner-only.
		}
		if ( '' === trim( $note ) ) {
			return false;
		}

		global $wpdb;
		$table = $wpdb->prefix . 'sam_drift_records';

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
		$result = $wpdb->update(
			$table,
			array(
				'disposition'      => $disposition,
				'disposition_note' => sanitize_textarea_field( $note ),
				'disposition_by'   => $admin_id,
				'disposition_at'   => current_time( 'mysql', true ),
			),
			array( 'id' => $id ),
			array( '%s', '%s', '%d', '%s' ),
			array( '%d' )
		);
		return false !== $result;
	}

	/**
	 * Builds the fingerprint that identifies a drifting item.
	 *
	 * @param string $category Category.
	 * @param string $surface  Surface slug.
	 * @param string $item_key Item key.
	 * @return string SHA-256 hash.
	 */
	private function fingerprint( string $category, string $surface, string $item_key ): string {
		return hash( 'sha256', $category . '|' . $surface . '|' . $item_key );
	}
}
