<?php
/**
 * Privileged CSP administration REST API.
 *
 * @package WP_SAM
 */

declare( strict_types=1 );

namespace WP_SAM\Rest;

use WP_SAM\CSP\Automation_Config;
use WP_SAM\CSP\Csp_Surfaces;
use WP_SAM\CSP\Policy_Version_Manager;
use WP_SAM\Modules\Audit_Log;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Registers and handles the privileged CSP administration REST routes.
 */
class Admin_Controller {

	/**
	 * Audit log used to record changes.
	 *
	 * @var Audit_Log
	 */
	private Audit_Log $audit;

	/**
	 * Policy version store.
	 *
	 * @var Policy_Version_Manager
	 */
	private Policy_Version_Manager $policy_versions;

	/**
	 * Automation settings store.
	 *
	 * @var Automation_Config
	 */
	private Automation_Config $automation_config;

	/**
	 * Constructor.
	 *
	 * @param Audit_Log                   $audit             Audit log used to record changes.
	 * @param Policy_Version_Manager|null $policy_versions   Policy version store; defaults to a new instance.
	 * @param Automation_Config|null      $automation_config Automation settings store; defaults to a new instance.
	 */
	public function __construct( Audit_Log $audit, ?Policy_Version_Manager $policy_versions = null, ?Automation_Config $automation_config = null ) {
		$this->audit             = $audit;
		$this->policy_versions   = $policy_versions ?? new Policy_Version_Manager();
		$this->automation_config = $automation_config ?? new Automation_Config();
	}

	/**
	 * Registers the admin REST routes under sam/v1/admin.
	 *
	 * @return void
	 */
	public function register_routes(): void {
		register_rest_route(
			'sam/v1',
			'/admin/policies',
			array(
				'methods'             => \WP_REST_Server::READABLE,
				'callback'            => array( $this, 'list_policies' ),
				'permission_callback' => array( $this, 'can_manage' ),
			)
		);

		register_rest_route(
			'sam/v1',
			'/admin/policies/(?P<surface>[a-z-]+)/history',
			array(
				'methods'             => \WP_REST_Server::READABLE,
				'callback'            => array( $this, 'list_policy_history' ),
				'permission_callback' => array( $this, 'can_manage' ),
			)
		);

		register_rest_route(
			'sam/v1',
			'/admin/policy-versions/(?P<id>\d+)',
			array(
				'methods'             => \WP_REST_Server::READABLE,
				'callback'            => array( $this, 'get_policy_version' ),
				'permission_callback' => array( $this, 'can_manage' ),
			)
		);

		register_rest_route(
			'sam/v1',
			'/admin/policy-versions/(?P<id>\d+)/diff',
			array(
				'methods'             => \WP_REST_Server::READABLE,
				'callback'            => array( $this, 'get_policy_diff' ),
				'permission_callback' => array( $this, 'can_manage' ),
			)
		);

		register_rest_route(
			'sam/v1',
			'/admin/decisions',
			array(
				'methods'             => \WP_REST_Server::READABLE,
				'callback'            => array( $this, 'search_decisions' ),
				'permission_callback' => array( $this, 'can_manage' ),
			)
		);

		register_rest_route(
			'sam/v1',
			'/admin/decisions/(?P<id>\d+)',
			array(
				'methods'             => \WP_REST_Server::READABLE,
				'callback'            => array( $this, 'get_decision' ),
				'permission_callback' => array( $this, 'can_manage' ),
			)
		);

		register_rest_route(
			'sam/v1',
			'/admin/reviews/pending',
			array(
				'methods'             => \WP_REST_Server::READABLE,
				'callback'            => array( $this, 'list_pending_reviews' ),
				'permission_callback' => array( $this, 'can_manage' ),
			)
		);

		register_rest_route(
			'sam/v1',
			'/admin/automation-config',
			array(
				array(
					'methods'             => \WP_REST_Server::READABLE,
					'callback'            => array( $this, 'get_automation_config' ),
					'permission_callback' => array( $this, 'can_manage' ),
				),
				array(
					'methods'             => \WP_REST_Server::EDITABLE,
					'callback'            => array( $this, 'update_automation_config' ),
					'permission_callback' => array( $this, 'can_manage' ),
				),
			)
		);
	}

	/**
	 * Permission callback: only users who can manage options may use these routes.
	 *
	 * @param \WP_REST_Request|null $_request Unused.
	 * @return bool True when the current user can manage options.
	 */
	public function can_manage( ?\WP_REST_Request $_request = null ): bool {
		return current_user_can( 'manage_options' );
	}

	/**
	 * Lists each surface with its mode and latest policy version.
	 *
	 * @param \WP_REST_Request|null $_request Unused.
	 * @return \WP_REST_Response A policies list with one row per surface.
	 */
	public function list_policies( ?\WP_REST_Request $_request = null ): \WP_REST_Response {
		global $wpdb;

		$profiles = $wpdb->get_results( "SELECT surface, mode FROM {$wpdb->prefix}csp_policy_profiles ORDER BY surface", ARRAY_A ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$rows     = array();
		foreach ( is_array( $profiles ) ? $profiles : array() as $profile ) {
			$surface = (string) $profile['surface'];
			if ( ! in_array( $surface, Csp_Surfaces::ALL, true ) ) {
				continue; // An older install's 'api' row -- not a CSP surface (see Csp_Surfaces).
			}
			$latest = $this->policy_versions->latest_version( $surface );
			$rows[] = array(
				'surface'                    => $surface,
				'mode'                       => (string) $profile['mode'],
				'policy_version'             => isset( $latest['version_number'] ) ? (int) $latest['version_number'] : 0,
				'last_material_change'       => (string) ( $latest['created_at'] ?? '' ),
				'automation_mode'            => $this->automation_config->for_surface( $surface )['mode'],
				'pending_decisions'          => $this->count_sources( $surface, "approval_state = 'pending'" ),
				'unresolved_high_risk_items' => $this->count_sources( $surface, "approval_state = 'pending' AND risk_level IN ('high','critical','unknown')" ),
				'effective_header'           => (string) ( $latest['effective_header'] ?? '' ),
			);
		}

		return new \WP_REST_Response( array( 'policies' => $rows ) );
	}

	/**
	 * Lists the recorded policy versions for one surface.
	 *
	 * @param \WP_REST_Request $request Request with the surface parameter.
	 * @return \WP_REST_Response Version history, or a 400 error for an unknown surface.
	 */
	public function list_policy_history( \WP_REST_Request $request ): \WP_REST_Response {
		global $wpdb;

		$surface = $this->normalise_surface( (string) $request['surface'] );
		if ( '' === $surface ) {
			return new \WP_REST_Response( array( 'code' => 'invalid_surface' ), 400 );
		}

		$table = $wpdb->prefix . 'sam_policy_versions';
		$rows  = $wpdb->get_results(
			$wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
				"SELECT id, surface, version_number, mode, effective_header, previous_version_id, trigger_type, trigger_id, software_version, created_at FROM {$table} WHERE surface = %s ORDER BY version_number DESC LIMIT 100",
				$surface
			),
			ARRAY_A
		);

		return new \WP_REST_Response( array( 'versions' => is_array( $rows ) ? $rows : array() ) );
	}

	/**
	 * Returns one policy version.
	 *
	 * @param \WP_REST_Request $request Request with the version id.
	 * @return \WP_REST_Response The version, or a 404 error.
	 */
	public function get_policy_version( \WP_REST_Request $request ): \WP_REST_Response {
		$version = $this->policy_versions->get_version( (int) $request['id'] );
		if ( null === $version ) {
			return new \WP_REST_Response( array( 'code' => 'not_found' ), 404 );
		}

		return new \WP_REST_Response( array( 'version' => $version ) );
	}

	/**
	 * Returns a policy version together with its diff from the version before it.
	 *
	 * @param \WP_REST_Request $request Request with the version id.
	 * @return \WP_REST_Response The version and the diff, or a 404 error.
	 */
	public function get_policy_diff( \WP_REST_Request $request ): \WP_REST_Response {
		$current = $this->policy_versions->get_version( (int) $request['id'] );
		if ( null === $current ) {
			return new \WP_REST_Response( array( 'code' => 'not_found' ), 404 );
		}

		$previous = ! empty( $current['previous_version_id'] ) ? $this->policy_versions->get_version( (int) $current['previous_version_id'] ) : null;
		return new \WP_REST_Response(
			array(
				'version' => $current,
				'diff'    => $this->policy_versions->diff_versions( $previous, $current ),
			)
		);
	}

	/**
	 * Searches policy change decisions by surface, directive, state, actor type and risk level.
	 *
	 * @param \WP_REST_Request $request Request carrying the filters.
	 * @return \WP_REST_Response Matching decisions.
	 */
	public function search_decisions( \WP_REST_Request $request ): \WP_REST_Response {
		global $wpdb;

		$table = $wpdb->prefix . 'sam_policy_change_decisions';
		$where = array( '1=1' );
		$args  = array();

		foreach ( array( 'surface', 'directive', 'state', 'actor_type', 'risk_level' ) as $field ) {
			$value = sanitize_text_field( (string) ( $request[ $field ] ?? '' ) );
			if ( '' !== $value ) {
				$where[] = "{$field} = %s";
				$args[]  = $value;
			}
		}

		$host = sanitize_text_field( (string) ( $request['source_host'] ?? '' ) );
		if ( '' !== $host ) {
			$where[] = 'source_host LIKE %s';
			$args[]  = '%' . $wpdb->esc_like( $host ) . '%';
		}

		$sql = "SELECT id, change_type, source_inventory_id, surface, directive, source_host, source_uri, decision_fingerprint, action, state, risk_level, risk_reason, reason, user_id, actor_type, actor_id, previous_policy_version_id, policy_version_id, decision_engine_version, reverted_decision_id, software_version, suppression_active, created_at FROM {$table} WHERE " . implode( ' AND ', $where ) . ' ORDER BY created_at DESC LIMIT 100';
		if ( ! empty( $args ) ) {
			$sql = $wpdb->prepare( $sql, ...$args ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		}

		$rows = $wpdb->get_results( $sql, ARRAY_A ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery,WordPress.DB.PreparedSQL.NotPrepared,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		return new \WP_REST_Response( array( 'decisions' => is_array( $rows ) ? $rows : array() ) );
	}

	/**
	 * Returns one policy change decision.
	 *
	 * @param \WP_REST_Request $request Request with the decision id.
	 * @return \WP_REST_Response The decision, or a 404 error.
	 */
	public function get_decision( \WP_REST_Request $request ): \WP_REST_Response {
		global $wpdb;

		$table    = $wpdb->prefix . 'sam_policy_change_decisions';
		$decision = $wpdb->get_row(
			$wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
				"SELECT * FROM {$table} WHERE id = %d LIMIT 1",
				(int) $request['id']
			),
			ARRAY_A
		);

		if ( ! is_array( $decision ) ) {
			return new \WP_REST_Response( array( 'code' => 'not_found' ), 404 );
		}

		$rule_table = $wpdb->prefix . 'sam_decision_rule_evaluations';
		$rules      = $wpdb->get_results(
			$wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
				"SELECT * FROM {$rule_table} WHERE decision_id = %d ORDER BY id ASC",
				(int) $decision['id']
			),
			ARRAY_A
		);

		return new \WP_REST_Response(
			array(
				'decision'         => $decision,
				'rule_evaluations' => is_array( $rules ) ? $rules : array(),
			)
		);
	}

	/**
	 * Lists sources awaiting an approval decision, most severe first.
	 *
	 * @param \WP_REST_Request|null $_request Unused.
	 * @return \WP_REST_Response Pending sources.
	 */
	public function list_pending_reviews( ?\WP_REST_Request $_request = null ): \WP_REST_Response {
		global $wpdb;

		$table = $wpdb->prefix . 'csp_source_inventory';
		$rows  = $wpdb->get_results( "SELECT * FROM {$table} WHERE approval_state = 'pending' AND surface IN (" . Csp_Surfaces::sql_list() . ") ORDER BY FIELD(risk_level, 'critical', 'high', 'unknown', 'medium', 'low'), last_seen_at DESC LIMIT 100", ARRAY_A ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQL.NotPrepared -- Csp_Surfaces::sql_list() is a hard-coded constant list, not input.

		return new \WP_REST_Response( array( 'pending' => is_array( $rows ) ? $rows : array() ) );
	}

	/**
	 * Returns the CSP automation configuration.
	 *
	 * @param \WP_REST_Request|null $_request Unused.
	 * @return \WP_REST_Response The configuration.
	 */
	public function get_automation_config( ?\WP_REST_Request $_request = null ): \WP_REST_Response {
		return new \WP_REST_Response( array( 'automation_config' => $this->automation_config->all() ) );
	}

	/**
	 * Replaces the CSP automation configuration from a JSON body and logs the change.
	 *
	 * @param \WP_REST_Request $request Request whose body holds the configuration.
	 * @return \WP_REST_Response The stored configuration, or a 400 error for invalid JSON.
	 */
	public function update_automation_config( \WP_REST_Request $request ): \WP_REST_Response {
		$payload = json_decode( $request->get_body(), true );
		if ( ! is_array( $payload ) ) {
			return new \WP_REST_Response( array( 'code' => 'invalid_json' ), 400 );
		}

		$config = $this->automation_config->update_all( $payload['automation_config'] ?? $payload );
		$this->audit->log( 'automation_config', 'updated', 'Administrator updated CSP automation configuration.', 'info' );

		return new \WP_REST_Response( array( 'automation_config' => $config ) );
	}

	/**
	 * Counts the sources of a surface that match a fixed SQL condition.
	 *
	 * @param string $surface   Surface slug.
	 * @param string $condition Trusted SQL fragment supplied by this class, never user input.
	 * @return int Number of matching sources.
	 */
	private function count_sources( string $surface, string $condition ): int {
		global $wpdb;

		$table = $wpdb->prefix . 'csp_source_inventory';
		return (int) $wpdb->get_var(
			$wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
				"SELECT COUNT(*) FROM {$table} WHERE surface = %s AND {$condition}",
				$surface
			)
		);
	}

	/**
	 * Normalises a surface name against the known surfaces.
	 *
	 * @param string $surface Raw surface value.
	 * @return string The lowercase surface slug, or an empty string when unknown.
	 */
	private function normalise_surface( string $surface ): string {
		$surface = strtolower( trim( sanitize_text_field( $surface ) ) );
		return in_array( $surface, Automation_Config::SURFACES, true ) ? $surface : '';
	}
}
