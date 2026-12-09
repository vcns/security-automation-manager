<?php
/**
 * Registry of available Recommendations Engine rules (Phase 4F, .roadmap/
 * phase3_early_plan.md §22).
 *
 * The register_defaults() method (called lazily, once, from Recommendation_Engine::
 * get_recommendations() -- this feature is admin-view-only, so there is no
 * reason to hook it into the per-request `init` bootstrap the way Detector_
 * Registry is) registers this build's own free rule catalogue, filled in
 * incrementally across rule batches (see .roadmap/phase4_plan.md's Phase 4F
 * entry for what's shipped and what's still to come).
 *
 * Mirrors Detector_Registry's own shape for the same reason: extensions
 * (see includes/extensions/, physically absent from the WordPress.org-
 * channel build) can add their own rule via the wp_sam_register_recommendation_rules
 * action without this class, or anything else in core, knowing they exist.
 *
 * @package WP_SAM
 */

declare( strict_types=1 );

namespace WP_SAM\Intelligence;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Holds the registered Recommendations Engine rules, keyed by rule ID.
 */
final class Recommendation_Registry {

	/**
	 * Registered rules, keyed by rule ID.
	 *
	 * @var array<string, Recommendation_Rule>
	 */
	private static array $rules = array();

	/**
	 * Whether register_defaults() has already run.
	 *
	 * @var bool
	 */
	private static bool $defaults_registered = false;

	/**
	 * Registers a recommendation rule under its id.
	 *
	 * @param Recommendation_Rule $rule Rule to register.
	 * @return void
	 */
	public static function register( Recommendation_Rule $rule ): void {
		self::$rules[ $rule->id() ] = $rule;
	}

	/**
	 * Registers the core rule catalogue. Idempotent -- safe to call more
	 * than once (e.g. once per test).
	 */
	public static function register_defaults(): void {
		if ( self::$defaults_registered ) {
			return;
		}
		self::$defaults_registered = true;

		// Rule batch 1: no new store methods needed -- each reuses evidence
		// already exposed by an existing store.
		self::register( new Recommendation_Rule_Certificate_Renewal() );
		self::register( new Recommendation_Rule_Unexplained_Drift() );
		self::register( new Recommendation_Rule_Exception_Expiring() );

		// Rule batch 2: CSP enforce-readiness -- the one new read method it
		// needed (Violation_Reporter::count_since()) is now in place.
		self::register( new Recommendation_Rule_Csp_Enforce_Ready() );

		// Rule batch 3: the same enforce-readiness check for report-only-
		// capable pillars (COOP/COEP) -- Pillar_Violation_Store::count_since()
		// is now in place.
		self::register( new Recommendation_Rule_Pillar_Enforce_Ready() );

		// Rule batch 4 (final planned batch for Phase 4F): a disabled
		// detector with real recent match history -- Event_Store::
		// occurrences_since() is now in place.
		self::register( new Recommendation_Rule_Detector_Disabled_But_Firing() );

		// A pinned third-party file whose content no longer matches its
		// approved SRI hash (Security\Pinned_Dependency_Checker).
		self::register( new Recommendation_Rule_Dependency_Hash_Drift() );

		// Site Kit by Google loading tags from www.googletagmanager.com
		// rather than through its Google tag gateway for advertisers.
		self::register( new Recommendation_Rule_Google_Tag_Gateway() );

		do_action( 'wp_sam_register_recommendation_rules' );
	}

	/**
	 * Returns every registered rule.
	 *
	 * @return array<Recommendation_Rule> every registered rule, for Recommendation_Engine to evaluate.
	 */
	public static function all(): array {
		return array_values( self::$rules );
	}

	/** Test-only: clears all registered state so each test starts from a clean registry. */
	public static function reset(): void {
		self::$rules               = array();
		self::$defaults_registered = false;
	}
}
