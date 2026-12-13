<?php
/**
 * Registry of available request detectors.
 *
 * The register_defaults() method (called once from Plugin::register_detectors())
 * registers the deterministic detector families free and available in every
 * build: the original ten from Phase 3C (technology mismatch, command/SQL/
 * protocol injection, sensitive directories/files, setup/install probes,
 * script/web-shell probes, version-control artefacts, vulnerability probes)
 * plus HTML injection, added in Phase 4B (.roadmap/phase4_plan.md,
 * .roadmap/phase3_early_plan.md §11.4). These are core, local, free
 * functionality -- see Automation_Mode_Registry's own docblock for the same
 * reasoning applied to automation modes; only *advanced* detector packs are
 * a possible future paid tier, not this baseline set.
 *
 * Detector_Engine iterates whatever is registered here; on a registry with
 * nothing registered (a build that skips register_defaults(), or before it
 * runs), it does nothing: Request_Observer's hooks still fire, still build
 * a request context, but write zero rows to Event_Store.
 *
 * Extensions (see includes/extensions/, physically absent from the
 * WordPress.org-channel build -- see .github/workflows/wporg-deploy.yml and
 * release-package.yml) hook into the wp_sam_register_detectors action
 * (fired from Plugin::register_detectors(), after register_defaults()) to
 * add their own detector without this class, or anything else in core,
 * knowing they exist. This is the same extension-point pattern
 * Automation_Mode_Registry already uses.
 *
 * @package WP_SAM
 */

declare( strict_types=1 );

namespace WP_SAM\Intelligence;

use WP_SAM\Intelligence\Detectors\Command_Injection_Detector;
use WP_SAM\Intelligence\Detectors\Html_Injection_Detector;
use WP_SAM\Intelligence\Detectors\Legacy_Endpoint_Detector;
use WP_SAM\Intelligence\Detectors\Php_Probe_Detector;
use WP_SAM\Intelligence\Detectors\Protocol_Injection_Detector;
use WP_SAM\Intelligence\Detectors\Script_Webshell_Probe_Detector;
use WP_SAM\Intelligence\Detectors\Sensitive_Directory_Probing_Detector;
use WP_SAM\Intelligence\Detectors\Sensitive_File_Probing_Detector;
use WP_SAM\Intelligence\Detectors\Setup_Install_Probe_Detector;
use WP_SAM\Intelligence\Detectors\Sql_Injection_Detector;
use WP_SAM\Intelligence\Detectors\Technology_Mismatch_Detector;
use WP_SAM\Intelligence\Detectors\Version_Control_Artefact_Detector;
use WP_SAM\Intelligence\Detectors\Vulnerability_Probe_Detector;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Holds the request detectors that Detector_Engine runs, keyed by detector ID.
 */
final class Detector_Registry {

	/**
	 * Registered detectors, keyed by detector ID.
	 *
	 * @var array<string, Detector>
	 */
	private static array $detectors = array();

	/**
	 * Whether register_defaults() has already run.
	 *
	 * @var bool
	 */
	private static bool $defaults_registered = false;

	/**
	 * Registers a detector under its id.
	 *
	 * @param Detector $detector Detector to register.
	 * @return void
	 */
	public static function register( Detector $detector ): void {
		self::$detectors[ $detector->id() ] = $detector;
	}

	/**
	 * Registers the core detector families. Idempotent -- safe to call more
	 * than once (e.g. once per test).
	 */
	public static function register_defaults(): void {
		if ( self::$defaults_registered ) {
			return;
		}
		self::$defaults_registered = true;

		self::register( new Technology_Mismatch_Detector() );
		self::register( new Command_Injection_Detector() );
		self::register( new Sql_Injection_Detector() );
		self::register( new Sensitive_Directory_Probing_Detector() );
		self::register( new Sensitive_File_Probing_Detector() );
		self::register( new Setup_Install_Probe_Detector() );
		self::register( new Script_Webshell_Probe_Detector() );
		self::register( new Protocol_Injection_Detector() );
		self::register( new Version_Control_Artefact_Detector() );
		self::register( new Vulnerability_Probe_Detector() );
		self::register( new Html_Injection_Detector() );
		self::register( new Php_Probe_Detector() );
		self::register( new Legacy_Endpoint_Detector() );
	}

	/**
	 * Checks whether a detector id is registered.
	 *
	 * @param string $id Detector id.
	 * @return bool True when registered.
	 */
	public static function is_registered( string $id ): bool {
		return isset( self::$detectors[ $id ] );
	}

	/**
	 * Checks whether a detector is registered and currently available.
	 *
	 * @param string $id Detector id.
	 * @return bool True when available.
	 */
	public static function is_available( string $id ): bool {
		return isset( self::$detectors[ $id ] ) && self::$detectors[ $id ]->is_available();
	}

	/**
	 * Returns a registered detector.
	 *
	 * @param string $id Detector id.
	 * @return Detector|null The detector, or null when not registered.
	 */
	public static function get( string $id ): ?Detector {
		return self::$detectors[ $id ] ?? null;
	}

	/**
	 * Returns the IDs of every registered detector.
	 *
	 * @return array<string> Every registered detector ID.
	 */
	public static function keys(): array {
		return array_keys( self::$detectors );
	}

	/**
	 * Returns every registered detector.
	 *
	 * @return array<Detector> Every registered detector, for Detector_Engine to iterate.
	 */
	public static function all(): array {
		return array_values( self::$detectors );
	}

	/** Test-only: clears all registered state so each test starts from a clean registry. */
	public static function reset(): void {
		self::$detectors           = array();
		self::$defaults_registered = false;
	}
}
