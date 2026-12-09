<?php
/**
 * Recognises when a source fetches this domain's MTA-STS policy, the
 * same observation-only visit signal as Security_Txt_Detector and the
 * other well-known-file detectors. The requests come from mail servers
 * checking how to deliver to this domain, and only reach this site when
 * mta-sts.<domain> points here (see Mta_Sts_Policy), so they are
 * recorded for correlation, never treated as evidence of anything.
 *
 * @package WP_SAM
 */

declare( strict_types=1 );

namespace WP_SAM\Intelligence\Detectors;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Records requests for this domain's MTA-STS policy, for correlation only.
 */
final class Mta_Sts_Txt_Detector extends Pattern_Detector {

	/**
	 * Returns the stable id of the MTA-STS policy detector.
	 *
	 * @return string Detector id.
	 */
	public function id(): string {
		return 'mta-sts-txt-visit';
	}

	/**
	 * Returns the family the MTA-STS policy detector belongs to.
	 *
	 * @return string Family label.
	 */
	public function family(): string {
		return 'mta-sts-txt-visit';
	}

	/**
	 * Returns the plain-language description of the MTA-STS policy detector shown in the Detectors tab.
	 *
	 * @return string Translated description.
	 */
	public function description(): string {
		return __( 'Notes when a mail server fetches your MTA-STS policy -- recorded for correlation only.', 'vcns-security-automation-manager' );
	}

	/**
	 * Returns the surfaces the MTA-STS policy detector runs on.
	 *
	 * @return array Surface slugs, or an empty array for every surface.
	 */
	public function applicable_surfaces(): array {
		return array();
	}

	/**
	 * Returns the request data (path) that the MTA-STS policy rule is matched against.
	 *
	 * @param array $context Request context built by Request_Observer.
	 * @return string Text to match.
	 */
	protected function subject( array $context ): string {
		return (string) ( $context['path'] ?? '' );
	}

	/**
	 * Returns the MTA-STS policy detection rules.
	 *
	 * @return array Rules, each with an id, pattern, severity and description.
	 */
	protected function rules(): array {
		return array(
			array(
				'id'          => 'MTASTS-001',
				'pattern'     => '#^/\.well-known/mta-sts\.txt$#i',
				'severity'    => 'low',
				'confidence'  => 0.95,
				'description' => 'Source fetched the MTA-STS policy -- normally a mail server checking how to deliver to this domain; recorded for correlation only.',
			),
		);
	}
}
