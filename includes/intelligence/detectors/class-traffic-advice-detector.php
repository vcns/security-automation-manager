<?php
/**
 * Recognises when a source fetches this site's traffic advice, the same
 * observation-only visit signal as the other well-known-file detectors.
 * The requests normally come from a private prefetch proxy, such as
 * Chrome's, checking whether it may prefetch pages here, so they are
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
 * Records fetches of this site's /.well-known/traffic-advice file.
 */
final class Traffic_Advice_Detector extends Pattern_Detector {

	/**
	 * Returns the stable id of the traffic advice detector.
	 *
	 * @return string Detector id.
	 */
	public function id(): string {
		return 'traffic-advice-visit';
	}

	/**
	 * Returns the family the traffic advice detector belongs to.
	 *
	 * @return string Family label.
	 */
	public function family(): string {
		return 'traffic-advice-visit';
	}

	/**
	 * Returns the plain-language description of the traffic advice detector shown in the Detectors tab.
	 *
	 * @return string Translated description.
	 */
	public function description(): string {
		return __( 'Notes when a prefetch proxy fetches your traffic advice -- recorded for correlation only.', 'vcns-security-automation-manager' );
	}

	/**
	 * Returns the surfaces the traffic advice detector runs on.
	 *
	 * @return array Surface slugs, or an empty array for every surface.
	 */
	public function applicable_surfaces(): array {
		return array();
	}

	/**
	 * Returns the request path that the traffic advice rule is matched against.
	 *
	 * @param array $context Request context built by Request_Observer.
	 * @return string Text to match.
	 */
	protected function subject( array $context ): string {
		return (string) ( $context['path'] ?? '' );
	}

	/**
	 * Returns the traffic advice detection rules.
	 *
	 * @return array Rules, each with an id, pattern, severity and description.
	 */
	protected function rules(): array {
		return array(
			array(
				'id'          => 'TRAFFICADVICE-001',
				'pattern'     => '#^/\.well-known/traffic-advice$#i',
				'severity'    => 'low',
				'confidence'  => 0.95,
				'description' => 'Source fetched the traffic advice -- normally a private prefetch proxy, such as Chrome\'s, checking whether it may prefetch pages here; recorded for correlation only.',
			),
		);
	}
}
