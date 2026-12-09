<?php
/**
 * This plugin's first active request-blocking capability (Phase 3E,
 * .roadmap/phase3_early_plan.md §13 Traffic Protection Controls). Every
 * prior pillar only ever adds response headers; this one can reject a
 * request outright.
 *
 * Default-safety (§30) is structural, not a setting an installer can miss:
 *
 * - Every surface seeds in Traffic_Policy_Store's 'observe' mode
 *   (Activator::seed_default_traffic_policies()). decide() always computes
 *   what WOULD happen (`would_block`), but only ever actually blocks
 *   (`action`) when an administrator has explicitly switched that specific
 *   surface to 'enforce'.
 * - A request from an already-authenticated administrator
 *   (is_user_logged_in() && manage_options) is never blocked by automatic
 *   detection -- this plugin must never be the reason a site owner is
 *   locked out of their own site. An explicit admin-entered IP block rule
 *   still applies even to a privileged session; only automatic
 *   rate-limit/brute-force escalation is exempted. Such a request is not
 *   counted towards its address's rate limit either, and never records a
 *   violation (Request_Observer applies the same rule to detector matches).
 * - Escalation through Traffic_Block_Store's progressive stages is
 *   automatic only up to 'extended_block'; 'persistent_block' requires an
 *   explicit administrator action (Traffic_Block_Store::set_persistent()).
 *
 * decide() is pure decision logic (DB reads/writes, no request
 * termination) so it's fully unit-testable; enforce() is the actual `init`
 * hook target, which acts on decide()'s verdict. The blocking response
 * itself is behind an injectable callable (like Identity_Resolver's DNS
 * lookups) so tests never need to trigger a real wp_die()/exit().
 *
 * Network_Rule_Store (Phase 4A extension, user-requested: the "traffic
 * control filtering" half of Geo-IP/ASN/Tor awareness Phase 4A itself
 * shipped as evidence-only) is checked the same way Ip_Rule_Store is -- a
 * deliberate admin decision, applies regardless of observe/enforce mode,
 * even to a privileged session. Unlike Ip_Rule_Store, resolving what it
 * needs to check against (ASN, Geo-IP country) is NOT free: Network_
 * Intelligence_Resolver's own docblock notes its cost is only ever paid
 * rarely (cached) once some other detector has already flagged a request.
 * Calling it unconditionally here, on every single request regardless of
 * whether any admin has ever configured a network rule, would silently
 * reintroduce exactly the per-request network-lookup cost that laziness
 * was designed to avoid. So this only resolves network intelligence at all
 * when Network_Rule_Store::has_any() says at least one rule exists --
 * zero added cost on the (default) site with none configured, and the
 * lookup cost becomes an explicit trade-off only once an administrator has
 * actually opted in by adding a rule. Tor exit-node filtering needed none
 * of this: it shipped as its own detector (Tor_Exit_Detector) instead,
 * since Tor_Exit_List_Store's membership check is a local, indexed lookup,
 * not a network call, and is therefore cheap enough to run unconditionally
 * like any other detector.
 *
 * @package WP_SAM
 */

declare( strict_types=1 );

namespace WP_SAM\Intelligence;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Decides whether to allow, throttle or block each request, and enforces that decision on surfaces set to enforce.
 */
final class Traffic_Guard {

	/**
	 * Per-surface traffic policies.
	 *
	 * @var Traffic_Policy_Store
	 */
	private Traffic_Policy_Store $policies;

	/**
	 * Administrator-entered IP allow and block rules.
	 *
	 * @var Ip_Rule_Store
	 */
	private Ip_Rule_Store $ip_rules;

	/**
	 * Automatic blocks and their escalation stages.
	 *
	 * @var Traffic_Block_Store
	 */
	private Traffic_Block_Store $blocks;

	/**
	 * Per-address request counters.
	 *
	 * @var Rate_Limiter
	 */
	private Rate_Limiter $rate_limiter;

	/**
	 * Administrator-entered ASN and country block rules.
	 *
	 * @var Network_Rule_Store
	 */
	private Network_Rule_Store $network_rules;

	/**
	 * Resolves an address's ASN and country, only when a network rule exists.
	 *
	 * @var Network_Intelligence_Resolver
	 */
	private Network_Intelligence_Resolver $network_intelligence;

	/**
	 * Counts requests blocked by network rules.
	 *
	 * @var Network_Rule_Hit_Store
	 */
	private Network_Rule_Hit_Store $rule_hits;

	/**
	 * Real is_user_logged_in()+manage_options check by default; injectable for tests.
	 *
	 * @var callable(string):bool
	 */
	private $is_privileged_user;

	/**
	 * Real 403+wp_die() by default; injectable so tests never actually terminate.
	 *
	 * @var callable(string,?int):void
	 */
	private $respond_blocked;

	/**
	 * Real usleep() by default; injectable so tests never actually sleep.
	 *
	 * @var callable(int):void
	 */
	private $throttle_delay;

	/**
	 * Constructor.
	 *
	 * @param Traffic_Policy_Store          $policies             Traffic policy store.
	 * @param Ip_Rule_Store                 $ip_rules             IP rule store.
	 * @param Traffic_Block_Store           $blocks               Block store.
	 * @param Rate_Limiter                  $rate_limiter         Rate limiter.
	 * @param Network_Rule_Store            $network_rules        Network rule store.
	 * @param Network_Intelligence_Resolver $network_intelligence Network intelligence resolver.
	 * @param callable|null                 $is_privileged_user   Callback that says whether the current user is privileged, defaults to a capability check.
	 * @param callable|null                 $respond_blocked      Callback that sends the blocked response, defaults to a 403 page.
	 * @param callable|null                 $throttle_delay       Callback that delays a throttled request, defaults to sleeping.
	 * @param Network_Rule_Hit_Store|null   $rule_hits            Where network-rule blocks are counted.
	 */
	public function __construct(
		Traffic_Policy_Store $policies,
		Ip_Rule_Store $ip_rules,
		Traffic_Block_Store $blocks,
		Rate_Limiter $rate_limiter,
		Network_Rule_Store $network_rules,
		Network_Intelligence_Resolver $network_intelligence,
		?callable $is_privileged_user = null,
		?callable $respond_blocked = null,
		?callable $throttle_delay = null,
		?Network_Rule_Hit_Store $rule_hits = null
	) {
		$this->policies             = $policies;
		$this->ip_rules             = $ip_rules;
		$this->blocks               = $blocks;
		$this->rate_limiter         = $rate_limiter;
		$this->network_rules        = $network_rules;
		$this->network_intelligence = $network_intelligence;
		$this->rule_hits            = $rule_hits ?? new Network_Rule_Hit_Store();
		$this->is_privileged_user   = $is_privileged_user ?? static function (): bool {
			return is_user_logged_in() && current_user_can( 'manage_options' );
		};
		$this->respond_blocked      = $respond_blocked ?? array( $this, 'real_respond_blocked' );
		$this->throttle_delay       = $throttle_delay ?? static function ( int $microseconds ): void {
			usleep( $microseconds ); // phpcs:ignore WordPress.WP.AlternativeFunctions.usleep_usleep -- deliberate progressive-response throttle, not a busy-wait.
		};
	}

	/**
	 * Registers the request check and the failed login hook.
	 *
	 * @return void
	 */
	public function register(): void {
		add_action( 'init', array( $this, 'enforce' ), 1 );
		add_action( 'wp_login_failed', array( $this, 'on_login_failed' ) );
	}

	/**
	 * Applies the traffic policy to the current request and blocks or throttles it when a rule matches.
	 *
	 * @return void
	 */
	public function enforce(): void {
		if ( Surface_Classifier::is_conflict_probe_request() ) {
			return;
		}

		$surface    = Surface_Classifier::detect();
		$ip         = Ip_Resolver::resolve();
		$privileged = ( $this->is_privileged_user )();

		$verdict = $this->decide( $ip, $surface, $privileged );

		if ( 'throttle' === $verdict['action'] ) {
			( $this->throttle_delay )( 1500000 ); // 1.5s -- see class docblock; slows automated abuse without fully blocking.
			return;
		}

		if ( 'block' === $verdict['action'] ) {
			if ( isset( $verdict['rule'] ) ) {
				$this->rule_hits->record( $verdict['rule'], $ip, $surface, Surface_Classifier::request_path() );
			}
			( $this->respond_blocked )( $verdict['reason'], $verdict['retry_after_seconds'] );
		}
	}

	/**
	 * The wp_login_failed action fires after WordPress has already evaluated the
	 * submitted credentials for THIS request -- it can never block the
	 * request that tripped the counter, only ones after it. Uses its own
	 * Rate_Limiter key ('login_failed', distinct from the general 'login'
	 * surface counter) so page-load volume and credential-guessing volume
	 * are never conflated.
	 *
	 * @param string $username Username that failed to log in (unused).
	 * @return void
	 */
	public function on_login_failed( string $username ): void {
		unset( $username );

		$ip = Ip_Resolver::resolve();
		if ( '' === $ip ) {
			return;
		}

		$policy              = $this->policies->get( 'login' ) ?? array();
		$max_failed_attempts = (int) ( $policy['login_max_failed_attempts'] ?? 10 );
		$lockout_seconds     = (int) ( $policy['login_lockout_seconds'] ?? 900 );

		$count = $this->rate_limiter->hit( $ip, 'login_failed', $lockout_seconds );
		if ( $count > max( 1, $max_failed_attempts ) ) {
			$this->blocks->record_violation( $ip, 'login', 'login_brute_force' );
		}
	}

	/**
	 * Decides what should happen to a request, without terminating it.
	 *
	 * @param string $ip                 Client IP address.
	 * @param string $surface            Request surface.
	 * @param bool   $is_privileged_user Whether the request comes from a logged-in administrator.
	 * @return array{action:string, would_block:bool, reason:string, stage:string, retry_after_seconds:?int}
	 */
	public function decide( string $ip, string $surface, bool $is_privileged_user ): array {
		$allow = array(
			'action'              => 'allow',
			'would_block'         => false,
			'reason'              => '',
			'stage'               => 'observe',
			'retry_after_seconds' => null,
		);

		if ( '' === $ip ) {
			return $allow;
		}

		// An explicit admin-entered allow rule always wins, even for a
		// currently-escalated automatic block -- a deliberate decision
		// overrides automatic detection (§9's "recognition is not
		// authorisation" reasoning, mirrored here).
		$rule = $this->ip_rules->match( $ip, $surface );
		if ( null !== $rule && 'allow' === $rule['list_type'] ) {
			return $allow;
		}
		if ( null !== $rule && 'block' === $rule['list_type'] ) {
			return array(
				'action'              => 'block',
				'would_block'         => true,
				'reason'              => 'ip_rule_block',
				'stage'               => 'persistent_block',
				'retry_after_seconds' => null,
			);
		}

		// A loopback or private-network source (Cidr_Matcher::is_local())
		// is the server calling itself -- wp-cron's own loopback requests,
		// Site Health's "Loopback request" check, often arriving through an
		// internal address rather than 127.0.0.1 -- or a sibling container,
		// load balancer or health check inside the same hosting network,
		// never a remote attacker (see Identity_Resolver's
		// own docblock for the same recognition applied to identity/
		// classification; both classes share one CIDR definition so they
		// can never disagree on it). Automatic rate-limit escalation must
		// never block it: doing so risks self-inflicted breakage of
		// wp-cron/Site Health, which both depend on a working loopback
		// request, for no security benefit -- there is no remote source to
		// defend against here. Checked after the explicit Ip_Rule_Store
		// lookup above, not before: an administrator can still explicitly
		// deny a loopback source (e.g. a host where a reverse proxy
		// terminates every visitor's connection via loopback, making this
		// recognition wrong for that specific site) and that deliberate
		// decision still wins, exactly as Identity_Resolver's docblock
		// promises elsewhere. This also makes any already-existing
		// automatic block record for a loopback address inert going
		// forward, without needing a data migration.
		//
		// This exemption trusts Ip_Resolver::resolve() the same way every
		// other caller in this method already does -- see that class's own
		// docblock for why it deliberately reads only REMOTE_ADDR. On a
		// topology where the web server itself sees every visitor's
		// connection arrive from a loopback address (e.g. a reverse proxy
		// or load balancer that fronts PHP-FPM over localhost without
		// forwarding the real client address into REMOTE_ADDR), that
		// existing, pre-existing trust decision -- not anything new here --
		// would already make every request look like the server calling
		// itself; this exemption then means such a deployment gets no
		// automatic traffic protection at all. That is a deployment-
		// topology caveat inherent to Ip_Resolver's trust model, not
		// something this exemption introduces or can detect from here.
		// The same applies to a public address the administrator has listed
		// as this site's own (Own_Address_Store), such as a container that
		// reaches the site through its host's public IP.
		if ( Own_Address_Store::includes( $ip ) ) {
			return $allow;
		}

		// Network (ASN/country) rules -- see class docblock for why this
		// only resolves ASN/Geo-IP at all when at least one rule exists.
		if ( $this->network_rules->has_any() ) {
			$network      = $this->network_intelligence->resolve( $ip );
			$network_rule = $this->network_rules->match( $network['asn'] ?? null, $network['country'] ?? null, $surface );
			if ( null !== $network_rule ) {
				return array(
					'action'              => 'block',
					'would_block'         => true,
					'reason'              => 'network_rule_block',
					'stage'               => 'persistent_block',
					'retry_after_seconds' => null,
					'rule'                => $network_rule,
				);
			}
		}

		$is_enforcing = $this->policies->is_enforcing( $surface );

		// Computed directly from $existing (one query) rather than also
		// calling Traffic_Block_Store::is_blocked() (a second, redundant
		// query for the same fingerprint) -- must stay logically identical
		// to that method's own is-blocked rule.
		$existing          = $this->blocks->get( $ip, $surface );
		$stage             = null !== $existing ? (string) $existing['stage'] : 'observe';
		$currently_blocked = null !== $existing && (
			! empty( $existing['is_persistent'] )
			|| ( ! empty( $existing['blocked_until'] ) && (string) $existing['blocked_until'] > current_time( 'mysql', true ) )
		);

		if ( $currently_blocked ) {
			// A privileged (already-authenticated admin) session is never
			// blocked by automatic escalation -- see class docblock. An
			// explicit IP rule (handled above) still applies regardless.
			if ( $is_privileged_user ) {
				return $allow;
			}

			$retry_after = null;
			if ( ! empty( $existing['blocked_until'] ) ) {
				$retry_after = max( 1, strtotime( (string) $existing['blocked_until'] ) - time() );
			}

			return array(
				'action'              => $is_enforcing ? 'block' : 'allow',
				'would_block'         => true,
				'reason'              => (string) ( $existing['reason'] ?? 'rate_limit' ),
				'stage'               => $stage,
				'retry_after_seconds' => $retry_after,
			);
		}

		// Checked before the rate limiter, not after it. The counter is per
		// address, so an administrator's own page loads used to count
		// towards it, and the next request from that address without an
		// admin session -- a colleague in the same office, or the
		// administrator after logging out -- was the one that "exceeded" the
		// limit, climbed the ladder and could be blocked at the login page.
		if ( $is_privileged_user ) {
			return $allow;
		}

		$policy = $this->policies->get( $surface );
		if ( null === $policy ) {
			return $allow;
		}

		$exceeded = $this->rate_limiter->exceeded(
			$ip,
			$surface,
			(int) $policy['rate_limit_max_requests'],
			(int) $policy['rate_limit_window_seconds']
		);

		if ( ! $exceeded ) {
			return $allow;
		}

		$updated           = $this->blocks->record_violation( $ip, $surface, 'rate_limit' );
		$new_stage         = (string) ( $updated['stage'] ?? 'warn' );
		$is_blocking_stage = in_array( $new_stage, array( 'temporary_block', 'extended_block', 'persistent_block' ), true );
		$is_throttle_stage = 'throttle' === $new_stage;

		$retry_after = null;
		if ( ! empty( $updated['blocked_until'] ) ) {
			$retry_after = max( 1, strtotime( (string) $updated['blocked_until'] ) - time() );
		}

		if ( $is_blocking_stage ) {
			return array(
				'action'              => $is_enforcing ? 'block' : 'allow',
				'would_block'         => true,
				'reason'              => 'rate_limit',
				'stage'               => $new_stage,
				'retry_after_seconds' => $retry_after,
			);
		}

		if ( $is_throttle_stage ) {
			return array(
				'action'              => $is_enforcing ? 'throttle' : 'allow',
				'would_block'         => false,
				'reason'              => 'rate_limit',
				'stage'               => $new_stage,
				'retry_after_seconds' => null,
			);
		}

		// 'warn' stage: logged (record_violation() already wrote the row), never visitor-facing.
		return array(
			'action'              => 'allow',
			'would_block'         => false,
			'reason'              => 'rate_limit',
			'stage'               => $new_stage,
			'retry_after_seconds' => null,
		);
	}

	/**
	 * Sends a 403 response, with Retry-After when known, and stops the request.
	 *
	 * @param string   $reason              Reason for the block, unused.
	 * @param int|null $retry_after_seconds Seconds until the visitor may retry, or null.
	 * @return void
	 */
	private function real_respond_blocked( string $reason, ?int $retry_after_seconds ): void {
		unset( $reason );

		if ( ! headers_sent() ) {
			status_header( 403 );
			if ( null !== $retry_after_seconds ) {
				header( 'Retry-After: ' . max( 1, $retry_after_seconds ) );
			}
		}

		wp_die(
			esc_html__( 'This request has been temporarily blocked due to unusual traffic from your network. Please try again later.', 'vcns-security-automation-manager' ),
			esc_html__( 'Request Blocked', 'vcns-security-automation-manager' ),
			array( 'response' => 403 )
		);
	}
}
