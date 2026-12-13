# Testing and Quality

## Objective

This document defines the expected validation baseline for development, review, and release.

## Quality gates

Every meaningful change should be validated at four levels where applicable:

- syntax correctness
- static analysis and coding standards
- behaviour verification in WordPress
- security-focused regression checks

## Local validation baseline

Before opening a pull request, maintainers should aim to validate:

- PHP syntax for changed files
- plugin activation on a clean WordPress install
- admin page load without fatal errors or warnings
- relevant REST endpoint behaviour
- any changed scan, policy, or entitlement paths

## Recommended CI pipeline

The repository should enforce these checks on pull requests:

Current baseline:

- PHP syntax lint via `composer run lint:php`
- PHPCS via `composer run lint:phpcs`, against `WordPress-Extra` (WordPress-Core plus the escaping, nonce, sanitisation and prepared-SQL sniffs) and `WordPressVIPMinimum` (WordPress VIP's security and performance sniffs). VIP rules that only describe VIP hosting are excluded in `phpcs.xml.dist`, each with its reason; and `WordPress-Docs` (every file, class, function and property documented, with tags matching the code)
- PHPUnit via `composer run test:no-coverage`
- release ZIP smoke build for development pull requests
- source branch policy allowing `chore/*`, `docs/*`, `feature/*`, `fix/*`, `hotfix/*`, and `release/*` branches into `development` (two-stage flow; `codex/*` is not allowed); `development`, `release/*`, and `hotfix/*` into `main`

### Fast checks

- PHP syntax lint
- PHPCS with WordPress standards
- PHPStan at a stable level for the codebase
- secret scanning
- dependency or advisory scanning where Composer dependencies exist

### Integration checks

- boot WordPress in a disposable environment
- activate the plugin
- verify all custom tables are created (including `sam_audit_log`, `sam_policy_change_decisions`, `sam_policy_versions`, and `sam_decision_rule_evaluations`)
- verify admin pages load
- verify REST routes register and respond with expected status codes

### Security checks

- CodeQL for PHP
- Semgrep or equivalent SAST rules for PHP and WordPress anti-patterns
- ZAP baseline or similar DAST against a disposable test site

## Manual test matrix

### Activation and upgrade

- activate plugin on a clean site; confirm all custom tables exist (`csp_policy_profiles`, `csp_source_inventory`, `csp_hash_inventory`, `csp_violation_reports`, `sam_scan_logs`, `sam_entitlements`, `sam_processed_events`, `sam_audit_log`, `sam_policy_change_decisions`, `sam_policy_versions`, `sam_decision_rule_evaluations`)
- confirm default options are seeded including `wp_sam_violation_retention_days` (should be `90`)
- confirm `wp_sam_automation_config` is seeded to `automatic_high_approval` ("Automatic (high approvals only)") for every surface -- schema v18 changed the seeded default away from `manual`; an *upgrade* never changes an existing selection, including an explicit prior Manual choice
- simulate DB upgrade path: set `wp_sam_db_version` to a lower version, reload; confirm `maybe_upgrade_db()` fires and new schema is applied without data loss
- deactivate and confirm cron event is removed
- uninstall and confirm tables and options are removed

### CSP runtime

- verify nonce appears on expected script tags
- verify CSP header exists for frontend, admin, login, and API surfaces as configured
- verify report-only mode does not break page rendering
- verify enforce mode is blocked when no approvals exist
- verify conflict detection warns when `.htaccess`, server configuration, or another security-header plugin is already emitting `Content-Security-Policy`, `Content-Security-Policy-Report-Only`, or `X-Content-Security-Policy`

**CSP reporting transport:**

- load the frontend and run `curl -I <site_url>`; by default, the emitted CSP string must contain `report-uri <report_endpoint_url>` and must not contain `report-to csp-endpoint`
- leave the reporting server URL setting blank and confirm the emitted `report-uri` uses the current WordPress REST endpoint
- set a public HTTPS reporting server URL override and confirm `report-uri` uses the override
- set Reporting transport to `Direct report-uri plus Reporting API`; confirm `Reporting-Endpoints`, `Report-To`, `report-uri`, and `report-to csp-endpoint` all use the configured endpoint

**Policy correctness:**

- verify `report-sample` keyword appears in the default `script-src`, `script-src-elem`, `style-src`, and `style-src-elem` directives
- verify `upgrade-insecure-requests` appears as a standalone token (no source list) in frontend, admin, and login surfaces; confirm it does not appear in the api surface
- verify `child-src 'none'` appears in the emitted policy (Safari worker-src fallback)
- verify approved sources and active hashes appear in the emitted header
- insert a forbidden directive (`navigate-to 'self'`) directly into a profile's `overrides` JSON; reload and confirm: (a) `navigate-to` does not appear in the emitted CSP header; (b) a `warning`-severity event with event type `forbidden_directive_stripped` is present in `sam_audit_log`
- enable `strict_dynamic` on a licensed profile; verify `'strict-dynamic'` is present in `script-src` and that approved host sources are absent from `script-src` (hosts are silently ignored by browsers when `strict-dynamic` is present - CSP3 §8.2)

**Sandbox:**

- set `sandbox` to `null` in a profile; verify `sandbox` is absent from the emitted header
- set profile mode to `report-only`; even if `sandbox` is non-null, verify it is absent from the emitted `Content-Security-Policy-Report-Only` header

**Trusted Types:**

- with `require-trusted-types-for` set to `[]`, verify both Trusted Types directives are absent from the emitted header
- enable Trusted Types on a licensed profile in enforce mode; verify the directives are emitted as `Content-Security-Policy-Report-Only` regardless of surface mode (Trusted Types defaults to report-only - Chromium-strong, not yet cross-browser)

**wp-admin surface:**

- set admin surface profile mode to `enforce`; load an admin page; confirm a one-per-session info notice is displayed referencing WordPress core Trac #59446; confirm the notice does not reappear on subsequent admin page loads in the same session (transient key: `wp_sam_admin59446_warned_{user_id}`)

### Discovery and inventory

- run manual scan
- verify discovered sources are classified into expected directives
- verify high-risk directives such as `script-src`, `style-src`, `connect-src`, `form-action`, `frame-src`, and `worker-src` are flagged as high-risk proposals
- verify same-origin assets are excluded
- verify approval and deny actions persist correctly
- reject a pending proposal and confirm a suppressing row is appended to `sam_policy_change_decisions`
- attempt approve, reject, revert, and undo actions without a reason; confirm each request is rejected and no source inventory or decision-ledger row is written
- rescan the same source and confirm it is not reintroduced while the latest decision for its fingerprint is suppressing
- approve the source again and confirm the latest decision clears suppression
- undo a rejected source decision and confirm the source returns to pending, the prior decision is referenced where available, and suppression is cleared by a new append-only row
- revert an approved source and confirm it moves to denied, is removed from emitted CSP, and suppresses future automatic proposals
- approve or revert a source and confirm a `sam_policy_versions` row is appended for the affected surface
- confirm decision rows include `decision_engine_version`, deterministic result JSON, evidence snapshot JSON, actor metadata, and policy version references where applicable
- confirm `sam_decision_rule_evaluations` rows are appended for the decision

### Policy audit and admin REST

- load **Security Automation Manager -> CSP -> Policy Audit** and confirm the current-policy summary table renders without warnings (the pending review queue and decision ledger live on the adjacent For Review / Policy Changes tabs, not here)
- `GET /wp-json/sam/v1/admin/policies` as an unauthorised user must fail
- `GET /wp-json/sam/v1/admin/policies` as an administrator must return surface summaries
- `GET /wp-json/sam/v1/admin/reviews/pending` must list pending source proposals
- `GET /wp-json/sam/v1/admin/decisions` must support filters such as `surface`, `directive`, `state`, and `risk_level`
- `GET /wp-json/sam/v1/admin/policy-versions/{id}/diff` must return added/removed directives, added/removed values, and mode-change status

### Violation reporting

**Format normalization:**

- submit a legacy `application/csp-report` payload with hyphenated field names (`document-uri`, `blocked-uri`, `script-sample`); verify row is created with all fields mapped correctly, including `sample` populated from `script-sample`
- submit a Reporting API `application/reports+json` payload with camelCase field names (`documentURL`, `blockedURL`, `sample`); verify row is created with all fields mapped correctly

**Content-Type rejection:**

- `POST` to `/wp-json/sam/v1/report` with `Content-Type: text/plain`; response must be HTTP 400 with no row inserted
- `POST` with `Content-Type: application/xml`; response must be HTTP 400 with no row inserted
- `POST` with `Content-Type: application/json` (legacy browser fallback); response must be accepted (HTTP 200)

**Cross-origin document-uri:**

- submit a report with `document-uri` set to a different domain (e.g. `https://attacker.example/`); confirm no row is inserted in `csp_violation_reports` and no error is returned to the caller (silent discard)

**Sample field capture:**

- submit a report with `script-sample: "alert(1)"` (legacy) or `sample: "alert(1)"` (Reporting API); confirm `csp_violation_reports.sample` is populated with the truncated value

**Deduplication and rate limiting:**

- submit the same report twice (same surface, blocked-uri, violated-directive); confirm the second submission increments `occurrence_count` rather than inserting a second row
- verify per-surface transient rate limiting rejects excess reports after 500 in one hour

### Violation retention purge

- insert test rows into `csp_violation_reports` with `reported_at` set to a date older than 90 days
- trigger the daily cron scan (or call `Scheduler::run_daily_scan()` directly in a test)
- confirm the old rows are deleted and a `violations_purged` info event is present in `sam_audit_log`
- set `wp_sam_violation_retention_days` to `0`; trigger a scan; confirm no rows are deleted

### Audit log

- perform a policy change, a scan run, and a forbidden-directive injection; confirm `sam_audit_log` has corresponding rows with correct `component`, `event`, `severity`, and `user_id` values
- confirm no `UPDATE` or `DELETE` is ever issued against `sam_audit_log` (grep test: no `$wpdb->update` or `$wpdb->delete` call references `sam_audit_log` in any source file)
- confirm `sam_policy_change_decisions` is append-only and receives rows for approve, reject, and revert actions
- confirm `sam_policy_versions` is append-oriented and receives new rows instead of rewriting older policy snapshots

### Premium flow

- refresh remote config successfully
- create Stripe Checkout Session in test mode
- complete a successful test payment
- verify entitlement is granted only after webhook delivery
- resend the same webhook and confirm idempotency (`sam_processed_events.stripe_event_id` UNIQUE constraint)
- simulate async failure and confirm no entitlement is granted

## Release validation checklist

Before tagging a release:

- update version in `security-automation-manager.php`
- update `WP_SAM_DB_VERSION` constant if schema changed; update version table in `docs/database-schema.md`
- update `readme.txt` stable tag if needed
- update `CHANGELOG.md`
- confirm the plugin header `Version`, `WP_SAM_VERSION`, `readme.txt` stable tag, and changelog release heading match
- confirm the release workflow builds both the WordPress.org-safe ZIP and GitHub-channel ZIP from the same tag
- confirm the GitHub-channel update manifest version, package URL, and SHA-256 checksum match the GitHub-channel ZIP
- review public docs for accuracy
- run full CI pipeline on the release branch
- perform one clean-install smoke test from the packaged artifact
- confirm no development-only files are shipped unintentionally

## Test data hygiene

- do not commit real API keys, webhook secrets, or signing keys
- use Stripe test keys in development only
- do not store customer-identifying data in fixture payloads if avoidable

## Defect triage priorities

Highest severity:

- privilege escalation
- unauthenticated state changes
- broken webhook verification
- CSP header corruption that can break admin recovery
- entitlement grant without verified payment
- `Reporting-Endpoints` header missing when `report-to` is in the CSP (silent violation reporting failure)
- cross-origin violation reports accepted without origin validation (report spoofing)

High severity:

- enforce/report-only mode logic errors
- broken discovery classification
- persistent data loss on upgrade or uninstall
- invalid remote config acceptance
- forbidden directives (`plugin-types`, `block-all-mixed-content`, `navigate-to`, `prefetch-src`) appearing in emitted headers
- `sam_audit_log` receiving an `UPDATE` or `DELETE` (immutability violation)

Medium severity:

- admin UI defects without security impact
- false-positive violation ingestion
- noisy but non-breaking scans
- violation table unbounded growth when purge cron is misconfigured

## Definition of done

A change is ready to merge when:

- the behaviour is implemented
- affected docs are updated (including `docs/database-schema.md` version table for any schema change)
- relevant validation has been run
- known risks are explicit in the PR
- no unsupported shortcuts were introduced around security-critical flows
