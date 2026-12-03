# Changelog

All notable public changes are recorded here.

## 0.1.1 - 2026-12-03

Reliability and security repair release candidate.

- Corrected resource-wait state publication and added rate-limited dispatcher exception logging.
- Added fail-closed restart reconciliation, persisted expected-worker evidence, and identity-safe post-restart force ejection.
- Split owner-control loading from normal metadata validation and streaming artifact verification.
- Added execution preflight identities for artifacts and runtime markers while executing Python worker code from the exact verified bytes.
- Fixed cancellation, expiration, payload cleanup, approval-slot release, and bounded client retry backoff.
- Added journaled cross-file client configuration transactions with rollback and startup recovery.
- Restricted SDK endpoints to explicit loopback HTTP addresses, hardened private paths to the process SID and `SYSTEM`, bounded HTTP concurrency, and added finite socket timeouts.
- Removed hard-coded local runtime identity remnants and private project-name denylist literals.
- Moved `RELEASE_MANIFEST.json` out of normal development commits into a tag-bound release artifact generator.
- Expanded failure-path coverage for recovery, cancellation, resource waits, transactions, token separation, worker timeout, output overflow, malformed requests, and malformed worker results.

Known limitations: Windows is the qualified platform; model declarations are operator-managed; version 0.1.1 remains alpha software and is published without a support SLA.

## 0.1.0 - 2026-12-02

Initial alpha source release.

- Durable SQLite FIFO admission with stable request IDs and per-client limits.
- One lifecycle holder for scarce local AI capacity.
- Loopback-only public and owner APIs with separate credentials.
- Manual or automatic owner approval.
- Windows Job Object worker containment and verified tree-empty release.
- Generic local model declarations with exact file identities and resource envelopes.
- Empty default model and client catalog; no bundled credentials, weights, or machine authority.
- Python SDK, command-line interface, example echo worker, documentation, CI, and tests for Python 3.11 through 3.13.
- Private atomic writes hardened before replacement; symlink and reparse-point worker paths rejected.
- Public adapter surface restricted to operator-registered Python workers.

Known limitations: Windows is the qualified platform; model declarations are operator-managed; version 0.1.0 is alpha software and is published without a support SLA.
