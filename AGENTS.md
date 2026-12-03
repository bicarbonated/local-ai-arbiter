# Agent instructions

Read `README.md`, `docs/ARCHITECTURE.md`, `docs/CONFIGURATION.md`, and `docs/SECURITY.md` before changing code.

Preserve these invariants: loopback-only HTTP binding; distinct owner and client credentials; one durable FIFO queue; one lifecycle holder; stable request IDs; no automatic resubmission; no release without verified process-tree emptiness; no model downloads; no credentials, payloads, results, raw command lines, or arbitrary stderr in persistent diagnostics.

The public repository contains no machine-specific model catalog. Tests use temporary directories and the example worker. Do not add local absolute paths, internal evidence, private handovers, runtime databases, generated credentials, model weights, or consumer-project code.

Run all tests and build the source distribution and wheel before declaring completion. Do not publish, tag, or change repository settings without explicit authority.

Local agent work may use the ignored `.workstreams/` directory for plans, ledgers, and evidence. It is never product content and must remain untracked and excluded from all packages and releases.
