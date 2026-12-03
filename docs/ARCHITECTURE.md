# Architecture

LocalAIArbiter has four boundaries: local installation state, the public client API, the owner API, and the contained worker process tree.

The installation state contains a human-editable runtime configuration, a private secret file, client credential files, and a persistent SQLite queue. Models and clients are absent until an operator registers them. The source repository is not installation state.

The public API accepts authenticated requests on loopback through a bounded request-thread pool with finite socket reads. It validates the client's exact model and operation scope, fingerprints the logical request, and enqueues it. The queue persists identities and state transitions but never stores request payloads or model results. Payloads and results are bounded volatile memory. Therefore a restart preserves request history but can make an unexecuted payload or cached result unavailable; it never silently reruns work.

The dispatcher observes the FIFO head. It verifies the declared resource profile against fresh host telemetry. Manual mode moves the head into a request-bound approval state. Automatic mode skips only that pause. The lifecycle slot and request transition are committed before a worker starts.

A worker starts under a Windows Job Object with a hard memory limit and kill-on-close policy. Its Python bootstrap runs in isolated mode, validates exact worker and artifact identities, executes the registered `run` function, and returns one bounded JSON object. The coordinator records a terminal state only after worker cleanup proves the process tree empty. Ambiguous cleanup retains the lifecycle slot as `blocked_recovery`.

The owner API is a separate loopback listener with a separate bearer token. It can inspect state, approve or deny the exact pending ticket, and request force ejection of the exact active Job Object. Consumer credentials cannot call owner routes.
