# Security model

LocalAIArbiter assumes that the Windows account running it controls the local installation directory. It does not protect against an administrator who can read process memory or replace files after changing filesystem permissions.

The public and owner APIs bind to `127.0.0.1` only. SDK endpoints must be explicit loopback HTTP IP addresses with an explicit port; redirects, hostnames, credentials in URLs, queries, fragments, and non-loopback addresses are rejected before a bearer token is sent. Client and owner bearer tokens are distinct and are rejected on the other API. The installation, config, state, credential, transaction, secret, and exported credential paths are restricted to the current process SID and `SYSTEM` during creation. The owner token is never returned by the CLI.

Worker declarations are local trust decisions. The coordinator verifies the exact worker and artifact bytes before execution. Heavy artifacts may use a preflight file-identity snapshot, while the small Python worker script is hashed and compiled from the same open-handle bytes instead of being reopened by path. A registered worker still executes code; review it as carefully as any locally installed program. Registration does not sandbox Python language capabilities.

Windows Job Objects provide process-tree containment, hard job-memory limits, kill-on-close behavior, and exact force-eject targeting. They do not impose a filesystem or network sandbox. Use a dedicated Windows account, application-specific directories, and operating-system network controls when stronger isolation is required.

The queue database stores request identity, state, bounded reason codes, and release evidence. It does not store payloads, results, bearer tokens, owner tokens, prompts, raw command lines, or unrestricted stderr. The service intentionally loses volatile payloads and result cache entries on restart rather than persisting application data without an explicit product policy.

Each listener applies a finite accepted-socket timeout and a bounded request-thread semaphore. Excess local concurrency receives `503 server_busy`; these controls reduce local denial-of-service risk but do not turn the service into an internet endpoint. Do not expose either port through port forwarding, a reverse proxy, firewall rules, containers, or remote-desktop automation. The authentication and threat model are for one managed host, not an internet service.
