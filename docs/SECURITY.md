# Security model

LocalAIArbiter assumes that the Windows account running it controls the local installation directory. It does not protect against an administrator who can read process memory or replace files after changing filesystem permissions.

The public and owner APIs bind to `127.0.0.1` only. Client and owner bearer tokens are distinct. The server secret file and exported client credential files are restricted to the current account during creation. The owner token is never returned by the CLI.

Worker declarations are local trust decisions. The coordinator verifies the exact worker and artifact bytes before execution, but a registered worker still executes code. Review it as carefully as any locally installed program. Registration does not sandbox Python language capabilities.

Windows Job Objects provide process-tree containment, hard job-memory limits, kill-on-close behavior, and exact force-eject targeting. They do not impose a filesystem or network sandbox. Use a dedicated Windows account, application-specific directories, and operating-system network controls when stronger isolation is required.

The queue database stores request identity, state, bounded reason codes, and release evidence. It does not store payloads, results, bearer tokens, owner tokens, prompts, raw command lines, or unrestricted stderr. The service intentionally loses volatile payloads and result cache entries on restart rather than persisting application data without an explicit product policy.

Do not expose either port through port forwarding, a reverse proxy, firewall rules, containers, or remote-desktop automation. The authentication and threat model are for one managed host, not an internet service.
