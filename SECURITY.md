# Security policy

Do not disclose a suspected vulnerability in a public issue or pull request. Use GitHub private vulnerability reporting at `https://github.com/bicarbonated/local-ai-arbiter/security/advisories/new`.

Do not include credentials, private paths, model data, prompts, application output, or unrelated machine information. Provide the affected tagged version, a minimal reproduction, the security impact, and any proposed mitigation.

Security-sensitive areas include authentication separation, request identity, queue ownership, worker containment, process-tree release proof, path and file-identity validation, bounded I/O, and local secret-file permissions.

Only the latest tagged source release is considered for security review. No response deadline, fix deadline, continued maintenance, or backport commitment is offered.
