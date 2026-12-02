# Protocol

The request protocol is `client-queue/1`. Public requests must send `X-AI-Protocol: client-queue/1`, `X-AI-Client`, and a bearer token. Owner requests use the separate owner listener, `X-AI-Owner-Control: local-owner`, and the owner bearer token.

The public listener exposes `GET /health`, `GET /readyz`, authenticated catalog routes, `POST /v2/requests`, request lookup by ID, ticket status, observational wait, and explicit cancellation.

A submit body contains exactly `request_id`, `model_id`, `operation`, `payload`, and `admission_mode`. The admission mode is always `queue`. The request ID is scoped to the authenticated client. Identical logical work under the same request ID returns the existing ticket; changed work conflicts.

`wait` is observational. A client timeout neither cancels the ticket nor creates a replacement request. After transport uncertainty, call lookup by the original request ID. Cancellation is an explicit DELETE operation.

Terminal states are `completed`, `failed`, `denied`, `cancelled`, `ejected`, `expired`, and `interrupted`. `blocked_recovery` is deliberately nonterminal because process-tree release has not been proved.

The owner listener exposes health, readiness, aggregate status, exact-ticket approval, denial, and force ejection. It is not a general remote administration API and never binds outside loopback.
