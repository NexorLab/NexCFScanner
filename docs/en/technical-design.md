# NexCFScanner Technical Design

[English](technical-design.md) | [فارسی](../fa/technical-design.md)

## 1. Architecture

NexCFScanner uses a browser-based React interface and a local Node.js scanning engine. The browser handles configuration and presentation; the Local Engine performs direct TCP and TLS probes.

- `apps/web`: React, TypeScript and Vite UI.
- `apps/local-engine`: loopback HTTP API, token authentication, scan lifecycle and direct probes.
- `packages/scanner-core`: scan planning, candidate filtering and target generation.
- `packages/ip-ranges`: IP parsing, provider registry and CIDR sampling.
- `packages/shared`: common types and contracts.

## 2. Scan sources

### Manual IPs

The user supplies IPv4 and/or IPv6 addresses. The scan planner validates and normalizes addresses, removes duplicates, applies optional filters and creates IP/port targets.

### Provider sampling

The provider registry distinguishes network role from scan availability. Cloudflare is currently configured for automatic sampling from registered Edge-ingress ranges. Fastly's published public ranges are retained as reference data and are not enabled for automatic Edge scanning because they describe origin-egress use rather than a verified client-facing Edge target list.

Provider scan flow:

1. Sample addresses from registered provider CIDR pools for the selected family.
2. Apply Include CIDR filters, then Exclude CIDR filters and the optional IP regex through the scan planner.
3. Create targets for the remaining addresses and selected ports.
4. Return provider sampling and per-range distribution metadata with the scan plan.

The post-filter selected count can be lower than the requested sample count.

## 3. Filtering semantics

- Empty Include list: no inclusion restriction.
- Non-empty Include list: an IP must match at least one included CIDR.
- Exclude list: matching IPs are removed after the Include check.
- Optional IP regex: non-matching IPs are removed before CIDR Include/Exclude checks.
- Invalid and duplicate input IPs are tracked in scan-plan statistics.

For provider scans, sampling occurs before these scan-plan filters.

## 4. Probe and measurement semantics

The Local Engine performs direct TCP connection and TLS handshake probes.

- TCP connection timing and TLS handshake timing are separate measurements.
- TLS version and certificate authorization status are included when available.
- Probe status distinguishes success, TCP failure, TLS failure, timeout, invalid input, probe error and cancellation.
- TCP timing must not be described as ICMP ping latency.
- ICMP probing is not implemented in the current Local Engine.
- The current browser-only mode does not perform arbitrary-IP TCP probes.

## 5. Scan orchestration

The Local Engine uses a scan controller and bounded concurrency. It supports pause, resume and cancel actions. Results are exposed incrementally through cursor-based polling.

Current limits in `apps/local-engine/src/index.ts`:

| Limit | Value |
|---|---:|
| Request body | 1 MiB |
| Manual input IPs | 20,000 |
| Ports | 32 |
| CIDR ranges per filter | 256 |
| Targets per scan | 50,000 |
| Maximum concurrency | 100 |
| Default API concurrency | 20 |
| Active scans | 2 |
| Stored scans | 20 |
| Default timeout | 7,000 ms |

Scan records are held in memory; they do not survive an engine restart.

## 6. Local Engine API

The server binds to `127.0.0.1:3210` by default.

| Method | Route | Description |
|---|---|---|
| `GET` | `/health` | Health and version response |
| `POST` | `/scans` | Create a scan |
| `GET` | `/scans/:id` | Read snapshot, plan and cursor-based results |
| `POST` | `/scans/:id/pause` | Pause |
| `POST` | `/scans/:id/resume` | Resume |
| `POST` | `/scans/:id/cancel` | Cancel |

All routes are behind Bearer-token authentication in the current server implementation.

## 7. Security

- The server binds to loopback (`127.0.0.1`) by default.
- A cryptographically random 32-byte token is generated at startup.
- Requests use the `Authorization: Bearer <token>` header.
- Token comparison uses `timingSafeEqual` after a length check.
- The server validates Host and Origin information and supports a configurable origin allowlist through `NEXCF_ALLOWED_ORIGINS`.
- Request sizes, scan sizes, port counts, range counts and concurrency are bounded.
- The token must not be exposed in logs, screenshots, issue reports or commits.

## 8. Data and provider maintenance

Provider CIDRs are version-controlled data, not fetched on each scan. Each provider definition records source references, network role, scan availability and a verification date. Changes should be checked against the provider's official source and should preserve the distinction between Edge-ingress and origin-egress ranges.

## 9. Development and deployment

The repository is an npm workspace monorepo. The Web UI can be built with Vite. The Local Engine is a Node.js process intended to run on the user's computer. Build package dependencies in this order before building the engine: `shared`, `ip-ranges`, `scanner-core`, `local-engine`.

The root `npm run build` script currently builds the Web UI; it does not build every workspace package.

## 10. Current scope and non-goals

The current implementation focuses on local direct TCP/TLS probing and Cloudflare provider sampling. ICMP probing, automatic Fastly Edge scanning, persistent scan storage and browser-based arbitrary-IP TCP probing are not current capabilities.
