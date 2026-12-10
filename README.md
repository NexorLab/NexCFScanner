# NexCFScanner

[![GitHub Stars](https://img.shields.io/github/stars/NexorLab/NexCFScanner?style=flat&logo=github)](https://github.com/NexorLab/NexCFScanner/stargazers)
[![CI](https://github.com/NexorLab/NexCFScanner/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/NexorLab/NexCFScanner/actions/workflows/ci.yml)
[![MIT License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
![Node.js](https://img.shields.io/badge/Node.js-%3E%3D20-339933?logo=node.js&logoColor=white)
![npm](https://img.shields.io/badge/npm-%3E%3D10-CB3837?logo=npm&logoColor=white)
![TypeScript](https://img.shields.io/badge/TypeScript-5.9-3178C6?logo=typescript&logoColor=white)
![React](https://img.shields.io/badge/React-19-61DAFB?logo=react&logoColor=black)
![Vite](https://img.shields.io/badge/Vite-7-646CFF?logo=vite&logoColor=white)

[English](README.md) | [فارسی](README.fa.md)

**A free, open-source CDN IP scanner for measuring TCP connection and TLS handshake performance.**

NexCFScanner combines a browser-based React interface with a local Node.js engine. The browser provides configuration and live results; the Local Engine performs direct TCP and TLS probes from the user's computer.

> **Project status:** Early development (`0.2.0`). APIs and features may change.

## Screenshots

<p align="center">
  <img src="docs/assets/screenshots/nexcfscanner-overview-en.png" alt="NexCFScanner main interface" width="960">
</p>

<p align="center">
  <img src="docs/assets/screenshots/nexcfscanner-scan-results-en.png" alt="NexCFScanner scan results with country flags" width="960">
</p>

## Features

- Manual IPv4 and IPv6 address input.
- Automatic sampling from the registered Cloudflare IPv4 and IPv6 CIDR ranges.
- Provider registry with network-role and automatic-scan availability metadata.
- CIDR Include and Exclude filters and an optional IP regular-expression filter.
- Multiple ports per scan, custom ports, bounded concurrency and configurable timeouts.
- Separate TCP connection and TLS handshake measurements.
- Pause, resume and cancel controls, with incremental result polling.
- CSV and TXT result export from the Web UI.
- Persian and English interface.

## Measurement semantics

- TCP connection time is not ICMP ping latency.
- TLS handshake time is measured separately from TCP connection time.
- A successful TCP connection does not guarantee a successful TLS handshake.
- The current browser-only mode does not perform arbitrary-IP TCP probes. Use the Local Engine for direct measurements.
- ICMP probing is not currently implemented.

## Providers

| Provider | Registered network role | Automatic scanning |
|---|---|---|
| Cloudflare | Shared anycast proxy Edge ingress | Enabled |
| Fastly | Published origin-egress/reference ranges | Disabled |

Cloudflare's registered IPv4 and IPv6 ranges are stored in the repository; they are not fetched from Cloudflare for every scan. The registry records `2026-11-30` as the verification date. Review the official sources before updating them: [IPv4](https://www.cloudflare.com/ips-v4), [IPv6](https://www.cloudflare.com/ips-v6), [Cloudflare IP address documentation](https://developers.cloudflare.com/fundamentals/concepts/cloudflare-ip-addresses/).

Fastly's published public IP list is retained as reference data. It is not treated as a verified client-facing Edge target list, so automatic Fastly Edge sampling is disabled. See the [Fastly public IP list documentation](https://www.fastly.com/documentation/reference/api/utils/public-ip-list/).

### Provider sampling order

1. Select the provider and IP family.
2. Sample addresses from the provider's registered CIDR pools.
3. Apply Include, Exclude and optional Regex filters to the sampled addresses.
4. Combine the remaining IPs with the selected ports to create probe targets.

The final selected IP count may be lower than the requested sample count.

## Architecture

```text
Browser (React UI)
       | HTTP + Bearer token
       v
Local Engine (127.0.0.1:3210)
       |
       +---- scanner-core ---- ip-ranges
       |          |
       |          +----------- shared
       |
       +---- direct TCP/TLS probes
```

| Path | Responsibility |
|---|---|
| `apps/web` | React, TypeScript and Vite user interface |
| `apps/local-engine` | Local HTTP API, authentication, scan lifecycle and direct network probes |
| `packages/scanner-core` | Scan planning, filtering and target generation |
| `packages/ip-ranges` | IP parsing, provider definitions and CIDR sampling |
| `packages/shared` | Shared types and contracts |

See the [technical design](docs/en/technical-design.md).

## Requirements

- Node.js 20 or newer
- npm 10 or newer
- Git

## Installation and development

Follow the [English installation guide](docs/en/installation.md) or the [Persian installation guide](docs/fa/installation.md).

Quick start from the repository root:

```bash
git clone https://github.com/NexorLab/NexCFScanner.git
cd NexCFScanner
npm ci
npm run build -w @nexcfscanner/shared
npm run build -w @nexcfscanner/ip-ranges
npm run build -w @nexcfscanner/scanner-core
npm run build -w @nexcfscanner/local-engine
```

Run the Local Engine in one terminal:

```bash
npm run dev -w @nexcfscanner/local-engine
```

Run the Web UI in another terminal:

```bash
npm run dev -w @nexcfscanner/web
```

Open the Vite URL printed in the Web UI terminal (normally `http://localhost:5173`). Enter the authentication token printed by the Local Engine. **Keep this token private.** On Windows PowerShell, use `npm.cmd` if the `npm` script is blocked by the execution policy.

## Local Engine API

The engine listens on `127.0.0.1:3210` by default. All API routes, including `/health`, require Bearer-token authentication.

| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/health` | Engine health and version |
| `POST` | `/scans` | Create a manual or provider scan |
| `GET` | `/scans/:id?after=:cursor` | Read scan state and incremental results |
| `POST` | `/scans/:id/pause` | Pause a scan |
| `POST` | `/scans/:id/resume` | Resume a paused scan |
| `POST` | `/scans/:id/cancel` | Cancel a scan |

Scan state is stored in memory and is cleared when the engine process restarts.

## Current Local Engine limits

| Limit | Value |
|---|---:|
| Request body | 1 MiB |
| Manual input IPs | 20,000 |
| Ports per scan | 32 |
| CIDR ranges per filter | 256 |
| Probe targets per scan | 50,000 |
| Maximum concurrency | 100 |
| Default API concurrency | 20 |
| Active scans | 2 |
| Stored scans | 20 |
| Default API timeout | 7,000 ms |

The Web UI's initial form values may differ from API defaults. The Local Engine validates submitted values independently.

## Security and responsible use

- The Local Engine binds to `127.0.0.1` by default.
- A random authentication token is generated at startup; API requests use Bearer authentication.
- Token comparison uses Node.js `timingSafeEqual`.
- The engine validates request origin and host information.
- Allowed browser origins are configurable with `NEXCF_ALLOWED_ORIGINS`.
- Never publish, share or commit your Local Engine token.
- Only scan IP addresses and services you own or are explicitly authorized to test.
- CDN Edge addresses may be shared anycast addresses. Use reasonable concurrency and timeouts.

Default allowed origins:

```text
http://localhost:5173
http://127.0.0.1:5173
```

## Development commands

```bash
npm run typecheck
npm test
npm run build
npm run build -w @nexcfscanner/local-engine
```

The root `build` script builds the Web UI. Build Local Engine package dependencies in the order shown in the installation guide before building or running the engine.

## License

NexCFScanner is released under the [MIT License](LICENSE).
