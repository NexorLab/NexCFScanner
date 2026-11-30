# Installation and Development

[English](installation.md) | [فارسی](../fa/installation.md)

This guide explains how to install NexCFScanner and run the Web UI and Local Engine from a local checkout.

## Requirements

- Node.js 20 or newer
- npm 10 or newer
- Git

Check your versions:

```bash
node --version
npm --version
git --version
```

## 1. Clone the repository

```bash
git clone https://github.com/NexorLab/NexCFScanner.git
cd NexCFScanner
```

## 2. Install dependencies

```bash
npm ci
```

## 3. Build Local Engine dependencies

The Local Engine imports `scanner-core`, which depends on `shared` and `ip-ranges`. Build them first:

```bash
npm run build -w @nexcfscanner/shared
npm run build -w @nexcfscanner/ip-ranges
npm run build -w @nexcfscanner/scanner-core
```

Then build the Local Engine:

```bash
npm run build -w @nexcfscanner/local-engine
```

## 4. Start the Local Engine

In Terminal 1, from the repository root:

```bash
npm run dev -w @nexcfscanner/local-engine
```

The engine listens on `http://127.0.0.1:3210` by default. At startup it prints a randomly generated authentication token. Enter this token in the Web UI.

**Keep the token private.** A new token is generated each time the engine starts.

### Allowed browser origins

The default allowed development origins are:

```text
http://localhost:5173
http://127.0.0.1:5173
```

Configure them with `NEXCF_ALLOWED_ORIGINS` before starting the engine.

PowerShell:

```powershell
$env:NEXCF_ALLOWED_ORIGINS = "http://localhost:5173,http://127.0.0.1:5173"
npm.cmd run dev -w @nexcfscanner/local-engine
```

Bash:

```bash
export NEXCF_ALLOWED_ORIGINS="http://localhost:5173,http://127.0.0.1:5173"
npm run dev -w @nexcfscanner/local-engine
```

Only allow trusted origins. Do not expose the Local Engine to untrusted networks.

## 5. Start the Web UI

In Terminal 2, from the repository root:

```bash
npm run dev -w @nexcfscanner/web
```

Open the URL printed by Vite. The default development URL is `http://localhost:5173`.

In the UI:

1. Select **Local Engine**.
2. Enter the token printed in the Local Engine terminal.
3. Select **Connect**.
4. Choose **Manual IPs** or **CDN Provider**.
5. Configure SNI, ports, filters, concurrency and timeout.
6. Start the scan.

The browser does not make arbitrary direct TCP connections. Direct TCP and TLS probes are performed by the Local Engine.

## 6. Build the Web UI

```bash
npm run build -w @nexcfscanner/web
```

Vite writes production files to `apps/web/dist/`.

## 7. Run the compiled Local Engine

After building the dependencies in step 3:

```bash
npm run build -w @nexcfscanner/local-engine
npm run start -w @nexcfscanner/local-engine
```

## 8. Type-check and test

From the repository root:

```bash
npm run typecheck
npm test
```

The root scripts run the corresponding scripts in workspaces that define them.

## Windows PowerShell note

If PowerShell blocks the `npm` script due to its execution policy, use `npm.cmd`:

```powershell
npm.cmd ci
npm.cmd run build -w @nexcfscanner/shared
npm.cmd run dev -w @nexcfscanner/web
```

## Troubleshooting

### The Web UI cannot connect to the Local Engine

- Confirm that the Local Engine process is running.
- Confirm that the browser is using the expected local URL.
- Check that the browser origin is listed in `NEXCF_ALLOWED_ORIGINS`.
- Enter the token printed by the currently running engine; tokens do not persist across restarts.

### A workspace dependency cannot be resolved

Build packages in this order: `shared`, `ip-ranges`, `scanner-core`, then `local-engine`.

### A probe times out or fails

A failed probe does not necessarily mean the IP is invalid. The destination may filter traffic, the port may be unavailable, the route may be congested, or the timeout may be too short. Interpret TCP and TLS statuses separately.

## Security reminder

Only scan addresses and services you own or are authorized to test. Keep the Local Engine token private and do not expose the engine to public networks.
