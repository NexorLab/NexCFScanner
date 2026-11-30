# NexCFScanner - Technical Design

## 1. Architecture

The project uses a shared scanning core with separate network adapters.

- scanner-core: scan orchestration, scheduling, concurrency, timeouts and result management.
- ip-ranges: Cloudflare IP range retrieval, validation and filtering.
- shared: common types and contracts.
- Web Adapter: browser-compatible network probes.
- Local Engine: direct TCP, TLS and optional ICMP probes.

## 2. Scan Modes

### Web Scan
- Runs in the browser.
- Must respect browser security, CORS, TLS and networking restrictions.
- Must not claim ICMP ping when only HTTP request timing is measured.

### Local Engine
- Runs on the user's computer.
- Supports direct TCP connection tests.
- Supports TLS handshake measurements.
- ICMP support may be implemented where the operating system permits it.

## 3. Port Selection

- Default port: 443.
- Multiple ports can be selected simultaneously.
- Suggested ports: 443, 80, 2053, 2083, 2087, 2096, 8443.
- Users can add custom ports from 1 to 65535.
- Duplicate ports must be rejected.
- Users can remove selected ports or clear the selection.
- Each IP and port combination produces an independent result.

## 4. Live Results

- Results must appear while scanning is in progress.
- Successful results must be visually highlighted in green.
- Failed and timed-out probes must have distinct statuses.
- Display measured latency and the tested port.
- Each successful IP result must have an individual Copy IP action.
- Copying an IP must not pause, cancel or restart the scan.
- Results must update without refreshing the page.
- The user must be able to copy an IP immediately without waiting for the scan to finish.

## 5. Result Model

Each probe result should contain:

- IP address
- Port
- Protocol or probe type
- Status
- Measured latency in milliseconds, when available
- Error code or failure reason, when available
- Start and completion timestamps
- Measurement method

## 6. Scan Orchestration

- Use a bounded-concurrency task queue.
- Never launch all IP and port combinations simultaneously.
- Support cancellation and pause/resume where technically feasible.
- Apply timeout and retry policies explicitly.
- Avoid duplicate IP and port tasks.
- Stream completed results to the UI incrementally.

## 7. Measurement Semantics

- ICMP latency must only be reported when an actual ICMP probe is performed.
- Browser HTTP timing must be labeled as request or response latency, not ICMP ping.
- TCP connection time and TLS handshake time must be reported separately when available.
- Failed probes must not be presented as successful measurements.

## 8. Security and Reliability

- Validate IP addresses, port numbers and user-supplied filters.
- Avoid unbounded concurrency and excessive network traffic.
- Do not expose secrets or private configuration in exported results.
- Handle browser permission, CORS, TLS and network errors explicitly.

## 9. Cost and Deployment

- Keep the application free and open source.
- Avoid paid APIs and mandatory subscription services.
- Prefer static hosting for the web application.
- Do not use Cloudflare Workers as the primary TCP scanner for Cloudflare-owned IP addresses.
