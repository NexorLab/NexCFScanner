import { probeTls } from "../src/probe.js";

const ips = [
  "104.16.123.96",
  "104.17.45.12",
  "172.64.155.209",
  "172.67.12.34",
];

for (const ip of ips) {
  const result = await probeTls({
    ip,
    port: 443,
    servername: "cloudflare.com",
    timeoutMs: 7000,
  });

  console.log(JSON.stringify(result));
}
