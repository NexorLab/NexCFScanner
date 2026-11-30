export type ProviderId = "cloudflare" | "fastly";

export type ProviderNetworkRole =
  | "edge-ingress"
  | "origin-egress";

export type ProviderScanAvailability =
  | "automatic"
  | "manual-only";

export interface ProviderSources {
  ipv4?: string;
  ipv6?: string;
  api?: string;
  documentation: string;
  announcements?: string;
}

export interface PublishedProviderRanges {
  ipv4: readonly string[];
  ipv6: readonly string[];
}

export interface ScheduledProviderChange {
  activeFrom: string;
  ipv4Add: readonly string[];
  ipv6Replace: readonly {
    from: string;
    to: string;
  }[];
  ipv6Add: readonly string[];
  source: string;
}

export interface ProviderDefinition {
  id: ProviderId;
  name: string;
  description: string;

  networkRole: ProviderNetworkRole;
  scanAvailability: ProviderScanAvailability;

  sources: ProviderSources;

  // Only prefixes confirmed as suitable automatic scan targets.
  ipv4Ranges: readonly string[];
  ipv6Ranges: readonly string[];

  // Published ranges that may have a different network purpose.
  publishedRanges?: PublishedProviderRanges;

  scheduledChanges?: readonly ScheduledProviderChange[];

  verifiedAt: string;
  probeGuidance: string;
}

export const PROVIDER_REGISTRY = {
  cloudflare: {
    id: "cloudflare",
    name: "Cloudflare",
    description: "Cloudflare shared anycast proxy edge network",

    networkRole: "edge-ingress",
    scanAvailability: "automatic",

    sources: {
      ipv4: "https://www.cloudflare.com/ips-v4",
      ipv6: "https://www.cloudflare.com/ips-v6",
      documentation:
        "https://developers.cloudflare.com/fundamentals/concepts/cloudflare-ip-addresses/",
    },

    verifiedAt: "2026-11-30",

    probeGuidance:
      "These are Cloudflare shared anycast proxy addresses. A suitable SNI hostname is required for meaningful TLS measurements.",

    ipv4Ranges: [
      "173.245.48.0/20",
      "103.21.244.0/22",
      "103.22.200.0/22",
      "103.31.4.0/22",
      "141.101.64.0/18",
      "108.162.192.0/18",
      "190.93.240.0/20",
      "188.114.96.0/20",
      "197.234.240.0/22",
      "198.41.128.0/17",
      "162.158.0.0/15",
      "104.16.0.0/13",
      "104.24.0.0/14",
      "172.64.0.0/13",
      "131.0.72.0/22",
    ],

    ipv6Ranges: [
      "2400:cb00::/32",
      "2606:4700::/32",
      "2803:f800::/32",
      "2405:b500::/32",
      "2405:8100::/32",
      "2a06:98c0::/29",
      "2c0f:f248::/32",
    ],
  },

  fastly: {
    id: "fastly",
    name: "Fastly",

    description:
      "Fastly published public IP ranges used for network identification and origin firewall configuration",

    networkRole: "origin-egress",
    scanAvailability: "manual-only",

    sources: {
      api: "https://api.fastly.com/public-ip-list",
      documentation:
        "https://www.fastly.com/documentation/reference/api/utils/public-ip-list/",
      announcements:
        "https://www.fastlystatus.com/incidents",
    },

    verifiedAt: "2026-11-30",

    probeGuidance:
      "The published list primarily identifies Fastly addresses used for connections to customer origins. It is not a verified client-facing edge target list. Automatic edge sampling is disabled. Manual IP probing requires a suitable destination and SNI.",

    // No automatically scannable edge ranges have been established.
    ipv4Ranges: [],
    ipv6Ranges: [],

    // Current API response, retained as reference data only.
    publishedRanges: {
      ipv4: [
        "23.235.32.0/20",
        "43.249.72.0/22",
        "90.98.0.0/17",
        "90.98.128.0/18",
        "103.244.50.0/24",
        "103.245.222.0/23",
        "103.245.224.0/24",
        "104.156.80.0/20",
        "140.248.64.0/18",
        "140.248.128.0/17",
        "146.75.0.0/17",
        "151.101.0.0/16",
        "157.52.64.0/18",
        "167.82.0.0/17",
        "167.82.128.0/20",
        "167.82.160.0/20",
        "167.82.224.0/20",
        "172.111.64.0/18",
        "185.31.16.0/22",
        "199.27.72.0/21",
        "199.232.0.0/16",
      ],

      ipv6: [
        "2a04:4e40::/32",
        "2a04:4e42::/31",
        "2a04:4e44::/32",
      ],
    },

    scheduledChanges: [
      {
        activeFrom: "2027-01-11T00:00:00Z",

        ipv4Add: [
          "90.98.0.0/17",
          "90.98.128.0/18",
        ],

        ipv6Replace: [
          {
            from: "2a04:4e42::/32",
            to: "2a04:4e42::/31",
          },
        ],

        ipv6Add: [
          "2a04:4e44::/32",
        ],

        source:
          "https://www.fastlystatus.com/incidents",
      },
    ],
  },
} as const satisfies Record<ProviderId, ProviderDefinition>;

export const PROVIDER_IDS: readonly ProviderId[] = [
  "cloudflare",
  "fastly",
];

export function getProvider(
  providerId: ProviderId,
): ProviderDefinition {
  return PROVIDER_REGISTRY[providerId];
}

export function getProviderRanges(
  providerId: ProviderId,
  family: 4 | 6 | "both" = "both",
): readonly string[] {
  const provider = getProvider(providerId);

  if (family === 4) {
    return provider.ipv4Ranges;
  }

  if (family === 6) {
    return provider.ipv6Ranges;
  }

  return [
    ...provider.ipv4Ranges,
    ...provider.ipv6Ranges,
  ];
}

export function isProviderAutomaticallyScannable(
  providerId: ProviderId,
): boolean {
  return (
    getProvider(providerId).scanAvailability === "automatic"
  );
}
