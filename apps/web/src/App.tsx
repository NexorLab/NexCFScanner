
import {
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import { isAndroidNativePlatform, nativeEngineRequest } from "./native-engine";
const countryFlagUrls = import.meta.glob<string>(
  "../../../node_modules/flag-icons/flags/4x3/*.svg",
  {
    eager: true,
    query: "?url",
    import: "default",
  },
);

function getCountryFlagUrl(
  countryCode: string | null | undefined,
): string | null {
  if (!countryCode || !/^[a-z]{2}$/i.test(countryCode)) {
    return null;
  }

  const key =
    `../../../node_modules/flag-icons/flags/4x3/${countryCode.toLowerCase()}.svg`;

  return countryFlagUrls[key] ?? null;
}

type ScanMode = "web" | "local";

type ScanSource = "manual" | "provider";

type EngineStatus = "disconnected" | "checking" | "connected";

type ProbeStatus =
  | "success"
  | "tcp_failed"
  | "tls_failed"
  | "timeout"
  | "invalid_input"
  | "probe_error"
  | "cancelled";

type ScanStatus =
  | "idle"
  | "running"
  | "pausing"
  | "paused"
  | "completed"
  | "cancelled";

type ScanAction = "pause" | "resume" | "cancel";

interface ProbeResult {
  ip: string;
  countryCode?: string | null;
  port: number;
  servername: string;
  status: ProbeStatus;
  tcpMs: number | null;
  tlsMs: number | null;
  totalMs: number;
  tlsVersion: string | null;
  authorized: boolean | null;
  error: string | null;
}

interface ScanSnapshot {
  status: ScanStatus;
  total: number;
  completed: number;
  successful: number;
  failed: number;
  cancelled: number;
  pending: number;
  active: number;
}

interface ScanPlanStats {
  inputIpCount: number;
  uniqueIpCount: number;
  selectedIpCount: number;
  invalidIpCount: number;
  duplicateIpCount: number;
  regexMismatchCount: number;
  notIncludedCount: number;
  excludedIpCount: number;
  limitExceededCount: number;
}

type ProviderId = "cloudflare" | "fastly";

type SamplingFamily = 4 | 6 | "both";

interface RangeSampleDistribution {
  cidr: string;
  version: 4 | 6;
  count: number;
}

interface ProviderScanMetadata {
  id: ProviderId;
  name: string;
  family: SamplingFamily;
  requestedIpCount: number;
  sampledIpCount: number;
  selectedIpCount: number;
  truncated: boolean;
  distribution: RangeSampleDistribution[];
}

interface ScanPlan {
  totalIps: number;
  totalTargets: number;
  ports: number[];
  stats: ScanPlanStats;
  provider?: ProviderScanMetadata;
}

interface ScanCreationResponse {
  id: string;
  status: ScanStatus;
  createdAt: number;
  plan: ScanPlan;
  snapshot: ScanSnapshot;
}

interface ScanPollResponse {
  id: string;
  createdAt: number;
  updatedAt: number;
  snapshot: ScanSnapshot;
  plan: ScanPlan;
  results: ProbeResult[];
  nextCursor: number;
  hasMore: boolean;
  resultsCount: number;
}

interface ScanActionResponse {
  id: string;
  snapshot: ScanSnapshot;
}

interface HealthResponse {
  status: string;
  service: string;
  version: string;
}

const ENGINE_URL = import.meta.env.DEV ? "http://127.0.0.1:3210" : "";

const RECOMMENDED_PORTS = [
  443,
  2053,
  2083,
  2087,
  2096,
  8443,
];

const STATUS_TEXT: Record<ProbeStatus, { en: string; fa: string }> = {
  success: { en: "Success", fa: "موفق" },
  tcp_failed: { en: "TCP Failed", fa: "خطای TCP" },
  tls_failed: { en: "TLS Failed", fa: "خطای TLS" },
  timeout: { en: "Timeout", fa: "پایان زمان" },
  invalid_input: { en: "Invalid Input", fa: "ورودی نامعتبر" },
  probe_error: { en: "Probe Error", fa: "خطای بررسی" },
  cancelled: { en: "Cancelled", fa: "لغوشده" },
};

const SCAN_STATUS_TEXT: Record<ScanStatus, { en: string; fa: string }> = {
  idle: { en: "Idle", fa: "آماده" },
  running: { en: "Running", fa: "در حال اجرا" },
  pausing: { en: "Pausing", fa: "در حال توقف" },
  paused: { en: "Paused", fa: "متوقف موقت" },
  completed: { en: "Completed", fa: "تکمیل‌شده" },
  cancelled: { en: "Cancelled", fa: "لغوشده" },
};

interface ApiRequestOptions extends RequestInit {
  token?: string;
}

async function apiRequest<T>(
  path: string,
  options: ApiRequestOptions,
): Promise<T> {
  const { token, headers: suppliedHeaders, ...requestOptions } = options;

  if (isAndroidNativePlatform()) {
    return nativeEngineRequest<T>(path, requestOptions);
  }

  const headers = new Headers(suppliedHeaders);

  if (import.meta.env.DEV && token?.trim()) {
    headers.set("Authorization", `Bearer ${token}`);
  }

  const response = await fetch(`${ENGINE_URL}${path}`, {
    ...requestOptions,
    credentials: requestOptions.credentials ?? "same-origin",
    headers,
  });

  let payload: unknown = null;

  try {
    payload = await response.json();
  } catch {
    payload = null;
  }

  if (!response.ok) {
    const message =
      typeof payload === "object" &&
      payload !== null &&
      "error" in payload &&
      typeof payload.error === "string"
        ? payload.error
        : `HTTP ${response.status}`;

    throw new Error(message);
  }

  return payload as T;
}

function parseList(value: string): string[] {
  return value
    .split(/[\s,;]+/)
    .map((item) => item.trim())
    .filter(Boolean);
}

function formatMs(value: number | null): string {
  return value === null ? "—" : value.toFixed(1);
}

function formatCountryName(
  countryCode: string | null | undefined,
  isFa: boolean,
): string {
  if (!countryCode) {
    return isFa ? "کشور نامشخص" : "Unknown country";
  }

  try {
    const names = new Intl.DisplayNames(
      [isFa ? "fa" : "en"],
      { type: "region" },
    );

    return names.of(countryCode.toUpperCase()) ?? countryCode;
  } catch {
    return countryCode.toUpperCase();
  }
}

function formatStatus(status: ScanStatus, isFa: boolean): string {
  return SCAN_STATUS_TEXT[status][isFa ? "fa" : "en"];
}

function createCsv(results: ProbeResult[]): string {
  const rows = [
    [
      "IP",
      "Port",
      "SNI",
      "Status",
      "TCP ms",
      "TLS ms",
      "Total ms",
      "TLS Version",
      "Certificate Authorized",
      "Error",
    ],
  ];

  for (const result of results) {
    rows.push([
      result.ip,
      String(result.port),
      result.servername,
      result.status,
      result.tcpMs === null ? "" : String(result.tcpMs),
      result.tlsMs === null ? "" : String(result.tlsMs),
      String(result.totalMs),
      result.tlsVersion ?? "",
      result.authorized === null ? "" : String(result.authorized),
      result.error ?? "",
    ]);
  }

  return rows
    .map((row) =>
      row
        .map((value) => `"${value.replaceAll('"', '""')}"`)
        .join(","),
    )
    .join("\r\n");
}

function downloadFile(
  filename: string,
  content: string,
  mimeType: string,
): void {
  const blob = new Blob(["\uFEFF", content], {
    type: mimeType,
  });

  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");

  anchor.href = url;
  anchor.download = filename;

  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();

  URL.revokeObjectURL(url);
}

function App() {
  const [mode, setMode] = useState<ScanMode>("local");
  const [language, setLanguage] = useState<"en" | "fa">("en");
  const [dark, setDark] = useState(true);

  const [token, setToken] = useState("");
  const [engineStatus, setEngineStatus] =
    useState<EngineStatus>("disconnected");
  const [engineMessage, setEngineMessage] = useState("");

  const [scanSource, setScanSource] = useState<ScanSource>("manual");
  const [providerId, setProviderId] = useState<ProviderId>("cloudflare");
  const [providerFamily, setProviderFamily] = useState<SamplingFamily>(4);
  const [providerCount, setProviderCount] = useState("100");

  const [ipText, setIpText] = useState("");
  const [servername, setServername] = useState("cloudflare.com");
  const [selectedPorts, setSelectedPorts] = useState<number[]>([443]);
  const [customPort, setCustomPort] = useState("");
  const [includeText, setIncludeText] = useState("");
  const [excludeText, setExcludeText] = useState("");
  const [ipRegex, setIpRegex] = useState("");
  const [maxIps, setMaxIps] = useState("100");
  const [concurrency, setConcurrency] = useState("10");
  const [timeoutMs, setTimeoutMs] = useState("7000");

  const [scanId, setScanId] = useState<string | null>(null);
  const [snapshot, setSnapshot] = useState<ScanSnapshot | null>(null);
  const [plan, setPlan] = useState<ScanPlan | null>(null);
  const [results, setResults] = useState<ProbeResult[]>([]);
  const [isStarting, setIsStarting] = useState(false);
  const [actionBusy, setActionBusy] = useState<ScanAction | null>(null);

  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  const cursorRef = useRef(0);
  const autoConnectStartedRef = useRef(false);

  const isFa = language === "fa";
  const scanStatus = snapshot?.status;

  const ipCount = useMemo(
    () => parseList(ipText).length,
    [ipText],
  );

  const averageTotalMs = useMemo(() => {
    const successful = results.filter(
      (result) => result.status === "success",
    );

    if (successful.length === 0) return null;

    return successful.reduce(
      (sum, result) => sum + result.totalMs,
      0,
    ) / successful.length;
  }, [results]);

  const progress = snapshot && snapshot.total > 0
    ? Math.min(100, (snapshot.completed / snapshot.total) * 100)
    : 0;

  const isActiveScan =
    scanStatus === "running" ||
    scanStatus === "pausing" ||
    scanStatus === "paused" ||
    (scanStatus === "cancelled" && (snapshot?.active ?? 0) > 0);

  const displayedResults = useMemo(() => {
    if (isActiveScan) return results;

    return [...results].sort((a, b) => {
      if (a.status === "success" && b.status !== "success") return -1;
      if (a.status !== "success" && b.status === "success") return 1;

      if (a.status === "success" && b.status === "success") {
        if (a.tlsMs === null && b.tlsMs === null) return 0;
        if (a.tlsMs === null) return 1;
        if (b.tlsMs === null) return -1;
        return a.tlsMs - b.tlsMs;
      }

      return 0;
    });
  }, [results, isActiveScan]);
  const canPause = scanStatus === "running";
  const canResume = scanStatus === "paused";
  const canCancel =
    scanStatus === "running" ||
    scanStatus === "pausing" ||
    scanStatus === "paused" ||
    (scanStatus === "cancelled" && (snapshot?.active ?? 0) > 0);

  // Retrieve new results periodically without refreshing the page.
  useEffect(() => {
    if (
      !scanId ||
      !scanStatus ||
      (import.meta.env.DEV && !token.trim())
    ) return;

    let stopped = false;
    let timer: number | undefined;

    async function poll(): Promise<void> {
      if (stopped) return;

      try {
        let page = await apiRequest<ScanPollResponse>(
          `/scans/${scanId}?after=${cursorRef.current}`,
          { method: "GET", token },
        );

        const newResults: ProbeResult[] = [];

        while (true) {
          newResults.push(...page.results);
          cursorRef.current = page.nextCursor;

          if (!page.hasMore || stopped) break;

          page = await apiRequest<ScanPollResponse>(
            `/scans/${scanId}?after=${cursorRef.current}`,
            { method: "GET", token },
          );
        }

        if (stopped) return;

        if (newResults.length > 0) {
          setResults((current) => [...current, ...newResults]);
        }

        setSnapshot(page.snapshot);
        setPlan(page.plan);

        const continuePolling =
          page.snapshot.status === "running" ||
          page.snapshot.status === "pausing" ||
          (page.snapshot.status === "cancelled" &&
            page.snapshot.active > 0);

        if (continuePolling && !stopped) {
          timer = window.setTimeout(() => {
            void poll();
          }, 450);
        }
      } catch (cause) {
        if (!stopped) {
          setError(
            cause instanceof Error
              ? cause.message
              : "Could not retrieve scan results",
          );
        }
      }
    }

    void poll();

    return () => {
      stopped = true;

      if (timer !== undefined) {
        window.clearTimeout(timer);
      }
    };
  }, [scanId, token, scanStatus]);

  async function connectEngine(): Promise<void> {
    const trimmedToken = token.trim();

    if (import.meta.env.DEV && !trimmedToken) {
      setEngineStatus("disconnected");
      setEngineMessage(
        isFa
          ? "ابتدا توکن موتور محلی را وارد کن."
          : "Enter the Local Engine token first.",
      );
      return;
    }

    setEngineStatus("checking");
    setEngineMessage("");
    setError("");

    try {
      const health = await apiRequest<HealthResponse>(
        "/health",
        {
          method: "GET",
          token: trimmedToken,
        },
      );

      if (health.status !== "ok") {
        throw new Error("Unexpected Local Engine response");
      }

      setEngineStatus("connected");
      setEngineMessage(
        isFa
          ? `اتصال برقرار شد؛ نسخه ${health.version}`
          : `Connected successfully; version ${health.version}`,
      );
    } catch (cause) {
      setEngineStatus("disconnected");

      const message = cause instanceof Error
        ? cause.message
        : "Connection failed";

      setEngineMessage(
        isFa
          ? `اتصال برقرار نشد: ${message}`
          : `Connection failed: ${message}`,
      );
    }
  }

  useEffect(() => {
    if (
      !import.meta.env.PROD ||
      autoConnectStartedRef.current
    ) {
      return;
    }

    autoConnectStartedRef.current = true;
    void connectEngine();
  }, []);

  async function startScan(): Promise<void> {
    setError("");
    setNotice("");

    if (mode !== "local") {
      setError(
        isFa
          ? "اسکن مستقیم IP دلخواه در مرورگر امکان‌پذیر نیست؛ از Local Engine استفاده کن."
          : "Direct scanning of arbitrary IPs is not available in the browser. Use Local Engine.",
      );
      return;
    }

    if (
      engineStatus !== "connected" ||
      (import.meta.env.DEV && !token.trim())
    ) {
      setError(
        isFa
          ? "ابتدا به Local Engine متصل شو."
          : "Connect to Local Engine before starting a scan.",
      );
      return;
    }

    const includeRanges = parseList(includeText);
    const excludeRanges = parseList(excludeText);

    if (selectedPorts.length === 0) {
      setError(isFa ? "حداقل یک پورت انتخاب کن." : "Select at least one port.");
      return;
    }

    if (selectedPorts.length > 32) {
      setError(isFa ? "حداکثر ۳۲ پورت مجاز است." : "A maximum of 32 ports is allowed.");
      return;
    }

    const commonBody = {
      ports: selectedPorts,
      servername,
      includeRanges,
      excludeRanges,
      ...(ipRegex.trim() ? { ipRegex: ipRegex.trim() } : {}),
      concurrency: Number(concurrency),
      timeoutMs: Number(timeoutMs),
    };

    let body: Record<string, unknown>;

    if (scanSource === "manual") {
      const ips = parseList(ipText);

      if (ips.length === 0) {
        setError(isFa ? "حداقل یک IP وارد کن." : "Enter at least one IP address.");
        return;
      }

      body = {
        ...commonBody,
        ips,
        maxIps: Number(maxIps),
      };
    } else {
      const count = Number(providerCount);

      if (providerId === "fastly") {
        setError(
          isFa
            ? "محدوده‌های IP ورودی Edge برای اسکن خودکار Fastly هنوز تأیید نشده‌اند. از Cloudflare یا حالت دستی استفاده کن."
            : "Fastly does not have verified automatic Edge ranges yet. Use Cloudflare or Manual mode.",
        );
        return;
      }

      if (!Number.isSafeInteger(count) || count < 1) {
        setError(
          isFa
            ? "تعداد IP باید یک عدد صحیح بزرگ‌تر از صفر باشد."
            : "IP count must be a positive integer.",
        );
        return;
      }

      body = {
        ...commonBody,
        providerId,
        count,
        family: providerFamily,
      };
    }
    setIsStarting(true);

    try {
      const created = await apiRequest<ScanCreationResponse>(
        "/scans",
        {
          method: "POST",
          token: token.trim(),
          headers: {
            "Content-Type": "application/json",
          },
          body: JSON.stringify(body),
        },
      );

      cursorRef.current = 0;
      setResults([]);
      setSnapshot(created.snapshot);
      setPlan(created.plan);
      setScanId(created.id);

      setNotice(
        isFa
          ? `اسکن با ${created.plan.totalTargets} وظیفه ایجاد شد.`
          : `Scan created with ${created.plan.totalTargets} targets.`,
      );
    } catch (cause) {
      setError(
        cause instanceof Error
          ? cause.message
          : "Could not start scan",
      );
    } finally {
      setIsStarting(false);
    }
  }

  async function performAction(action: ScanAction): Promise<void> {
    if (!scanId || (import.meta.env.DEV && !token.trim())) return;

    setActionBusy(action);
    setError("");

    try {
      const response = await apiRequest<ScanActionResponse>(
        `/scans/${scanId}/${action}`,
        {
          method: "POST",
          token: token.trim(),
        },
      );

      setSnapshot(response.snapshot);

      const messages = {
        pause: {
          en: "Pause requested.",
          fa: "درخواست توقف موقت ارسال شد.",
        },
        resume: {
          en: "Scan resumed.",
          fa: "اسکن ادامه پیدا کرد.",
        },
        cancel: {
          en: "Cancellation requested.",
          fa: "درخواست لغو اسکن ارسال شد.",
        },
      };

      setNotice(messages[action][isFa ? "fa" : "en"]);
    } catch (cause) {
      setError(
        cause instanceof Error
          ? cause.message
          : "Scan action failed",
      );
    } finally {
      setActionBusy(null);
    }
  }

  function togglePort(portValue: number): void {
    setSelectedPorts((current) =>
      current.includes(portValue)
        ? current.filter((item) => item !== portValue)
        : [...current, portValue],
    );
  }

  function addCustomPort(): void {
    const value = Number(customPort);

    if (!Number.isInteger(value) || value < 1 || value > 65535) {
      setError(
        isFa
          ? "پورت باید عددی بین ۱ تا ۶۵۵۳۵ باشد."
          : "Port must be an integer between 1 and 65535.",
      );
      return;
    }

    if (selectedPorts.length >= 32 && !selectedPorts.includes(value)) {
      setError(
        isFa
          ? "حداکثر ۳۲ پورت قابل انتخاب است."
          : "A maximum of 32 ports can be selected.",
      );
      return;
    }

    setError("");

    setSelectedPorts((current) =>
      current.includes(value) ? current : [...current, value],
    );

    setCustomPort("");
  }

  async function copyIp(ip: string): Promise<void> {
    try {
      await navigator.clipboard.writeText(ip);
      setNotice(isFa ? `IP کپی شد: ${ip}` : `IP copied: ${ip}`);
    } catch {
      setError(
        isFa
          ? "دسترسی به Clipboard ممکن نیست."
          : "Clipboard access is unavailable.",
      );
    }
  }

  function exportResults(format: "csv" | "txt"): void {
    if (results.length === 0) return;

    if (format === "csv") {
      downloadFile(
        "nexcfscanner-results.csv",
        createCsv(results),
        "text/csv;charset=utf-8",
      );
      return;
    }

    const content = results.map((result) =>
      [
        result.ip,
        result.port,
        result.status,
        `TCP=${formatMs(result.tcpMs)}ms`,
        `TLS=${formatMs(result.tlsMs)}ms`,
        `TOTAL=${formatMs(result.totalMs)}ms`,
      ].join("\t"),
    ).join("\r\n");

    downloadFile(
      "nexcfscanner-results.txt",
      content,
      "text/plain;charset=utf-8",
    );
  }

  const connectionLabel = {
    disconnected: isFa ? "قطع" : "Disconnected",
    checking: isFa ? "در حال اتصال" : "Connecting",
    connected: isFa ? "متصل" : "Connected",
  }[engineStatus];

  return (
    <div
      className={dark ? "app dark" : "app light"}
      dir={isFa ? "rtl" : "ltr"}
    >
      <header className="topbar">
        <a className="brand" href="/">
          <span className="brand-icon">N</span>
          <span>NexCFScanner</span>
        </a>

        <div className="header-actions">
          <span className="version">v0.2.0</span>

          <button
            className="icon-button"
            onClick={() => setLanguage(isFa ? "en" : "fa")}
            type="button"
          >
            {isFa ? "EN" : "فا"}
          </button>

          <button
            className="icon-button"
            onClick={() => setDark((current) => !current)}
            type="button"
          >
            {dark ? "☀" : "☾"}
          </button>
        </div>
      </header>

      <main className="dashboard">
        <section className="hero">
          <div>
            <div className="eyebrow">
              <span className="status-dot" />
              {isFa
                ? "ابزار رایگان اسکن آی‌پی کلادفلر"
                : "FREE CLOUDFLARE IP SCANNER"}
            </div>

            <h1>
              {isFa ? "شبکه سریع‌تر،" : "Find your"}
              {" "}
              <span>
                {isFa ? "اتصال بهتر." : "fastest route."}
              </span>
            </h1>

            <p>
              {isFa
                ? "اتصال TCP و TLS به IPهای کلادفلر را بررسی کن و بهترین مسیر را پیدا کن."
                : "Measure TCP connection and TLS handshake performance across Cloudflare IP addresses."}
            </p>
          </div>

          <div className="hero-decoration">
            <div className="radar">
              <span />
              <span />
              <span />
              <b>CF</b>
            </div>
          </div>
        </section>

        <section className="workspace">
          <div className="section-heading">
            <div>
              <h2>{isFa ? "پیکربندی اسکن" : "Scanner Configuration"}</h2>
              <p>
                {isFa
                  ? "موتور محلی را متصل و پارامترهای اسکن را تنظیم کن."
                  : "Connect the local engine and configure your scan."}
              </p>
            </div>

            <span className={`ready-badge connection-${engineStatus}`}>
              <span className="status-dot" />
              {connectionLabel}
            </span>
          </div>

          <div className="mode-switch">
            {!isAndroidNativePlatform() && (
              <button
                className={mode === "web" ? "mode-option active" : "mode-option"}
                onClick={() => setMode("web")}
                type="button"
                aria-pressed={mode === "web"}
              >
                <span className="mode-icon">◎</span>
                <span>
                  <strong>Web Scan</strong>
                  <small>{isFa ? "حالت مرورگر" : "Browser-based"}</small>
                </span>
                <span className="soon-label">
                  {isFa ? "محدود" : "LIMITED"}
                </span>
              </button>
            )}

            <button
              className={mode === "local" ? "mode-option active" : "mode-option"}
              onClick={() => setMode("local")}
              type="button"
              aria-pressed={mode === "local"}
            >
              <span className="mode-icon">⌘</span>
              <span>
                <strong>Local Engine</strong>
                <small>{isFa ? "اسکن واقعی TCP/TLS" : "Real TCP/TLS scanning"}</small>
              </span>
              <span className="soon-label">
                {isFa ? "فعال" : "ACTIVE"}
              </span>
            </button>
          </div>

          {mode === "local" ? (
            <section className="engine-panel">
              <div className="engine-panel-heading">
                <div>
                  <strong>
                    {isAndroidNativePlatform() ? (isFa ? "موتور اسکن اندروید" : "Android Scan Engine") : (isFa ? "اتصال به موتور محلی" : "Local Engine Connection")}
                  </strong>
                  <p>
                    {isAndroidNativePlatform()
                      ? (isFa
                        ? "موتور اسکن به‌صورت داخلی در اپلیکیشن اجرا می‌شود."
                        : "The scan engine runs inside this app.")
                      : (isFa
                        ? "سرویس NexCFScanner را روی همین رایانه اجرا کن."
                        : "Run the NexCFScanner Local Engine on this computer.")}
                  </p>
                </div>

                <span className="engine-address">{isAndroidNativePlatform() ? "Native Android Engine" : "127.0.0.1:3210"}</span>
              </div>

              {import.meta.env.DEV && (
                <div className="token-row">
                  <label className="field token-field">
                    <span>{isFa ? "توکن احراز هویت" : "Authentication Token"}</span>
                    <input
                      type="password"
                      value={token}
                      onChange={(event) => {
                        setToken(event.target.value);
                        setEngineStatus("disconnected");
                        setEngineMessage("");
                      }}
                      placeholder={
                        isFa
                          ? "توکن نمایش‌داده‌شده در ترمینال"
                          : "Token printed in the engine terminal"
                      }
                      autoComplete="off"
                      spellCheck={false}
                    />
                  </label>

                  <button
                    className="secondary-button connect-button"
                    type="button"
                    onClick={() => void connectEngine()}
                    disabled={engineStatus === "checking" || !token.trim()}
                  >
                    {engineStatus === "checking"
                      ? (isFa ? "در حال اتصال..." : "Connecting...")
                      : (isFa ? "اتصال و بررسی" : "Connect")}
                  </button>
                </div>
              )}

              {!import.meta.env.DEV &&
                engineStatus === "disconnected" &&
                engineMessage && (
                  <button
                    className="secondary-button connect-button"
                    type="button"
                    onClick={() => void connectEngine()}
                  >
                    {isFa ? "تلاش دوباره برای اتصال" : "Retry connection"}
                  </button>
                )}

              {engineMessage && (
                <p className={`engine-message ${engineStatus}`}>
                  {engineMessage}
                </p>
              )}

              <p className="security-hint">
                {import.meta.env.DEV
                  ? (isFa
                    ? "توکن فقط در حافظه صفحه نگهداری می‌شود و در مرورگر ذخیره نمی‌شود."
                    : "The token stays in page memory and is not saved in browser storage.")
                  : (isFa
                    ? "نشست اتصال موتور محلی به‌صورت خودکار مدیریت می‌شود."
                    : "The local engine session is managed automatically.")}
              </p>
            </section>
          ) : (
            <div className="info-panel">
              {isFa
                ? "مرورگر امکان اتصال TCP مستقیم به هر IP دلخواه را نمی‌دهد. برای اندازه‌گیری معتبر از Local Engine استفاده کن."
                : "Browsers cannot make arbitrary TCP connections to IP addresses. Use Local Engine for valid measurements."}
            </div>
          )}

          <div className="mode-switch scan-source-switch">
            <button
              type="button"
              className={scanSource === "manual" ? "mode-option active" : "mode-option"}
              onClick={() => setScanSource("manual")}
              aria-pressed={scanSource === "manual"}
            >
              <span className="mode-icon">⌨</span>
              <span>
                <strong>{isFa ? "ورود دستی IP" : "Manual IPs"}</strong>
                <small>{isFa ? "فهرست IP دلخواه" : "Enter your own IP list"}</small>
              </span>
            </button>

            <button
              type="button"
              className={scanSource === "provider" ? "mode-option active" : "mode-option"}
              onClick={() => setScanSource("provider")}
              aria-pressed={scanSource === "provider"}
            >
              <span className="mode-icon">◎</span>
              <span>
                <strong>CDN Provider</strong>
                <small>{isFa ? "نمونه‌برداری از محدوده‌ها" : "Sample provider IP ranges"}</small>
              </span>
            </button>
          </div>
          <div className={scanSource === "provider" ? "configuration-fields provider-mode" : "configuration-fields"}>
            {scanSource === "manual" ? (
              <div className="field">
                <span>{isFa ? "آدرس‌های IP / محدوده‌های CIDR" : "IP Addresses / CIDR Ranges"}</span>
                <textarea
                  className="large-textarea"
                  value={ipText}
                  onChange={(event) => setIpText(event.target.value)}
                  placeholder={"104.16.123.96\n2606:4700::6810:84e5\n104.16.0.0/13\n2606:4700::/32"}
                  spellCheck={false}
                />
                <small className="field-hint">
                  {isFa
                    ? `${ipCount} ورودی؛ هر خط یک IP تکی یا محدوده CIDR وارد کن (IPv4/IPv6). محدوده‌ها بر اساس Max IPs نمونه‌برداری می‌شوند.`
                    : `${ipCount} entries; enter one IP or CIDR range per line (IPv4/IPv6). Ranges are sampled according to Maximum IPs.`}
                </small>
              </div>
            ) : (
              <div className="provider-config-fields">
                <div className="field">
                  <span>{isFa ? "ارائه‌دهنده CDN" : "CDN Provider"}</span>
                  <div className="port-options">
                    <button
                      type="button"
                      className={providerId === "cloudflare" ? "port-chip selected" : "port-chip"}
                      onClick={() => setProviderId("cloudflare")}
                      aria-pressed={providerId === "cloudflare"}
                    >
                      Cloudflare
                    </button>
                    <button
                      type="button"
                      className="port-chip"
                      disabled
                      title={
                        isFa
                          ? "محدوده‌های Edge برای اسکن خودکار تأیید نشده‌اند."
                          : "No verified automatic Edge ranges."
                      }
                    >
                      Fastly · Manual only
                    </button>
                  </div>
                  <small className="field-hint">
                    {isFa
                      ? "فعلاً نمونه‌برداری خودکار از محدوده‌های ورودی Edge کلادفلر فعال است."
                      : "Automatic sampling currently supports verified Cloudflare Edge ingress ranges."}
                  </small>
                </div>

                <div className="field">
                  <span>{isFa ? "خانواده IP" : "IP Family"}</span>
                  <div className="port-options">
                    <button
                      type="button"
                      className={providerFamily === 4 ? "port-chip selected" : "port-chip"}
                      onClick={() => setProviderFamily(4)}
                      aria-pressed={providerFamily === 4}
                    >
                      IPv4
                    </button>
                    <button
                      type="button"
                      className={providerFamily === 6 ? "port-chip selected" : "port-chip"}
                      onClick={() => setProviderFamily(6)}
                      aria-pressed={providerFamily === 6}
                    >
                      IPv6
                    </button>
                    <button
                      type="button"
                      className={providerFamily === "both" ? "port-chip selected" : "port-chip"}
                      onClick={() => setProviderFamily("both")}
                      aria-pressed={providerFamily === "both"}
                    >
                      {isFa ? "هر دو" : "Both"}
                    </button>
                  </div>
                </div>

                <label className="field">
                  <span>{isFa ? "تعداد IP برای نمونه‌برداری" : "Number of IPs to Sample"}</span>
                  <input
                    type="number"
                    min="1"
                    max="50000"
                    value={providerCount}
                    onChange={(event) => setProviderCount(event.target.value)}
                  />
                  <small className="field-hint">
                    {isFa
                      ? "ابتدا این تعداد IP نمونه‌برداری می‌شود و سپس فیلترهای Include، Exclude و Regex اعمال می‌شوند؛ بنابراین تعداد نهایی ممکن است کمتر باشد."
                      : "This many IPs are sampled first, then Include, Exclude and Regex filters are applied. The final selected count may be lower."}
                  </small>
                </label>
              </div>
            )}
            <div className="field">
              <span>{isFa ? "نام SNI" : "SNI Servername"}</span>
              <input
                value={servername}
                onChange={(event) => setServername(event.target.value)}
                placeholder="cloudflare.com"
                spellCheck={false}
              />
              <small className="field-hint">
                {isFa
                  ? "برای TLS روی IP انتخابی استفاده می‌شود."
                  : "Used for the TLS handshake against each IP."}
              </small>
            </div>
          </div>

          <div className="field port-field">
            <span>{isFa ? "پورت‌های TLS" : "TLS Ports"}</span>

            <div className="port-options">
              {RECOMMENDED_PORTS.map((portValue) => (
                <button
                  key={portValue}
                  type="button"
                  className={
                    selectedPorts.includes(portValue)
                      ? "port-chip selected"
                      : "port-chip"
                  }
                  onClick={() => togglePort(portValue)}
                  aria-pressed={selectedPorts.includes(portValue)}
                >
                  {portValue}
                </button>
              ))}
            </div>

            <div className="custom-port-row">
              <input
                type="number"
                min="1"
                max="65535"
                value={customPort}
                onChange={(event) => setCustomPort(event.target.value)}
                onKeyDown={(event) => {
                  if (event.key === "Enter") {
                    event.preventDefault();
                    addCustomPort();
                  }
                }}
                placeholder={isFa ? "پورت دلخواه" : "Custom port"}
              />

              <button
                className="secondary-button"
                type="button"
                onClick={addCustomPort}
                disabled={!customPort.trim()}
              >
                {isFa ? "افزودن پورت" : "Add Port"}
              </button>
            </div>

            <div className="selected-ports">
              {selectedPorts.length === 0 ? (
                <span className="field-hint">
                  {isFa ? "هیچ پورتی انتخاب نشده است." : "No ports selected."}
                </span>
              ) : (
                selectedPorts.map((portValue) => (
                  <button
                    key={portValue}
                    type="button"
                    className="selected-port"
                    onClick={() => togglePort(portValue)}
                    title={isFa ? "حذف پورت" : "Remove port"}
                  >
                    {portValue}
                    <span>×</span>
                  </button>
                ))
              )}
            </div>

            <small className="field-hint">
              {isFa
                ? "هر ترکیب IP و پورت یک وظیفه مستقل ایجاد می‌کند. این موتور TCP و TLS را آزمایش می‌کند، نه HTTP ساده."
                : "Each IP/port pair creates a separate task. This engine tests TCP and TLS, not plain HTTP."}
            </small>
          </div>

          <div className="filters">
            <label className="field">
              <span>
                {isFa ? "محدوده‌های مجاز (Include)" : "Include IP Ranges"}
              </span>
              <textarea
                value={includeText}
                onChange={(event) => setIncludeText(event.target.value)}
                placeholder={"104.16.0.0/13\n172.64.0.0/13"}
                spellCheck={false}
              />
              <small className="field-hint">
                {isFa
                  ? "اگر خالی بماند محدودیتی اعمال نمی‌شود. با واردکردن CIDR، فقط IPهای منطبق با حداقل یکی از محدوده‌ها باقی می‌مانند. هر محدوده را در یک خط وارد کن."
                  : "Leave empty for no include restriction. Otherwise, only IPs matching at least one CIDR range are kept. Enter one range per line."}
              </small>
            </label>

            <label className="field">
              <span>
                {isFa ? "محدوده‌های مستثنا (Exclude)" : "Exclude IP Ranges"}
              </span>
              <textarea
                value={excludeText}
                onChange={(event) => setExcludeText(event.target.value)}
                placeholder="104.20.0.0/16"
                spellCheck={false}
              />
              <small className="field-hint">
                {isFa
                  ? "IPهای منطبق با هر یک از این محدوده‌ها حذف می‌شوند. این فیلتر پس از Include اعمال می‌شود. برای حذف نکردن هیچ محدوده‌ای، خالی بگذار."
                  : "IPs matching any listed CIDR range are excluded. This filter is applied after Include. Leave empty to exclude none."}
              </small>
            </label>

            <label className="field full-field">
              <span>IP Regex Filter</span>
              <input
                value={ipRegex}
                onChange={(event) => setIpRegex(event.target.value)}
                placeholder="Optional regular expression..."
                spellCheck={false}
              />
            </label>
          </div>

          <div className={scanSource === "provider" ? "config-grid provider-mode-config" : "config-grid"}>
            {scanSource === "manual" && (
              <label className="field">
                <span>{isFa ? "حداکثر تعداد IP" : "Maximum IPs"}</span>
                <select
                  value={maxIps}
                  onChange={(event) => setMaxIps(event.target.value)}
                >
                  <option value="50">50</option>
                  <option value="100">100</option>
                  <option value="250">250</option>
                  <option value="500">500</option>
                  <option value="1000">1000</option>
                  <option value="5000">5000</option>
                </select>
              </label>
            )}

            <label className="field">
              <span>{isFa ? "هم‌زمانی" : "Concurrency"}</span>
              <select
                value={concurrency}
                onChange={(event) => setConcurrency(event.target.value)}
              >
                <option value="1">1</option>
                <option value="5">5</option>
                <option value="10">10</option>
                <option value="20">20</option>
                {!isAndroidNativePlatform() && (
                  <>
                    <option value="50">50</option>
                    <option value="100">100</option>
                  </>
                )}
              </select>
            </label>

            <label className="field">
              <span>{isFa ? "مهلت اتصال (ms)" : "Probe Timeout (ms)"}</span>
              <input
                type="number"
                min="1000"
                max="30000"
                step="500"
                value={timeoutMs}
                onChange={(event) => setTimeoutMs(event.target.value)}
              />
            </label>
          </div>

          <div className="scan-actions">
            <div className="scan-info">
              <span className="info-icon">ⓘ</span>
              {mode === "local"
                ? (
                    isFa
                      ? "اندازه‌گیری شامل زمان TCP و TLS Handshake است."
                      : "Measurements include TCP connection and TLS handshake times."
                  )
                : (
                    isFa
                      ? "برای اسکن مستقیم IP از Local Engine استفاده کن."
                      : "Use Local Engine for direct IP scanning."
                  )}
            </div>

            <button
              className="start-button"
              type="button"
              disabled={
                mode !== "local" ||
                engineStatus !== "connected" ||
                isStarting ||
                isActiveScan
              }
              onClick={() => void startScan()}
            >
              <span>▶</span>
              {isStarting
                ? (isFa ? "در حال شروع..." : "Starting...")
                : (isFa ? "شروع اسکن" : "Start Scan")}
            </button>
          </div>

          {(error || notice) && (
            <div className={error ? "alert-message error" : "alert-message success"}>
              {error || notice}
            </div>
          )}
        </section>

        <section className="results-section">
          <div className="section-heading">
            <div>
              <h2>{isFa ? "نتایج اسکن" : "Scan Results"}</h2>
              <p>
                {scanId
                  ? `${isFa ? "شناسه اسکن" : "Scan ID"}: ${scanId}`
                  : (
                      isFa
                        ? "پس از شروع اسکن، نتایج به‌صورت زنده نمایش داده می‌شوند."
                        : "Results will appear here as the scan runs."
                    )}
              </p>
            </div>

            <div className="result-actions">
              <button
                type="button"
                disabled={results.length === 0}
                onClick={() => exportResults("csv")}
              >
                Export CSV
              </button>

              <button
                type="button"
                disabled={results.length === 0}
                onClick={() => exportResults("txt")}
              >
                Export TXT
              </button>
            </div>
          </div>

          {snapshot && (
            <div className="scan-progress-panel">
              <div className="progress-heading">
                <strong>{formatStatus(snapshot.status, isFa)}</strong>
                <span>
                  {snapshot.completed} / {snapshot.total}
                  {" · "}
                  {progress.toFixed(0)}%
                </span>
              </div>

              <div
                className="progress-track"
                role="progressbar"
                aria-valuenow={Math.round(progress)}
                aria-valuemin={0}
                aria-valuemax={100}
              >
                <div
                  className="progress-fill"
                  style={{ width: `${progress}%` }}
                />
              </div>

              <div className="progress-details">
                <span>{isFa ? "فعال" : "Active"}: {snapshot.active}</span>
                <span>{isFa ? "در صف" : "Pending"}: {snapshot.pending}</span>
                <span>{isFa ? "لغوشده" : "Cancelled"}: {snapshot.cancelled}</span>
              </div>

              <div className="scan-controls">
                <button
                  type="button"
                  className="secondary-button"
                  disabled={!canPause || actionBusy !== null}
                  onClick={() => void performAction("pause")}
                >
                  {actionBusy === "pause"
                    ? (isFa ? "در حال توقف..." : "Pausing...")
                    : (isFa ? "توقف موقت" : "Pause")}
                </button>

                <button
                  type="button"
                  className="secondary-button"
                  disabled={!canResume || actionBusy !== null}
                  onClick={() => void performAction("resume")}
                >
                  {actionBusy === "resume"
                    ? (isFa ? "در حال ادامه..." : "Resuming...")
                    : (isFa ? "ادامه" : "Resume")}
                </button>

                <button
                  type="button"
                  className="danger-button"
                  disabled={!canCancel || actionBusy !== null}
                  onClick={() => void performAction("cancel")}
                >
                  {actionBusy === "cancel"
                    ? (isFa ? "در حال لغو..." : "Cancelling...")
                    : (isFa ? "لغو اسکن" : "Cancel Scan")}
                </button>
              </div>
            </div>
          )}

          <div className="stats-grid">
            <div className="stat-card">
              <span>{isFa ? "تکمیل‌شده" : "COMPLETED"}</span>
              <strong>{snapshot?.completed ?? 0}</strong>
            </div>

            <div className="stat-card">
              <span>{isFa ? "موفق" : "WORKING"}</span>
              <strong className="green">
                {snapshot?.successful ?? 0}
              </strong>
            </div>

            <div className="stat-card">
              <span>{isFa ? "ناموفق" : "FAILED"}</span>
              <strong className="red">
                {snapshot?.failed ?? 0}
              </strong>
            </div>

            <div className="stat-card">
              <span>{isFa ? "میانگین زمان کل موفق‌ها" : "AVG SUCCESS TOTAL"}</span>
              <strong>
                {averageTotalMs === null
                  ? "—"
                  : averageTotalMs.toFixed(1)}
                <small> ms</small>
              </strong>
            </div>
          </div>

          {plan && (
            <div className="plan-summary">
              <span>
                {isFa ? "IP انتخاب‌شده" : "Selected IPs"}: {plan.totalIps}
              </span>
              <span>
                {isFa ? "وظایف" : "Targets"}: {plan.totalTargets}
              </span>
              <span>
                {isFa ? "IP نامعتبر" : "Invalid IPs"}: {plan.stats.invalidIpCount}
              </span>
              <span>
                {isFa ? "تکراری" : "Duplicates"}: {plan.stats.duplicateIpCount}
              </span>
            </div>
          )}

          <div className="results-table">
            <div className="results-table-scroll">
              <div className="table-header results-grid">
                <span>IP ADDRESS</span>
                <span>TCP ms</span>
                <span>TLS ms</span>
                <span>STATUS</span>
                <span>PORT</span>
                <span>{isFa ? "کپی" : "COPY"}</span>
              </div>

              {results.length === 0 ? (
                <div className="empty-state">
                  <div className="empty-icon">⌁</div>
                  <strong>
                    {isFa ? "هنوز نتیجه‌ای وجود ندارد" : "No scan results yet"}
                  </strong>
                  <p>
                    {isFa
                      ? "پس از شروع اسکن، نتایج در این قسمت نمایش داده می‌شوند."
                      : "Start a scan to see live TCP and TLS measurements."}
                  </p>
                </div>
              ) : (
                <div className="results-body">
                  {displayedResults.map((result, index) => (
                    <div
                      className="result-row results-grid"
                      key={`${result.ip}:${result.port}:${index}`}
                    >
                      <span className="ip-cell">
                        {getCountryFlagUrl(result.countryCode) ? (
                          <img
                            className="ip-country-flag"
                            src={getCountryFlagUrl(result.countryCode) ?? undefined}
                            alt={formatCountryName(result.countryCode, isFa)}
                            title={`${formatCountryName(result.countryCode, isFa)} (${result.countryCode})`}
                            loading="lazy"
                            decoding="async"
                          />
                        ) : (
                          <span
                            className="ip-country-unknown"
                            role="img"
                            title={isFa ? "کشور نامشخص" : "Unknown country"}
                            aria-label={isFa ? "کشور نامشخص" : "Unknown country"}
                          >
                            🌐
                          </span>
                        )}
                        <span className="ip-address">{result.ip}</span>
                      </span>
                      <span>{formatMs(result.tcpMs)}</span>
                      <span>{formatMs(result.tlsMs)}</span>

                      <span>
                        <span className={`result-status status-${result.status}`}>
                          {STATUS_TEXT[result.status][isFa ? "fa" : "en"]}
                        </span>
                      </span>

                      <span>{result.port}</span>

                      <span>
                        <button
                          type="button"
                          className="copy-button"
                          disabled={result.status !== "success"}
                          onClick={() => void copyIp(result.ip)}
                        >
                          {isFa ? "کپی IP" : "Copy IP"}
                        </button>
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </section>

        <footer className="footer">
          <span>© 2026 NexCFScanner</span>
          <span>{isFa ? "رایگان و متن‌باز" : "Free & Open Source"}</span>
        </footer>
      </main>
    </div>
  );
}

export default App;
