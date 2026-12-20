import {
  Fragment,
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import {
  AlertTriangle,
  Bell,
  Calendar,
  ChevronDown,
  ChevronUp,
  CircleHelp,
  Clock,
  Download,
  Eye,
  Filter,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
  X,
} from "lucide-react";
import { Panel } from "@/components/dashboard/Panel";
import type {
  Alert,
  AlertSearchParams,
  AlertSearchResponse,
  GroupBy,
  GroupedAlertsParams,
  GroupedAlertsResponse,
} from "@/components/types";
import {
  normalizeSeverity,
  severityLabel,
  type SeverityLevel,
} from "@/lib/logs";
import { AlertViewSwitcher } from "@/components/alerts/AlertViewSwitcher";
import { AlertGroupedViews } from "@/components/alerts/AlertGroupedViews";
import { AlertSummaryBar } from "@/components/alerts/AlertSummaryBar";
import { useAlertsQuery } from "@/hooks/useAlertsQuery";
import { useLiveAlertBuffer } from "@/hooks/useLiveAlertBuffer";
import { useAuth } from "@/contexts/AuthContext";
import { useSite } from "@/contexts/SiteContext";
import { API_ENDPOINTS } from "@/config";

type AlertStatus = "À traiter" | "Validée" | "Bloquée";
type SeverityFilter = "all" | SeverityLevel | "unknown";
type StatusFilter = "all" | AlertStatus;
type ViewMode = "detailed" | "by-ip" | "by-protocol" | "by-severity" | "by-type";
type EnrichedAlert = { alert: Alert; level: SeverityLevel | null; status: AlertStatus };

const PAGE_SIZE = 8;
const PAGE_SIZE_OPTIONS = [8, 25, 50, 100] as const;
const IP_DETAILS_PAGE_SIZE = 8;
const PROTOCOL_OPTIONS = ["TCP", "UDP", "ICMP", "UNKNOWN"] as const;

// Correspondance entre les libellés d'interface et les valeurs acceptées par l'API.
const STATUS_TO_API: Record<AlertStatus, string> = {
  Bloquée: "blocked",
  "À traiter": "pending",
  Validée: "unblocked",
};

function statusOf(alert: Alert): AlertStatus {
  if (alert.is_blocked) return "Bloquée";
  if (alert.validated_by_admin) return "Validée";
  return "À traiter";
}

function enrichAlert(alert: Alert): EnrichedAlert {
  return { alert, level: normalizeSeverity(alert.severity), status: statusOf(alert) };
}

function formatDate(value?: string) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return date.toLocaleString("fr-FR", {
    day: "2-digit",
    month: "2-digit",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    timeZoneName: "short",
  });
}

/** Date locale AAAA-MM-JJ d'un horodatage dans le fuseau du site. */
function dateKeyInZone(value: string | undefined, timeZone: string): string | null {
  if (!value) return null;
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return null;
  try {
    return new Intl.DateTimeFormat("en-CA", {
      timeZone,
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
    }).format(date);
  } catch {
    return date.toISOString().slice(0, 10);
  }
}

/** datetime-local est en heure locale ; l'API attend de l'UTC ISO 8601. */
function localInputToUtcIso(value: string): string | undefined {
  if (!value) return undefined;
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return undefined;
  return date.toISOString();
}

function SeverityBadge({ level }: { level: SeverityLevel | null }) {
  const Icon =
    level === "critique"
      ? ShieldX
      : level === "warning"
        ? AlertTriangle
        : level === "normal"
          ? ShieldCheck
          : CircleHelp;

  return (
    <span className="inline-flex items-center gap-1 rounded-sm border border-border px-2 py-0.5 text-[10px] font-bold uppercase text-foreground">
      <Icon className="h-3 w-3" aria-hidden="true" />
      {severityLabel(level)}
    </span>
  );
}

function StatusBadge({ status }: { status: AlertStatus }) {
  const Icon =
    status === "Bloquée" ? ShieldX : status === "Validée" ? ShieldCheck : Clock;

  return (
    <span className="inline-flex items-center gap-1 rounded-sm border border-border px-2 py-0.5 text-[10px] font-bold uppercase text-foreground">
      <Icon className="h-3 w-3" aria-hidden="true" />
      {status}
    </span>
  );
}

function SummaryCard({
  icon,
  label,
  value,
  note,
}: {
  icon: ReactNode;
  label: string;
  value: number;
  note: string;
}) {
  return (
    <Panel className="flex items-center justify-between gap-3 p-4">
      <div className="min-w-0">
        <p className="text-[10px] font-bold uppercase tracking-[0.12em] text-muted-foreground">
          {label}
        </p>
        <p className="mt-1 font-data-mono text-2xl font-semibold leading-none text-foreground">
          {value}
        </p>
        <p className="mt-1 truncate text-[10px] text-muted-foreground">{note}</p>
      </div>
      <span className="grid h-9 w-9 shrink-0 place-items-center rounded-md border border-border bg-muted text-foreground">
        {icon}
      </span>
    </Panel>
  );
}

function StatusFilterButton({
  active,
  label,
  count,
  onClick,
}: {
  active: boolean;
  label: string;
  count: number;
  onClick: () => void;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      aria-pressed={active}
      className={`rounded-sm px-2 py-1 text-[11px] font-semibold transition-colors ${
        active
          ? "bg-foreground text-background"
          : "text-muted-foreground hover:text-foreground"
      }`}
    >
      {label}
      <span className="ml-1 font-data-mono">{count}</span>
    </button>
  );
}

function ActiveFilterChip({
  label,
  onRemove,
}: {
  label: string;
  onRemove: () => void;
}) {
  return (
    <span className="inline-flex items-center gap-1 rounded-sm border border-border bg-background px-2 py-0.5 text-[10px] font-medium text-foreground">
      {label}
      <button
        type="button"
        onClick={onRemove}
        aria-label={`Retirer le filtre : ${label}`}
        className="text-muted-foreground hover:text-foreground"
      >
        <X className="h-3 w-3" />
      </button>
    </span>
  );
}

function SkeletonRows({ rows = 6 }: { rows?: number }) {
  return (
    <>
      {Array.from({ length: rows }).map((_, index) => (
        <tr key={index} className="border-b border-border/40" aria-hidden="true">
          <td className="px-3 py-2">
            <span className="block h-6 w-6 animate-pulse rounded-sm bg-muted" />
          </td>
          <td className="px-3 py-2">
            <span className="block h-3 w-10 animate-pulse rounded-sm bg-muted" />
          </td>
          <td className="px-3 py-2">
            <span className="block h-3 w-32 animate-pulse rounded-sm bg-muted" />
          </td>
          <td className="px-3 py-2">
            <span className="block h-3 w-16 animate-pulse rounded-sm bg-muted" />
          </td>
          <td className="px-3 py-2">
            <span className="block h-3 w-24 animate-pulse rounded-sm bg-muted" />
          </td>
          <td className="px-3 py-2">
            <span className="block h-3 w-36 animate-pulse rounded-sm bg-muted" />
          </td>
          <td className="px-3 py-2">
            <span className="block h-3 w-12 animate-pulse rounded-sm bg-muted" />
          </td>
          <td className="px-3 py-2">
            <span className="block h-3 w-16 animate-pulse rounded-sm bg-muted" />
          </td>
          <td className="px-3 py-2" />
        </tr>
      ))}
    </>
  );
}

interface AlertsProps {
  alerts: Alert[];
  onValidateBlock: (alertId: number, sourceIp: string) => void;
}

export default function Alerts({ alerts, onValidateBlock }: AlertsProps) {
  const { token } = useAuth();
  const { today, timezone } = useSite();

  // --- Date de la page : jour local du site (D9) ---
  const [selectedDate, setSelectedDate] = useState<string>(today);
  const previousTodayRef = useRef<string>(today);
  useEffect(() => {
    if (previousTodayRef.current !== today) {
      // Passage à minuit : si l'utilisateur suivait « aujourd'hui », on bascule.
      if (selectedDate === previousTodayRef.current) setSelectedDate(today);
      previousTodayRef.current = today;
    }
  }, [today, selectedDate]);
  const isToday = selectedDate === today;

  // --- Sections repliables ---
  const [filtersOpen, setFiltersOpen] = useState(true);
  const [ipSectionOpen, setIpSectionOpen] = useState(false);

  // --- Statistiques serveur de la journée sélectionnée (D4) ---
  const [dailyStats, setDailyStats] = useState<{
    date: string;
    total: number;
    critical: number;
    blocked: number;
    pending: number;
  } | null>(null);

  const fetchDailyStats = useCallback(async () => {
    if (!token) return;
    try {
      const res = await fetch(
        `${API_ENDPOINTS.ALERTS.DAILY_STATS}?date=${encodeURIComponent(selectedDate)}`,
        { headers: { Authorization: `Bearer ${token}` } },
      );
      if (!res.ok) return;
      const data = await res.json();
      setDailyStats({
        date: data.date ?? selectedDate,
        total: Number(data.total ?? 0),
        critical: Number(data.critical ?? 0),
        blocked: Number(data.blocked ?? 0),
        pending: Number(data.pending ?? 0),
      });
    } catch {
      // Statistiques indisponibles : repli sur les compteurs locaux.
    }
  }, [token, selectedDate]);

  useEffect(() => {
    void fetchDailyStats();
  }, [fetchDailyStats]);

  // --- État local des filtres ---
  const [qInput, setQInput] = useState("");
  const [debouncedQ, setDebouncedQ] = useState("");
  const [ipFilter, setIpFilter] = useState("");
  const [protocol, setProtocol] = useState("");
  const [severity, setSeverity] = useState<SeverityFilter>("all");
  const [status, setStatus] = useState<StatusFilter>("all");
  const [since, setSince] = useState("");
  const [until, setUntil] = useState("");
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState<number>(PAGE_SIZE);
  const [expandedId, setExpandedId] = useState<number | null>(null);
  const [viewMode, setViewMode] = useState<ViewMode>("detailed");

  // --- État pour les vues groupées (détail IP) ---
  const [expandedIp, setExpandedIp] = useState<string | null>(null);
  const [ipDetails, setIpDetails] = useState<Alert[]>([]);
  const [ipDetailsTotal, setIpDetailsTotal] = useState(0);
  const [ipDetailsPage, setIpDetailsPage] = useState(1);
  const [ipDetailsLoading, setIpDetailsLoading] = useState(false);

  // --- Anti-rebond 300 ms sur la recherche texte ---
  useEffect(() => {
    const timer = setTimeout(() => setDebouncedQ(qInput), 300);
    return () => clearTimeout(timer);
  }, [qInput]);

  // --- Buffer temps réel (ignoré en affichage hors « aujourd'hui » ; les
  // alertes restent stockées côté serveur et réapparaissent au retour) ---
  const liveSourceAlerts = isToday ? alerts : [];
  const liveBuffer = useLiveAlertBuffer(liveSourceAlerts);
  const [frozenAlerts, setFrozenAlerts] = useState<Alert[]>(liveSourceAlerts);
  useEffect(() => {
    if (!liveBuffer.isPaused) {
      setFrozenAlerts(liveSourceAlerts);
    }
  }, [liveSourceAlerts, liveBuffer.isPaused]);
  const sourceAlerts = liveBuffer.isPaused ? frozenAlerts : liveSourceAlerts;

  // Rafraîchir les compteurs serveur quand de nouvelles alertes arrivent (jour courant).
  useEffect(() => {
    if (!token || !isToday) return;
    const timer = setTimeout(() => void fetchDailyStats(), 900);
    return () => clearTimeout(timer);
  }, [alerts, token, isToday, fetchDailyStats]);

  // --- Paramètres API communs ---
  const severityForApi =
    severity !== "all" && severity !== "unknown" ? severity : undefined;
  const sinceUtc = localInputToUtcIso(since);
  const untilUtc = localInputToUtcIso(until);
  const serverFilterSupported = severity !== "unknown";

  const searchParams: AlertSearchParams = useMemo(
    () => ({
      limit: pageSize,
      offset: (page - 1) * pageSize,
      q: debouncedQ.trim() || undefined,
      ip: ipFilter.trim() || undefined,
      protocol: protocol || undefined,
      severity: severityForApi,
      status: status !== "all" ? STATUS_TO_API[status] : undefined,
      since: sinceUtc,
      until: untilUtc,
      date: selectedDate,
    }),
    [
      page,
      pageSize,
      debouncedQ,
      ipFilter,
      protocol,
      severityForApi,
      status,
      sinceUtc,
      untilUtc,
      selectedDate,
    ],
  );

  const groupBy: GroupBy =
    viewMode === "by-ip"
      ? "ip"
      : viewMode === "by-protocol"
        ? "protocol"
        : viewMode === "by-severity"
          ? "severity"
          : "type";

  const groupedParams: GroupedAlertsParams = useMemo(
    () => ({
      by: groupBy,
      limit: pageSize,
      offset: (page - 1) * pageSize,
      q: debouncedQ.trim() || undefined,
      ip: ipFilter.trim() || undefined,
      protocol: protocol || undefined,
      severity: severityForApi,
      status: status !== "all" ? STATUS_TO_API[status] : undefined,
      since: sinceUtc,
      until: untilUtc,
      date: selectedDate,
    }),
    [
      groupBy,
      page,
      pageSize,
      debouncedQ,
      ipFilter,
      protocol,
      severityForApi,
      status,
      sinceUtc,
      untilUtc,
      selectedDate,
    ],
  );

  const isDetailedView = viewMode === "detailed";
  const isGroupedView = !isDetailedView;

  const {
    data: searchData,
    loading: searchLoading,
    error: searchError,
    refetch: refetchSearch,
  } = useAlertsQuery<AlertSearchResponse>({
    token,
    mode: "detailed",
    params: searchParams,
    enabled: isDetailedView && serverFilterSupported,
  });

  const {
    data: groupedData,
    loading: groupedLoading,
    error: groupedError,
    refetch: refetchGrouped,
  } = useAlertsQuery<GroupedAlertsResponse>({
    token,
    mode: "grouped",
    params: groupedParams,
    enabled: isGroupedView && serverFilterSupported,
  });

  // --- Repli local sur les alertes reçues (100 dernières) ---
  const localEnriched = useMemo(
    () => sourceAlerts.map(enrichAlert),
    [sourceAlerts],
  );

  const filtered = useMemo(() => {
    const needle = debouncedQ.trim().toLowerCase();
    const ipNeedle = ipFilter.trim().toLowerCase();
    return localEnriched.filter(({ alert, level, status: alertStatus }) => {
      const haystack =
        `${alert.id} ${alert.source_ip} ${alert.destination_ip} ${alert.alert_type} ${alert.description} ${alert.protocol}`.toLowerCase();
      const matchesQuery = needle === "" || haystack.includes(needle);
      const matchesIp =
        ipNeedle === "" || alert.source_ip.toLowerCase().includes(ipNeedle);
      const matchesProtocol =
        protocol === "" ||
        (alert.protocol || "").toUpperCase() === protocol.toUpperCase();
      const matchesSeverity =
        severity === "all" ||
        (severity === "unknown" ? level === null : level === severity);
      const matchesStatus = status === "all" || alertStatus === status;
      const matchesSince =
        !since || (alert.timestamp && new Date(alert.timestamp) >= new Date(since));
      const matchesUntil =
        !until || (alert.timestamp && new Date(alert.timestamp) <= new Date(until));
      const matchesDate =
        dateKeyInZone(alert.timestamp, timezone) === selectedDate;
      return (
        matchesQuery &&
        matchesIp &&
        matchesProtocol &&
        matchesSeverity &&
        matchesStatus &&
        matchesSince &&
        matchesUntil &&
        matchesDate
      );
    });
  }, [localEnriched, debouncedQ, ipFilter, protocol, severity, status, since, until, selectedDate, timezone]);

  // --- Vue détaillée : serveur si disponible, sinon repli local ---
  const detailedDegraded = !token || Boolean(searchError) || !serverFilterSupported;
  const serverDetailedOk = Boolean(searchData) && !searchError && Boolean(token) && serverFilterSupported;
  const detailedItems: EnrichedAlert[] = serverDetailedOk && searchData
    ? searchData.items.map(enrichAlert)
    : filtered.slice((page - 1) * pageSize, page * pageSize);
  const detailedTotal =
    serverDetailedOk && searchData ? searchData.total : filtered.length;
  const detailedLoading = isDetailedView && searchLoading;

  // --- Vues groupées : serveur si disponible, sinon repli local ---
  const groupedDegraded = !token || Boolean(groupedError) || !serverFilterSupported;
  const serverGroupedOk = Boolean(groupedData) && !groupedError && Boolean(token) && serverFilterSupported;
  const groupedTotalGroups =
    serverGroupedOk && groupedData ? groupedData.total_groups : 1;
  const groupedLoadingActive = isGroupedView && groupedLoading;

  // --- Pagination ---
  const currentTotal = isDetailedView ? detailedTotal : groupedTotalGroups;
  const pageCount = Math.max(1, Math.ceil(currentTotal / pageSize));
  const currentPage = Math.min(page, pageCount);
  const start = (currentPage - 1) * pageSize;
  const detailedVisible =
    serverDetailedOk && searchData
      ? detailedItems
      : filtered.slice((currentPage - 1) * pageSize, currentPage * pageSize);

  useEffect(() => {
    setPage(1);
  }, [debouncedQ, ipFilter, protocol, severity, status, since, until, viewMode, pageSize, selectedDate]);

  useEffect(() => {
    if (page > pageCount) setPage(pageCount);
  }, [page, pageCount]);

  useEffect(() => {
    function closeDetail(event: KeyboardEvent) {
      if (event.key === "Escape") {
        setExpandedId(null);
        setExpandedIp(null);
      }
    }
    window.addEventListener("keydown", closeDetail);
    return () => window.removeEventListener("keydown", closeDetail);
  }, []);

  // --- Compteurs des cartes : définitions D4 calculées côté serveur ---
  const localTotal = localEnriched.length;
  const localCritical = localEnriched.filter((item) => item.level === "critique").length;
  const localBlocked = localEnriched.filter((item) => item.status === "Bloquée").length;
  const localPending = localEnriched.filter((item) => item.status === "À traiter").length;
  const statsForDay = dailyStats?.date === selectedDate ? dailyStats : null;
  const total = statsForDay ? statsForDay.total : localTotal;
  const criticalCount = statsForDay ? statsForDay.critical : localCritical;
  const blockedCount = statsForDay ? statsForDay.blocked : localBlocked;
  const pendingCount = statsForDay ? statsForDay.pending : localPending;
  const validatedCount = localEnriched.filter((item) => item.status === "Validée").length;

  const filtersActive =
    selectedDate !== today ||
    qInput.trim() !== "" ||
    debouncedQ.trim() !== "" ||
    ipFilter.trim() !== "" ||
    protocol !== "" ||
    severity !== "all" ||
    status !== "all" ||
    since !== "" ||
    until !== "";

  const resetFilters = () => {
    setSelectedDate(today);
    setQInput("");
    setDebouncedQ("");
    setIpFilter("");
    setProtocol("");
    setSeverity("all");
    setStatus("all");
    setSince("");
    setUntil("");
    setPage(1);
  };

  const activeFilters = useMemo(() => {
    const list: Array<{ label: string; onRemove: () => void }> = [];
    if (selectedDate !== today) {
      list.push({
        label: `Jour : ${selectedDate}`,
        onRemove: () => setSelectedDate(today),
      });
    }
    if (debouncedQ.trim()) {
      list.push({
        label: `Recherche : "${debouncedQ.trim()}"`,
        onRemove: () => {
          setQInput("");
          setDebouncedQ("");
        },
      });
    }
    if (ipFilter.trim()) {
      list.push({ label: `IP : ${ipFilter.trim()}`, onRemove: () => setIpFilter("") });
    }
    if (protocol) {
      list.push({ label: `Protocole : ${protocol}`, onRemove: () => setProtocol("") });
    }
    if (severity !== "all") {
      list.push({
        label: `Sévérité : ${severity === "unknown" ? "Non classé" : severity}`,
        onRemove: () => setSeverity("all"),
      });
    }
    if (status !== "all") {
      list.push({ label: `Statut : ${status}`, onRemove: () => setStatus("all") });
    }
    if (since) {
      list.push({ label: `Depuis : ${since.replace("T", " ")}`, onRemove: () => setSince("") });
    }
    if (until) {
      list.push({ label: `Jusqu'à : ${until.replace("T", " ")}`, onRemove: () => setUntil("") });
    }
    return list;
  }, [debouncedQ, ipFilter, protocol, severity, status, since, until, selectedDate, today]);

  // --- Export CSV (ce qui est affiché ; en vue groupée : alertes locales filtrées) ---
  const csvRows: EnrichedAlert[] = isDetailedView ? detailedVisible : filtered;
  const exportCsv = () => {
    const header = [
      "ID",
      "Horodatage",
      "Sévérité",
      "Statut",
      "Type",
      "Source",
      "Destination",
      "Protocole",
      "Description",
      "Occurrences",
      "Bloquée",
      "Validée",
    ];
    const rows = csvRows.map(({ alert, level, status: alertStatus }) => [
      alert.id,
      formatDate(alert.timestamp),
      severityLabel(level),
      alertStatus,
      alert.alert_type ?? "",
      alert.source_ip ?? "",
      alert.destination_ip ?? "",
      alert.protocol ?? "",
      alert.description ?? "",
      alert.event_count ?? "",
      alert.is_blocked ? "Oui" : "Non",
      alert.validated_by_admin ? "Oui" : "Non",
    ]);
    const csv = [header, ...rows]
      .map((row) =>
        row
          .map((cell: string | number) => `"${String(cell ?? "").replace(/"/g, '""')}"`)
          .join(";"),
      )
      .join("\n");
    const blob = new Blob(["\ufeff" + csv], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `alertes-${new Date().toISOString().slice(0, 10)}.csv`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  };

  // --- Drill-down depuis les vues groupées ---
  const handleDrillDown = useCallback(({ key, value }: { key: string; value: string }) => {
    setViewMode("detailed");
    switch (key) {
      case "ip":
        setIpFilter(value);
        break;
      case "protocol": {
        const upper = value.toUpperCase();
        if ((PROTOCOL_OPTIONS as readonly string[]).includes(upper)) {
          setProtocol(upper);
        } else {
          setQInput(value);
          setDebouncedQ(value);
        }
        break;
      }
      case "severity": {
        const level = normalizeSeverity(value);
        setSeverity(level ?? "unknown");
        break;
      }
      case "type":
      default:
        setQInput(value);
        setDebouncedQ(value);
        break;
    }
    setPage(1);
  }, []);

  // --- Détail d'une IP (alertes paginées via /alerts/search?ip=) ---
  useEffect(() => {
    if (!expandedIp) {
      setIpDetails([]);
      setIpDetailsTotal(0);
      return;
    }
    let active = true;
    const controller = new AbortController();
    const load = async () => {
      if (!token) {
        const local = sourceAlerts.filter((alert) => alert.source_ip === expandedIp);
        setIpDetails(local);
        setIpDetailsTotal(local.length);
        return;
      }
      setIpDetailsLoading(true);
      try {
        const url = `${API_ENDPOINTS.ALERTS.SEARCH}?ip=${encodeURIComponent(expandedIp)}&limit=${IP_DETAILS_PAGE_SIZE}&offset=${(ipDetailsPage - 1) * IP_DETAILS_PAGE_SIZE}&date=${encodeURIComponent(selectedDate)}`;
        const response = await fetch(url, {
          headers: { Authorization: `Bearer ${token}` },
          signal: controller.signal,
        });
        if (!response.ok) throw new Error(`Erreur HTTP ${response.status}`);
        const data = (await response.json()) as AlertSearchResponse;
        if (!active) return;
        setIpDetails(data.items || []);
        setIpDetailsTotal(data.total || 0);
      } catch {
        if (!active) return;
        const local = sourceAlerts.filter((alert) => alert.source_ip === expandedIp);
        setIpDetails(local);
        setIpDetailsTotal(local.length);
      } finally {
        if (active) setIpDetailsLoading(false);
      }
    };
    void load();
    return () => {
      active = false;
      controller.abort();
    };
  }, [expandedIp, ipDetailsPage, token, sourceAlerts, selectedDate]);

  const handleToggleIpExpand = useCallback((ip: string | null) => {
    setExpandedIp(ip);
    setIpDetailsPage(1);
  }, []);

  // --- Pause / reprise du temps réel ---
  const refetchCurrent = useCallback(() => {
    if (isDetailedView) {
      void refetchSearch();
    } else {
      void refetchGrouped();
    }
  }, [isDetailedView, refetchSearch, refetchGrouped]);

  const handleResume = useCallback(() => {
    liveBuffer.resume();
    setFrozenAlerts(liveSourceAlerts);
    refetchCurrent();
    void fetchDailyStats();
  }, [liveBuffer, liveSourceAlerts, refetchCurrent, fetchDailyStats]);

  const handleTogglePause = useCallback(() => {
    if (liveBuffer.isPaused) {
      handleResume();
    } else {
      liveBuffer.togglePause();
    }
  }, [liveBuffer, handleResume]);

  const handleRetry = useCallback(() => {
    if (isDetailedView) {
      void refetchSearch();
    } else {
      void refetchGrouped();
    }
  }, [isDetailedView, refetchSearch, refetchGrouped]);

  const degraded = isDetailedView ? detailedDegraded : groupedDegraded;

  // --- Rendu ---
  return (
    <div className="flex min-w-0 flex-col gap-4 p-4 sm:p-6 lg:px-[30px] lg:py-[28px]">
      {/* En-tête de page */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <p className="text-[10px] font-bold uppercase tracking-[0.14em] text-muted-foreground">
            Centre de détection
          </p>
          <h2 className="mt-1 text-2xl font-semibold tracking-[-0.02em] text-foreground">
            Alertes de sécurité
          </h2>
          <p className="mt-1 text-[11px] text-muted-foreground">
            Analysez, qualifiez et traitez les événements détectés par Snort.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2 self-start sm:self-auto">
          <div className="flex items-center gap-1.5 rounded-[4px] border border-border bg-background px-2 py-1.5 text-[11px] text-muted-foreground">
            <Calendar className="h-3.5 w-3.5" aria-hidden="true" />
            <label className="flex items-center gap-1.5 font-semibold">
              Jour
              <input
                type="date"
                value={selectedDate}
                max={today}
                onChange={(event) =>
                  setSelectedDate(event.target.value || today)
                }
                aria-label="Choisir le jour affiché"
                className="rounded-sm border border-input bg-background px-1.5 py-0.5 text-[11px] font-normal text-foreground"
              />
            </label>
            <span className="hidden sm:inline">({timezone})</span>
          </div>
          {!isToday && (
            <button
              type="button"
              onClick={() => setSelectedDate(today)}
              className="rounded-[4px] border border-border bg-background px-2 py-1.5 text-[11px] font-semibold text-foreground transition-colors hover:bg-muted"
            >
              Aujourd&apos;hui
            </button>
          )}
          <button
            type="button"
            onClick={exportCsv}
            disabled={csvRows.length === 0}
            className="inline-flex items-center gap-2 rounded-[4px] border border-border bg-background px-3 py-2 text-xs font-semibold text-foreground transition-colors hover:bg-muted disabled:opacity-60"
          >
            <Download className="h-4 w-4" aria-hidden="true" />
            Exporter CSV
          </button>
        </div>
      </div>

      {/* Cartes de synthèse */}
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <SummaryCard
          icon={<Bell className="h-4 w-4" aria-hidden="true" />}
          label="Alertes totales"
          value={total}
          note={
            statsForDay
              ? isToday
                ? `Jour en cours · ${timezone}`
                : `Journée du ${selectedDate}`
              : "Historique + flux temps réel (local)"
          }
        />
        <SummaryCard
          icon={<ShieldAlert className="h-4 w-4" aria-hidden="true" />}
          label="Critiques"
          value={criticalCount}
          note="Sévérité normalisée (serveur)"
        />
        <SummaryCard
          icon={<ShieldX className="h-4 w-4" aria-hidden="true" />}
          label="Bloquées"
          value={blockedCount}
          note="is_blocked = vrai (serveur)"
        />
        <SummaryCard
          icon={<Clock className="h-4 w-4" aria-hidden="true" />}
          label="À traiter"
          value={pendingCount}
          note="Non bloquée et non validée"
        />
      </div>

      {/* Bandeau temps réel + filtre */}
      <div className="flex flex-col gap-3">
        <AlertSummaryBar
          topIPs={liveBuffer.topIPs}
          activeIPCount={liveBuffer.activeIPCount}
          totalNewAlerts={liveBuffer.totalNewAlerts}
          pendingCount={liveBuffer.pendingCount}
          isPaused={liveBuffer.isPaused}
          onTogglePause={handleTogglePause}
          onResume={handleResume}
        />

        {!isToday && (
          <div className="rounded-md border border-border bg-muted/40 px-3 py-2 text-[11px] text-foreground">
            Consultation de l&apos;historique du{" "}
            <span className="font-data-mono">{selectedDate}</span>. Le flux
            temps réel est ignoré à l&apos;affichage ; les alertes restent
            enregistrées et réapparaissent au retour sur Aujourd&apos;hui.
          </div>
        )}

        {/* Indicateur de mode dégradé / données partielles */}
        {degraded && (
          <div
            role="alert"
            className="flex flex-col gap-2 rounded-md border border-border bg-muted/40 px-3 py-2 text-[11px] text-foreground sm:flex-row sm:items-center sm:justify-between"
          >
            <span>
              <span className="mr-2 inline-flex items-center rounded-sm border border-border bg-background px-1.5 py-0.5 text-[10px] font-bold uppercase tracking-wider text-foreground">
                Mode dégradé
              </span>
              Données partielles : 100 dernières alertes seulement
              {!token
                ? " (session requise)"
                : severity === "unknown"
                  ? " (filtre « Non classé » appliqué localement)"
                  : ""}
            </span>
            <button
              type="button"
              onClick={handleRetry}
              className="inline-flex items-center gap-1 self-start rounded-sm border border-border bg-background px-2 py-1 text-[11px] font-semibold text-foreground transition-colors hover:bg-muted sm:self-auto"
            >
              <RefreshCw className="h-3 w-3" aria-hidden="true" />
              Réessayer
            </button>
          </div>
        )}

        {/* Barre de filtres */}
        <div className="flex min-w-0 flex-col gap-3 rounded-md border border-border bg-card p-3">
          <div className="flex min-w-0 flex-col gap-2 lg:flex-row lg:items-center lg:gap-3">
            <div className="flex min-w-0 items-center gap-2 rounded-sm border border-input bg-background px-3 py-1.5 lg:max-w-md lg:flex-1">
              <Search className="h-3.5 w-3.5 text-muted-foreground" aria-hidden="true" />
              <input
                type="search"
                value={qInput}
                onChange={(event) => setQInput(event.target.value)}
                placeholder="Rechercher par ID, IP, type, description..."
                aria-label="Rechercher une alerte"
                className="w-full min-w-0 border-none bg-transparent text-xs text-foreground outline-none placeholder:text-muted-foreground"
              />
            </div>
            <AlertViewSwitcher value={viewMode} onChange={setViewMode} />
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => setFiltersOpen((value) => !value)}
              aria-expanded={filtersOpen}
              className="inline-flex items-center gap-1 rounded-sm border border-border bg-background px-2 py-1 text-[11px] font-semibold text-foreground transition-colors hover:bg-muted"
            >
              {filtersOpen ? (
                <ChevronUp className="h-3.5 w-3.5" aria-hidden="true" />
              ) : (
                <ChevronDown className="h-3.5 w-3.5" aria-hidden="true" />
              )}
              Recherches et filtres
            </button>
            <button
              type="button"
              onClick={() => setIpSectionOpen((value) => !value)}
              aria-expanded={ipSectionOpen}
              className="inline-flex items-center gap-1 rounded-sm border border-border bg-background px-2 py-1 text-[11px] font-semibold text-foreground transition-colors hover:bg-muted"
            >
              {ipSectionOpen ? (
                <ChevronUp className="h-3.5 w-3.5" aria-hidden="true" />
              ) : (
                <ChevronDown className="h-3.5 w-3.5" aria-hidden="true" />
              )}
              Filtre IP{ipFilter.trim() ? ` : ${ipFilter.trim()}` : ""}
            </button>
          </div>

          {filtersOpen && (
          <div className="flex min-w-0 flex-col gap-2 xl:flex-row xl:flex-wrap xl:items-center xl:gap-3">
            {/* Filtre IP */}
            {ipSectionOpen && (
            <label className="flex items-center gap-1.5 text-[11px] font-semibold text-muted-foreground">
              IP
              <input
                type="text"
                value={ipFilter}
                onChange={(event) => setIpFilter(event.target.value)}
                placeholder="Adresse source"
                aria-label="Filtrer par adresse IP"
                className="w-32 rounded-sm border border-input bg-background px-2 py-1 font-data-mono text-[11px] font-normal text-foreground"
              />
            </label>
            )}

            {/* Filtre protocole */}
            <label className="flex items-center gap-1.5 text-[11px] font-semibold text-muted-foreground">
              Protocole
              <select
                value={protocol}
                onChange={(event) => setProtocol(event.target.value)}
                aria-label="Filtrer par protocole"
                className="rounded-sm border border-input bg-background px-2 py-1 text-[11px] text-foreground"
              >
                <option value="">Tous</option>
                {PROTOCOL_OPTIONS.map((item) => (
                  <option key={item} value={item}>
                    {item}
                  </option>
                ))}
              </select>
            </label>

            <label className="flex items-center gap-1.5 text-[11px] font-semibold text-muted-foreground">
              Sévérité
              <select
                value={severity}
                onChange={(event) => setSeverity(event.target.value as SeverityFilter)}
                className="rounded-sm border border-input bg-background px-2 py-1 text-[11px] text-foreground"
              >
                <option value="all">Toutes</option>
                <option value="critique">Critique</option>
                <option value="warning">Info / Warning</option>
                <option value="normal">Normal</option>
                <option value="unknown">Non classé</option>
              </select>
            </label>

            <div
              role="group"
              aria-label="Filtrer par statut"
              className="flex flex-wrap items-center gap-0.5 rounded-sm border border-border bg-background p-0.5"
            >
              <StatusFilterButton active={status === "all"} label="Toutes" count={total} onClick={() => setStatus("all")} />
              <StatusFilterButton active={status === "À traiter"} label="À traiter" count={pendingCount} onClick={() => setStatus("À traiter")} />
              <StatusFilterButton active={status === "Validée"} label="Validée" count={validatedCount} onClick={() => setStatus("Validée")} />
              <StatusFilterButton active={status === "Bloquée"} label="Bloquée" count={blockedCount} onClick={() => setStatus("Bloquée")} />
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <label className="flex items-center gap-1.5 text-[11px] font-semibold text-muted-foreground">
                <Calendar className="h-3.5 w-3.5" aria-hidden="true" />
                Depuis
                <input
                  type="datetime-local"
                  value={since}
                  onChange={(event) => setSince(event.target.value)}
                  className="rounded-sm border border-input bg-background px-2 py-1 text-[11px] text-foreground"
                />
              </label>
              <label className="flex items-center gap-1.5 text-[11px] font-semibold text-muted-foreground">
                Jusqu&apos;à
                <input
                  type="datetime-local"
                  value={until}
                  onChange={(event) => setUntil(event.target.value)}
                  className="rounded-sm border border-input bg-background px-2 py-1 text-[11px] text-foreground"
                />
              </label>
            </div>

            {isDetailedView && (
              <label className="flex items-center gap-1.5 text-[11px] font-semibold text-muted-foreground">
                Par page
                <select
                  value={pageSize}
                  onChange={(event) => setPageSize(Number(event.target.value))}
                  className="rounded-sm border border-input bg-background px-2 py-1 text-[11px] text-foreground"
                >
                  {PAGE_SIZE_OPTIONS.map((size) => (
                    <option key={size} value={size}>
                      {size}
                    </option>
                  ))}
                </select>
              </label>
            )}

            {filtersActive && (
              <button
                type="button"
                onClick={resetFilters}
                className="rounded-sm border border-border bg-background px-2 py-1 text-[11px] font-semibold text-foreground transition-colors hover:bg-muted"
              >
                Réinitialiser les filtres
              </button>
            )}
          </div>
          )}

          {/* Pastilles des filtres actifs */}
          {activeFilters.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5 text-[10px]">
              <Filter className="h-3.5 w-3.5 text-muted-foreground" aria-hidden="true" />
              {activeFilters.map((filter) => (
                <ActiveFilterChip
                  key={filter.label}
                  label={filter.label}
                  onRemove={filter.onRemove}
                />
              ))}
              <button
                type="button"
                onClick={resetFilters}
                className="rounded-sm px-2 py-1 text-[11px] font-semibold text-muted-foreground underline-offset-2 hover:text-foreground hover:underline"
              >
                Tout réinitialiser
              </button>
            </div>
          )}
        </div>
      </div>

      {/* Contenu principal */}
      {isDetailedView ? (
        <div className="min-w-0 overflow-hidden rounded-md border border-border bg-card">
          <div className="overflow-x-auto">
            <table
              className="w-full min-w-[900px] border-collapse text-[11px]"
              aria-label="Alertes de sécurité"
            >
              <thead>
                <tr className="border-b border-border bg-muted text-[10px] uppercase tracking-wider text-muted-foreground">
                  <th className="w-10 px-3 py-2" />
                  <th className="px-3 py-2 text-left">ID</th>
                  <th className="px-3 py-2 text-left">Horodatage</th>
                  <th className="px-3 py-2 text-left">Sévérité</th>
                  <th className="px-3 py-2 text-left">Type</th>
                  <th className="px-3 py-2 text-left">Source → Destination</th>
                  <th className="px-3 py-2 text-left">Protocole</th>
                  <th className="px-3 py-2 text-left">Statut</th>
                  <th className="px-3 py-2 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border/40">
                {detailedLoading && !searchData ? (
                  <SkeletonRows />
                ) : detailedVisible.length === 0 ? (
                  <tr className="border-border">
                    <td
                      colSpan={9}
                      className="h-24 text-center font-data-mono text-xs italic text-muted-foreground"
                    >
                      {filtersActive ? (
                        <span className="inline-flex flex-col items-center gap-2">
                          Aucune alerte ne correspond à ces filtres.
                          <button
                            type="button"
                            onClick={resetFilters}
                            className="rounded-sm border border-border bg-background px-2 py-1 text-[11px] font-semibold not-italic text-foreground transition-colors hover:bg-muted"
                          >
                            Réinitialiser les filtres
                          </button>
                        </span>
                      ) : (
                        "Aucune alerte chargée pour le moment."
                      )}
                    </td>
                  </tr>
                ) : (
                  detailedVisible.map(({ alert, level, status: alertStatus }) => {
                    const expanded = expandedId === alert.id;
                    return (
                      <Fragment key={alert.id}>
                        <tr className="transition-colors hover:bg-muted/50">
                          <td className="px-3 py-2">
                            <button
                              type="button"
                              onClick={() => setExpandedId(expanded ? null : alert.id)}
                              aria-expanded={expanded}
                              aria-controls={`alert-detail-${alert.id}`}
                              aria-label={`${expanded ? "Replier" : "Déplier"} l'alerte ${alert.id}`}
                              className="grid h-6 w-6 place-items-center rounded-sm border border-border text-foreground transition-colors hover:bg-muted"
                            >
                              {expanded ? (
                                <ChevronUp className="h-3.5 w-3.5" />
                              ) : (
                                <ChevronDown className="h-3.5 w-3.5" />
                              )}
                            </button>
                          </td>
                          <td className="px-3 py-2 font-data-mono text-foreground">
                            #{alert.id}
                          </td>
                          <td className="px-3 py-2 text-secondary-foreground">
                            {formatDate(alert.timestamp)}
                          </td>
                          <td className="px-3 py-2">
                            <SeverityBadge level={level} />
                          </td>
                          <td className="px-3 py-2 text-foreground">
                            {alert.alert_type || "—"}
                          </td>
                          <td className="px-3 py-2 font-data-mono text-secondary-foreground">
                            {alert.source_ip} → {alert.destination_ip}
                          </td>
                          <td className="px-3 py-2 text-secondary-foreground">
                            {alert.protocol || "—"}
                          </td>
                          <td className="px-3 py-2">
                            <StatusBadge status={alertStatus} />
                          </td>
                          <td className="px-3 py-2 text-right">
                            <div className="flex items-center justify-end gap-1.5">
                              <button
                                type="button"
                                onClick={() => setExpandedId(expanded ? null : alert.id)}
                                aria-expanded={expanded}
                                aria-controls={`alert-detail-${alert.id}`}
                                className="inline-flex items-center gap-1 rounded-sm border border-border px-2 py-1 text-[10px] font-bold uppercase text-foreground transition-colors hover:bg-muted"
                              >
                                <Eye className="h-3 w-3" aria-hidden="true" />
                                {expanded ? "Fermer" : "Analyser"}
                              </button>
                              {alert.is_blocked ? (
                                <span className="text-[10px] font-semibold uppercase text-muted-foreground">
                                  Hôte bloqué
                                </span>
                              ) : (
                                <button
                                  type="button"
                                  onClick={() =>
                                    onValidateBlock(alert.id, alert.source_ip)
                                  }
                                  aria-label={`Bloquer l'hôte ${alert.source_ip}`}
                                  className="rounded-sm border border-border px-2 py-1 text-[10px] font-bold uppercase text-foreground transition-colors hover:bg-muted"
                                >
                                  Bloquer
                                </button>
                              )}
                            </div>
                          </td>
                        </tr>

                        {expanded && (
                          <tr id={`alert-detail-${alert.id}`} className="bg-muted/30">
                            <td colSpan={9} className="px-4 py-3">
                              <div className="mb-3">
                                <h3 className="text-xs font-semibold text-foreground">
                                  Analyse de l&apos;alerte #{alert.id}
                                </h3>
                                <p className="mt-0.5 text-[11px] text-muted-foreground">
                                  {alert.alert_type || "Type inconnu"} ·{" "}
                                  {alert.protocol || "protocole inconnu"} ·{" "}
                                  {severityLabel(level)} · {alert.event_count ?? 0}{" "}
                                  occurrence(s)
                                </p>
                              </div>
                              <dl className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
                                <div>
                                  <dt className="text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">
                                    Source
                                  </dt>
                                  <dd className="mt-0.5 font-data-mono text-xs text-foreground">
                                    {alert.source_ip || "—"}
                                  </dd>
                                </div>
                                <div>
                                  <dt className="text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">
                                    Destination
                                  </dt>
                                  <dd className="mt-0.5 font-data-mono text-xs text-foreground">
                                    {alert.destination_ip || "—"}
                                  </dd>
                                </div>
                                <div>
                                  <dt className="text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">
                                    Ports
                                  </dt>
                                  <dd className="mt-0.5 font-data-mono text-xs text-foreground">
                                    {alert.source_port ?? "—"} →{" "}
                                    {alert.destination_port ?? "—"}
                                  </dd>
                                </div>
                                <div>
                                  <dt className="text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">
                                    Protocole
                                  </dt>
                                  <dd className="mt-0.5 text-xs text-foreground">
                                    {alert.protocol || "—"}
                                  </dd>
                                </div>
                                <div>
                                  <dt className="text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">
                                    Occurrences
                                  </dt>
                                  <dd className="mt-0.5 font-data-mono text-xs text-foreground">
                                    {alert.event_count ?? "—"}
                                  </dd>
                                </div>
                                <div>
                                  <dt className="text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">
                                    Bloquée
                                  </dt>
                                  <dd className="mt-0.5 text-xs text-foreground">
                                    {alert.is_blocked ? "Oui" : "Non"}
                                  </dd>
                                </div>
                                <div>
                                  <dt className="text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">
                                    Validation admin
                                  </dt>
                                  <dd className="mt-0.5 text-xs text-foreground">
                                    {alert.validated_by_admin ? "Oui" : "Non"}
                                  </dd>
                                </div>
                                <div>
                                  <dt className="text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">
                                    Type
                                  </dt>
                                  <dd className="mt-0.5 text-xs text-foreground">
                                    {alert.alert_type || "—"}
                                  </dd>
                                </div>
                                <div>
                                  <dt className="text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">
                                    Blocage manuel
                                  </dt>
                                  <dd className="mt-0.5 text-xs text-foreground">
                                    {alert.is_manual_block ? "Oui" : "Non"}
                                  </dd>
                                </div>
                                <div>
                                  <dt className="text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">
                                    PPS
                                  </dt>
                                  <dd className="mt-0.5 font-data-mono text-xs text-foreground">
                                    {alert.pps ?? "—"}
                                  </dd>
                                </div>
                                <div>
                                  <dt className="text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">
                                    Sévérité brute
                                  </dt>
                                  <dd className="mt-0.5 font-data-mono text-xs text-foreground">
                                    {alert.severity || "—"}
                                  </dd>
                                </div>
                                <div className="sm:col-span-2 lg:col-span-4">
                                  <dt className="text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">
                                    Description
                                  </dt>
                                  <dd className="mt-0.5 text-xs text-foreground">
                                    {alert.description || "—"}
                                  </dd>
                                </div>
                              </dl>
                              {!alert.is_blocked && (
                                <div className="mt-3">
                                  <button
                                    type="button"
                                    onClick={() =>
                                      onValidateBlock(alert.id, alert.source_ip)
                                    }
                                    className="rounded-sm border border-border px-2 py-1 text-[10px] font-bold uppercase text-foreground transition-colors hover:bg-muted"
                                  >
                                    Bloquer l&apos;hôte {alert.source_ip}
                                  </button>
                                </div>
                              )}
                            </td>
                          </tr>
                        )}
                      </Fragment>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>

          {/* Pagination + info */}
          <div className="flex flex-col gap-2 border-t border-border px-4 py-3 sm:flex-row sm:items-center sm:justify-between">
            <p className="text-[11px] text-muted-foreground">
              {detailedVisible.length === 0
                ? "Aucune alerte"
                : `Affichage de ${Math.min(start + 1, detailedTotal)} à ${Math.min(
                    Math.min(start + 1, detailedTotal) + detailedVisible.length - 1,
                    detailedTotal,
                  )} sur ${detailedTotal.toLocaleString("fr-FR")} alerte(s)`}
              {serverDetailedOk && detailedTotal > detailedVisible.length && (
                <span className="ml-2 text-[10px] italic text-muted-foreground">
                  (Export CSV limité aux {detailedVisible.length} lignes affichées —
                  total serveur : {detailedTotal.toLocaleString("fr-FR")})
                </span>
              )}
            </p>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => setPage((value) => Math.max(1, value - 1))}
                disabled={currentPage === 1 || detailedLoading}
                className="rounded-sm border border-border px-2 py-1 text-[11px] font-semibold text-foreground transition-colors hover:bg-muted disabled:opacity-50"
              >
                Précédent
              </button>
              <span className="font-data-mono text-[11px] text-muted-foreground">
                Page {currentPage} / {pageCount}
              </span>
              <button
                type="button"
                onClick={() => setPage((value) => Math.min(pageCount, value + 1))}
                disabled={currentPage === pageCount || detailedLoading}
                className="rounded-sm border border-border px-2 py-1 text-[11px] font-semibold text-foreground transition-colors hover:bg-muted disabled:opacity-50"
              >
                Suivant
              </button>
            </div>
          </div>
        </div>
      ) : (
        // --- VUES GROUPÉES ---
        <div className="flex min-w-0 flex-col gap-3">
          {groupedLoadingActive && !groupedData && (
            <div
              className="flex flex-col gap-2 rounded-md border border-border bg-card p-4"
              aria-hidden="true"
            >
              <span className="block h-3 w-1/3 animate-pulse rounded-sm bg-muted" />
              <span className="block h-3 w-2/3 animate-pulse rounded-sm bg-muted" />
              <span className="block h-3 w-1/2 animate-pulse rounded-sm bg-muted" />
            </div>
          )}
          <AlertGroupedViews
            alerts={filtered.map((item) => item.alert)}
            groupBy={groupBy}
            onDrillDown={handleDrillDown}
            onValidateBlock={onValidateBlock}
            serverGroups={serverGroupedOk && groupedData ? groupedData.groups : undefined}
            totalAlerts={
              serverGroupedOk && groupedData
                ? groupedData.total_alerts
                : filtered.length
            }
            expandedIp={expandedIp}
            onToggleIpExpand={handleToggleIpExpand}
            ipDetails={ipDetails}
            ipDetailsLoading={ipDetailsLoading}
            ipDetailsTotal={ipDetailsTotal}
            ipDetailsPage={ipDetailsPage}
            ipDetailsPageSize={IP_DETAILS_PAGE_SIZE}
            onIpDetailsPage={setIpDetailsPage}
          />
          {serverGroupedOk && (
            <div className="flex items-center justify-end gap-2">
              <button
                type="button"
                onClick={() => setPage((value) => Math.max(1, value - 1))}
                disabled={currentPage === 1 || groupedLoading}
                className="rounded-sm border border-border px-2 py-1 text-[11px] font-semibold text-foreground transition-colors hover:bg-muted disabled:opacity-50"
              >
                Précédent
              </button>
              <span className="font-data-mono text-[11px] text-muted-foreground">
                Page {currentPage} / {pageCount}
              </span>
              <button
                type="button"
                onClick={() => setPage((value) => Math.min(pageCount, value + 1))}
                disabled={currentPage === pageCount || groupedLoading}
                className="rounded-sm border border-border px-2 py-1 text-[11px] font-semibold text-foreground transition-colors hover:bg-muted disabled:opacity-50"
              >
                Suivant
              </button>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
