import { Fragment, useCallback, useEffect, useRef, useState } from "react";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import {
  Network,
  Search,
  Download,
  RefreshCw,
  Clock,
  ArrowUpDown,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
  ChevronDown,
  ChevronRight,
} from "lucide-react";
import { toast } from "sonner";
import { useAuth } from "@/contexts/AuthContext";
import { useSite } from "@/contexts/SiteContext";
import { API_ENDPOINTS } from "../config";
import { useLogsDisplay } from "@/hooks/useLogsDisplay";
import { useExpandableLogs } from "@/hooks/useExpandableLogs";
import { normalizeSeverity, severityRowClass } from "@/lib/logs";
import { cn } from "@/lib/utils";
import { LogsDisplayToggle } from "@/components/logs/LogsDisplayToggle";
import { SeverityBadge } from "@/components/logs/SeverityBadge";
import { LogDetailGrid } from "@/components/logs/LogDetailGrid";

interface NetworkLog {
  id: number;
  timestamp: string;
  source_ip: string;
  destination_ip: string;
  source_port: number;
  destination_port: number;
  protocol: string;
  action: "allowed" | "blocked" | "dropped";
  severity?: string;
  alert_type?: string;
  description?: string;
  event_count?: number;
  is_blocked?: boolean;
  /** Non fourni par le backend : affiché « — non mesuré ». */
  bytes: number | null;
  duration: number | null;
}

function ActionBadge({ action }: { action: NetworkLog["action"] }) {
  const map = {
    allowed: { label: "ALLOWED", Icon: ShieldCheck },
    blocked: { label: "BLOCKED", Icon: ShieldX },
    dropped: { label: "DROPPED", Icon: ShieldAlert },
  } as const;
  const { label, Icon } = map[action] ?? map.allowed;
  return (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
      <Icon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
      {label}
    </span>
  );
}

interface NetworkLogsProps {
  /** Alertes temps réel transmises par le shell (déclenche un refetch). */
  liveAlerts?: { id: number }[];
}

const LOG_PAGE_SIZES = [25, 50, 100] as const;

export default function NetworkLogs({ liveAlerts = [] }: NetworkLogsProps) {
  const { token } = useAuth();
  const { today, timezone } = useSite();
  const [logs, setLogs] = useState<NetworkLog[]>([]);
  const [loading, setLoading] = useState(true);
  const [total, setTotal] = useState(0);
  const [selectedDate, setSelectedDate] = useState<string>(today);
  const previousTodayRef = useRef<string>(today);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState<number>(25);
  const liveAlertsCountRef = useRef<number>(liveAlerts.length);

  useEffect(() => {
    if (previousTodayRef.current !== today) {
      if (selectedDate === previousTodayRef.current) setSelectedDate(today);
      previousTodayRef.current = today;
    }
  }, [today, selectedDate]);

  const isToday = selectedDate === today;

  const loadLogs = useCallback(async () => {
    setLoading(true);
    try {
      const params = new URLSearchParams({
        limit: String(pageSize),
        offset: String((page - 1) * pageSize),
        date: selectedDate,
      });
      const res = await fetch(
        `${API_ENDPOINTS.ALERTS.HISTORY}?${params.toString()}`,
        {
          headers: token ? { Authorization: `Bearer ${token}` } : {},
        },
      );
      if (!res.ok) throw new Error("bad status");
      const headerTotal = Number(res.headers.get("X-Total-Count"));
      const alerts: any[] = await res.json();
      const mapped: NetworkLog[] = (Array.isArray(alerts) ? alerts : []).map((a) => {
        const sev = String(a.severity).toLowerCase();
        const action: NetworkLog["action"] = a.is_blocked
          ? "blocked"
          : sev === "critique" || sev === "tres_critique"
            ? "dropped"
            : "allowed";
        const ts = a.timestamp ? new Date(a.timestamp) : new Date();
        const pad = (n: number) => String(n).padStart(2, "0");
        const timestamp = `${ts.getFullYear()}-${pad(ts.getMonth() + 1)}-${pad(ts.getDate())} ${pad(ts.getHours())}:${pad(ts.getMinutes())}:${pad(ts.getSeconds())}`;
        return {
          id: a.id,
          timestamp,
          source_ip: a.source_ip,
          destination_ip: a.destination_ip,
          source_port: a.source_port ?? 0,
          destination_port: a.destination_port ?? 0,
          protocol: (a.protocol ?? "TCP").toUpperCase(),
          action,
          severity: a.severity,
          alert_type: a.alert_type,
          description: a.description,
          event_count: a.event_count,
          is_blocked: a.is_blocked,
          // Le backend ne mesure ni les octets ni la durée par alerte.
          bytes: null,
          duration: null,
        };
      });
      setLogs(mapped);
      setTotal(Number.isFinite(headerTotal) ? headerTotal : mapped.length);
    } catch {
      toast.error("Backend Network Logs indisponible pour le moment.");
    } finally {
      setLoading(false);
    }
  }, [token, page, pageSize, selectedDate]);

  useEffect(() => {
    void loadLogs();
  }, [loadLogs]);

  useEffect(() => {
    setPage(1);
  }, [selectedDate, pageSize]);

  // Refetch via le flux temps réel existant (alertes reçues) sur le jour courant.
  useEffect(() => {
    const count = liveAlerts.length;
    if (count === liveAlertsCountRef.current) return;
    liveAlertsCountRef.current = count;
    if (!isToday) return;
    const timer = setTimeout(() => void loadLogs(), 800);
    return () => clearTimeout(timer);
  }, [liveAlerts.length, isToday, loadLogs]);

  const [searchTerm, setSearchTerm] = useState("");
  const [actionFilter, setActionFilter] = useState<string>("all");
  const [protocolFilter, setProtocolFilter] = useState<string>("all");

  const filteredLogs = logs.filter((log) => {
    const matchesSearch =
      log.source_ip.includes(searchTerm) ||
      log.destination_ip.includes(searchTerm) ||
      log.protocol.toLowerCase().includes(searchTerm.toLowerCase());
    const matchesAction = actionFilter === "all" || log.action === actionFilter;
    const matchesProtocol =
      protocolFilter === "all" || log.protocol === protocolFilter;
    return matchesSearch && matchesAction && matchesProtocol;
  });

  const { mode, setMode } = useLogsDisplay();
  const { isOpen, toggle, close } = useExpandableLogs(
    filteredLogs.map((log) => String(log.id)),
    !loading,
  );

  return (
    <div className="container mx-auto px-4 py-8 font-ui">
      <div className="flex flex-col gap-4 mb-6 sm:flex-row sm:items-center sm:justify-between">
        <div className="flex items-center gap-3">
          <Network className="h-6 w-6 text-foreground" />
          <div>
            <h1 className="text-xl font-bold text-foreground">Network Logs</h1>
            <p className="text-xs text-muted-foreground">
              Journal d'activité réseau et flux de trafic
            </p>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <div className="flex items-center gap-1.5 rounded-[4px] border border-border bg-background px-2 py-1.5 text-[11px] text-muted-foreground">
            <Clock className="h-3.5 w-3.5" aria-hidden="true" />
            <label className="flex items-center gap-1.5 font-semibold">
              Jour
              <input
                type="date"
                value={selectedDate}
                max={today}
                onChange={(event) =>
                  setSelectedDate(event.target.value || today)
                }
                aria-label="Choisir le jour des journaux"
                className="rounded-sm border border-input bg-background px-1.5 py-0.5 text-[11px] font-normal text-foreground"
              />
            </label>
            <span className="hidden sm:inline">({timezone})</span>
          </div>
          {!isToday && (
            <Button
              variant="outline"
              size="sm"
              onClick={() => setSelectedDate(today)}
            >
              Aujourd&apos;hui
            </Button>
          )}
          <Button variant="outline" size="sm" className="gap-2">
            <Download className="h-4 w-4" /> Export
          </Button>
          <Button
            variant="outline"
            size="sm"
            className="gap-2"
            onClick={loadLogs}
            disabled={loading}
          >
            <RefreshCw
              className={`h-4 w-4 ${loading ? "animate-spin motion-reduce:animate-none" : ""}`}
            />{" "}
            Refresh
          </Button>
        </div>
      </div>

      {/* Stats Cards */}
      <div className="grid grid-cols-1 gap-4 mb-6 sm:grid-cols-2 lg:grid-cols-4">
        <Card className="bg-card border-border">
          <CardHeader className="pb-2">
            <CardTitle className="text-xs font-medium text-muted-foreground">
              Total Logs
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold text-foreground">
              {total.toLocaleString("fr-FR")}
            </div>
            <p className="mt-1 text-[10px] text-muted-foreground">
              Jour {selectedDate}
            </p>
          </CardContent>
        </Card>
        <Card className="bg-card border-border">
          <CardHeader className="pb-2">
            <CardTitle className="text-xs font-medium text-muted-foreground">
              Allowed
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold text-foreground">
              {logs.filter((l) => l.action === "allowed").length}
            </div>
          </CardContent>
        </Card>
        <Card className="bg-card border-border">
          <CardHeader className="pb-2">
            <CardTitle className="text-xs font-medium text-muted-foreground">
              Blocked
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold text-foreground">
              {logs.filter((l) => l.action === "blocked").length}
            </div>
          </CardContent>
        </Card>
        <Card className="bg-card border-border">
          <CardHeader className="pb-2">
            <CardTitle className="text-xs font-medium text-muted-foreground">
              Total Bytes
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold text-foreground">—</div>
            <p className="mt-1 text-[10px] text-muted-foreground">
              Non mesuré par le backend
            </p>
          </CardContent>
        </Card>
      </div>

      {/* Filters */}
      <Card className="bg-card border-border mb-6">
        <CardContent className="pt-6">
          <div className="flex flex-col gap-3 sm:flex-row sm:gap-4">
            <div className="flex-1 relative">
              <Search className="absolute left-3 top-1/2 transform -translate-y-1/2 h-4 w-4 text-muted-foreground" />
              <input
                type="text"
                placeholder="Search logs by IP or protocol..."
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
                className="w-full bg-card border border-input rounded-md pl-10 pr-4 py-2 text-sm text-foreground placeholder:text-muted-foreground focus:outline-none focus:border-foreground"
              />
            </div>
            <select
              value={actionFilter}
              onChange={(e) => setActionFilter(e.target.value)}
              className="w-full bg-card border border-input rounded-md px-4 py-2 text-sm text-foreground focus:outline-none focus:border-foreground sm:w-auto"
            >
              <option value="all">All Actions</option>
              <option value="allowed">Allowed</option>
              <option value="blocked">Blocked</option>
              <option value="dropped">Dropped</option>
            </select>
            <select
              value={protocolFilter}
              onChange={(e) => setProtocolFilter(e.target.value)}
              className="w-full bg-card border border-input rounded-md px-4 py-2 text-sm text-foreground focus:outline-none focus:border-foreground sm:w-auto"
            >
              <option value="all">All Protocols</option>
              <option value="TCP">TCP</option>
              <option value="UDP">UDP</option>
              <option value="ICMP">ICMP</option>
            </select>
          </div>
        </CardContent>
      </Card>

      {/* Logs Table */}
      <Card className="border-border bg-card">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border px-4 py-3">
          <LogsDisplayToggle value={mode} onChange={setMode} />
        </div>
        <CardContent className="p-0">
          <div className="overflow-y-auto max-h-[600px] custom-scrollbar">
            <Table>
              <TableHeader>
                <TableRow className="border-border sticky top-0 bg-muted z-10 hover:bg-muted">
                  <TableHead className="w-10">
                    <span className="sr-only">Détails</span>
                  </TableHead>
                  <TableHead>
                    <div className="flex items-center gap-1">
                      <Clock className="h-3 w-3" /> Horodatage{" "}
                      <ArrowUpDown className="h-3 w-3" />
                    </div>
                  </TableHead>
                  <TableHead>Sévérité</TableHead>
                  <TableHead>Source IP</TableHead>
                  <TableHead>Destination IP</TableHead>
                  <TableHead>Protocole</TableHead>
                  <TableHead>Ports</TableHead>
                  <TableHead>Action</TableHead>
                  <TableHead>Octets</TableHead>
                  <TableHead>Durée</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {filteredLogs.length === 0 ? (
                  <TableRow className="border-border">
                    <TableCell
                      colSpan={10}
                      className="h-32 text-center font-mono text-xs italic opacity-80"
                    >
                      Aucun log réseau disponible pour le moment. Les logs
                      seront affichés ici dès que le sniffer génèrera du trafic
                      réel.
                    </TableCell>
                  </TableRow>
                ) : (
                  filteredLogs.map((log) => {
                    const id = String(log.id);
                    const open = isOpen(id);
                    const level = normalizeSeverity(log.severity);

                    return (
                      <Fragment key={log.id}>
                        <TableRow
                          id={`log-${id}`}
                          className={cn(
                            "border-border",
                            severityRowClass(level, mode),
                          )}
                        >
                          <TableCell>
                            <button
                              type="button"
                              onClick={() => toggle(id)}
                              onKeyDown={(event) => {
                                if (event.key === "Escape") close(id);
                              }}
                              aria-expanded={open}
                              aria-controls={`log-detail-${id}`}
                              aria-label={`Détails du log ${id}`}
                              className="inline-flex h-6 w-6 items-center justify-center rounded-sm hover:underline"
                            >
                              {open ? (
                                <ChevronDown
                                  className="h-4 w-4"
                                  aria-hidden="true"
                                />
                              ) : (
                                <ChevronRight
                                  className="h-4 w-4"
                                  aria-hidden="true"
                                />
                              )}
                            </button>
                          </TableCell>
                          <TableCell className="font-mono text-xs">
                            {log.timestamp}
                          </TableCell>
                          <TableCell className="text-xs">
                            <SeverityBadge severity={log.severity} />
                          </TableCell>
                          <TableCell className="font-mono text-xs">
                            {log.source_ip}
                          </TableCell>
                          <TableCell className="font-mono text-xs">
                            {log.destination_ip}
                          </TableCell>
                          <TableCell className="text-xs">
                            {log.protocol}
                          </TableCell>
                          <TableCell className="font-mono text-xs opacity-80">
                            {log.source_port} → {log.destination_port}
                          </TableCell>
                          <TableCell className="text-xs">
                            <ActionBadge action={log.action} />
                          </TableCell>
                          <TableCell className="text-xs text-muted-foreground">
                            — non mesuré
                          </TableCell>
                          <TableCell className="text-xs text-muted-foreground">
                            — non mesuré
                          </TableCell>
                        </TableRow>

                        {open && (
                          <TableRow
                            id={`log-detail-${id}`}
                            className="border-border bg-muted/40 text-foreground hover:bg-muted/40"
                          >
                            <TableCell colSpan={10} className="py-3">
                              <LogDetailGrid
                                items={[
                                  { label: "ID", value: `#${log.id}` },
                                  { label: "Horodatage", value: log.timestamp },
                                  {
                                    label: "Sévérité (source)",
                                    value: log.severity ?? "N/A",
                                  },
                                  {
                                    label: "Type d'alerte",
                                    value: log.alert_type ?? "N/A",
                                  },
                                  {
                                    label: "Description",
                                    value: log.description ?? "N/A",
                                  },
                                  {
                                    label: "Occurrences",
                                    value: log.event_count ?? "N/A",
                                  },
                                  {
                                    label: "Source",
                                    value: `${log.source_ip}:${log.source_port}`,
                                  },
                                  {
                                    label: "Destination",
                                    value: `${log.destination_ip}:${log.destination_port}`,
                                  },
                                  { label: "Protocole", value: log.protocol },
                                  {
                                    label: "Action",
                                    value: <ActionBadge action={log.action} />,
                                  },
                                  {
                                    label: "Bloqué",
                                    value: log.is_blocked ? "Oui" : "Non",
                                  },
                                  {
                                    label: "Octets",
                                    value: "— non mesuré",
                                  },
                                  {
                                    label: "Durée",
                                    value: "— non mesuré",
                                  },
                                ]}
                              />
                            </TableCell>
                          </TableRow>
                        )}
                      </Fragment>
                    );
                  })
                )}
              </TableBody>
            </Table>
          </div>
        </CardContent>
        <div className="flex flex-col gap-2 border-t border-border px-4 py-3 sm:flex-row sm:items-center sm:justify-between">
          <p className="text-[11px] text-muted-foreground">
            {total === 0
              ? "Aucun journal sur ce jour"
              : `Page ${page} · ${logs.length} ligne(s) affichée(s) sur ${total.toLocaleString("fr-FR")}`}
            {!isToday && " · historique (temps réel ignoré)"}
          </p>
          <div className="flex flex-wrap items-center gap-2">
            <label className="flex items-center gap-1.5 text-[11px] font-semibold text-muted-foreground">
              Par page
              <select
                value={pageSize}
                onChange={(event) => setPageSize(Number(event.target.value))}
                className="rounded-sm border border-input bg-background px-2 py-1 text-[11px] text-foreground"
              >
                {LOG_PAGE_SIZES.map((size) => (
                  <option key={size} value={size}>
                    {size}
                  </option>
                ))}
              </select>
            </label>
            <Button
              variant="outline"
              size="sm"
              onClick={() => setPage((value) => Math.max(1, value - 1))}
              disabled={page <= 1 || loading}
            >
              Précédent
            </Button>
            <span className="font-data-mono text-[11px] text-muted-foreground">
              Page {page} / {Math.max(1, Math.ceil(total / pageSize))}
            </span>
            <Button
              variant="outline"
              size="sm"
              onClick={() =>
                setPage((value) =>
                  Math.min(Math.max(1, Math.ceil(total / pageSize)), value + 1),
                )
              }
              disabled={page >= Math.max(1, Math.ceil(total / pageSize)) || loading}
            >
              Suivant
            </Button>
          </div>
        </div>
      </Card>
    </div>
  );
}
