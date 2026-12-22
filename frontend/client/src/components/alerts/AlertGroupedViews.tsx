import { Fragment, useMemo } from "react";
import {
  ChevronDown,
  ChevronUp,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
} from "lucide-react";
import type { Alert, GroupBy, GenericGroup, IPGroup } from "@/components/types";
import { normalizeSeverity, severityLabel } from "@/lib/logs";
import { Panel } from "@/components/dashboard/Panel";

interface AlertGroupedViewsProps {
  /** Alertes source (repli local si l'API de groupement est indisponible) */
  alerts: Alert[];
  /** Type de groupement actif */
  groupBy: GroupBy;
  /** Callback pour basculer en vue détaillée avec filtre */
  onDrillDown: (filter: { key: string; value: string }) => void;
  /** Callback pour valider un blocage (réutilise le même que la vue détaillée) */
  onValidateBlock: (alertId: number, sourceIp: string) => void;
  /** Groupes fournis par l'API (/alerts/grouped). Si absent : groupement local. */
  serverGroups?: Array<IPGroup | GenericGroup>;
  /** Total des alertes de tous les groupes (API) */
  totalAlerts?: number;
  /** Indique si on charge les détails d'une IP (vue dépliée) */
  expandedIp?: string | null;
  /** Callback pour déplier/replier une IP */
  onToggleIpExpand?: (ip: string | null) => void;
  /** Alertes détaillées pour une IP dépliée (chargées à la demande) */
  ipDetails?: Alert[];
  /** Chargement en cours pour les détails d'IP */
  ipDetailsLoading?: boolean;
  /** Pagination serveur des alertes d'une IP dépliée */
  ipDetailsTotal?: number;
  ipDetailsPage?: number;
  ipDetailsPageSize?: number;
  onIpDetailsPage?: (page: number) => void;
}

const SEVERITY_RANK: Record<string, number> = {
  normal: 1,
  warning: 2,
  critique: 3,
  tres_critique: 4,
};

function rankOf(raw: unknown): number {
  return SEVERITY_RANK[String(raw ?? "").toLowerCase()] ?? 0;
}

function formatDate(value?: string | null) {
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

function SeverityBadge({ level }: { level: string | null }) {
  const norm = normalizeSeverity(level);
  const Icon =
    norm === "critique"
      ? ShieldX
      : norm === "warning"
        ? ShieldAlert
        : norm === "normal"
          ? ShieldCheck
          : null;

  return (
    <span className="inline-flex items-center gap-1 rounded-sm border border-border px-2 py-0.5 text-[10px] font-bold uppercase text-foreground">
      {Icon && <Icon className="h-3 w-3" aria-hidden="true" />}
      {severityLabel(norm)}
    </span>
  );
}

function StatusBadge({ blocked, pending }: { blocked: boolean; pending: boolean }) {
  if (blocked) {
    return (
      <span className="inline-flex items-center gap-1 rounded-sm border border-border px-2 py-0.5 text-[10px] font-bold uppercase text-foreground">
        <ShieldX className="h-3 w-3" aria-hidden="true" />
        Bloquée
      </span>
    );
  }
  if (pending) {
    return (
      <span className="inline-flex items-center gap-1 rounded-sm border border-border px-2 py-0.5 text-[10px] font-bold uppercase text-foreground">
        <ShieldAlert className="h-3 w-3" aria-hidden="true" />
        En attente
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 rounded-sm border border-border px-2 py-0.5 text-[10px] font-bold uppercase text-foreground">
      <ShieldCheck className="h-3 w-3" aria-hidden="true" />
      Surveillée
    </span>
  );
}

/**
 * Vues groupées : Par IP, Par protocole, Par sévérité, Par type.
 * - Les groupes viennent de l'API (/alerts/grouped) quand `serverGroups` est fourni.
 * - Sinon, repli local sur les alertes fournies (l'appelant affiche le bandeau
 *   « Données partielles »).
 */
export function AlertGroupedViews({
  alerts,
  groupBy,
  onDrillDown,
  onValidateBlock,
  serverGroups,
  totalAlerts: serverTotalAlerts,
  expandedIp,
  onToggleIpExpand,
  ipDetails = [],
  ipDetailsLoading = false,
  ipDetailsTotal = 0,
  ipDetailsPage = 1,
  ipDetailsPageSize = 8,
  onIpDetailsPage,
}: AlertGroupedViewsProps) {
  const useServer = serverGroups !== undefined;

  const localGroups = useMemo(() => {
    if (useServer) return [] as Array<IPGroup | GenericGroup>;
    if (groupBy === "ip") {
      const map = new Map<string, IPGroup>();
      for (const alert of alerts) {
        const existing = map.get(alert.source_ip);
        if (existing) {
          existing.count += 1;
          existing.protocols[alert.protocol] =
            (existing.protocols[alert.protocol] ?? 0) + 1;
          if (rankOf(alert.severity) > rankOf(existing.max_severity)) {
            existing.max_severity = alert.severity;
          }
          if (
            alert.timestamp &&
            new Date(alert.timestamp) < new Date(existing.first_seen)
          ) {
            existing.first_seen = alert.timestamp;
          }
          if (
            alert.timestamp &&
            new Date(alert.timestamp) > new Date(existing.last_seen)
          ) {
            existing.last_seen = alert.timestamp;
          }
          existing.blocked = existing.blocked || alert.is_blocked;
          existing.pending = existing.pending || alert.validated_by_admin;
        } else {
          map.set(alert.source_ip, {
            source_ip: alert.source_ip,
            count: 1,
            protocols: { [alert.protocol]: 1 },
            max_severity: alert.severity,
            first_seen: alert.timestamp,
            last_seen: alert.timestamp,
            blocked: alert.is_blocked,
            pending: !alert.is_blocked && alert.validated_by_admin,
          });
        }
      }
      return Array.from(map.values()).sort((a, b) => b.count - a.count);
    }

    const map = new Map<string, GenericGroup>();
    const keyFn = (alert: Alert) => {
      switch (groupBy) {
        case "protocol":
          return alert.protocol || "Inconnu";
        case "severity":
          return severityLabel(normalizeSeverity(alert.severity));
        default:
          return alert.alert_type || "Inconnu";
      }
    };

    for (const alert of alerts) {
      const key = keyFn(alert);
      const existing = map.get(key);
      if (existing) {
        existing.count += 1;
        if (rankOf(alert.severity) > rankOf(existing.max_severity)) {
          existing.max_severity = alert.severity;
        }
        if (
          alert.timestamp &&
          new Date(alert.timestamp) < new Date(existing.first_seen)
        ) {
          existing.first_seen = alert.timestamp;
        }
        if (
          alert.timestamp &&
          new Date(alert.timestamp) > new Date(existing.last_seen)
        ) {
          existing.last_seen = alert.timestamp;
        }
      } else {
        map.set(key, {
          key,
          count: 1,
          max_severity: alert.severity,
          first_seen: alert.timestamp,
          last_seen: alert.timestamp,
        });
      }
    }
    return Array.from(map.values()).sort((a, b) => b.count - a.count);
  }, [alerts, groupBy, useServer]);

  const groups = useServer ? serverGroups ?? [] : localGroups;
  const isIPGroup = (group: IPGroup | GenericGroup): group is IPGroup =>
    "source_ip" in group;
  const totalAlerts =
    serverTotalAlerts ?? groups.reduce((sum, group) => sum + group.count, 0);

  const ProportionBar = ({ count }: { count: number }) => {
    const pct = totalAlerts > 0 ? (count / totalAlerts) * 100 : 0;
    return (
      <div
        className="relative h-2 w-full max-w-[120px] overflow-hidden rounded-full bg-muted"
        aria-hidden="true"
      >
        <div
          className="h-full bg-foreground/30 transition-all"
          style={{ width: `${pct}%` }}
        />
      </div>
    );
  };

  if (groupBy === "ip") {
    const totalPages = Math.max(
      1,
      Math.ceil((ipDetailsTotal || ipDetails.length) / ipDetailsPageSize),
    );
    return (
      <Panel className="overflow-hidden">
        <div className="overflow-x-auto">
          <table
            className="w-full min-w-[900px] border-collapse text-[11px]"
            aria-label="Alertes groupées par IP source"
          >
            <thead>
              <tr className="border-b border-border bg-muted text-[10px] uppercase tracking-wider text-muted-foreground">
                <th className="w-10 px-3 py-2" />
                <th className="px-3 py-2 text-left">IP source</th>
                <th className="px-3 py-2 text-left">Alertes</th>
                <th className="px-3 py-2 text-left">Protocoles</th>
                <th className="px-3 py-2 text-left">Sévérité max</th>
                <th className="px-3 py-2 text-left">Première activité</th>
                <th className="px-3 py-2 text-left">Dernière activité</th>
                <th className="px-3 py-2 text-left">Statut</th>
                <th className="px-3 py-2 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border/40">
              {groups.length === 0 ? (
                <tr className="border-border">
                  <td
                    colSpan={9}
                    className="h-24 text-center font-data-mono text-xs italic text-muted-foreground"
                  >
                    Aucune alerte à afficher.
                  </td>
                </tr>
              ) : (
                groups.filter(isIPGroup).map((group) => {
                  const isExpanded = expandedIp === group.source_ip;
                  const protocolEntries = Object.entries(group.protocols ?? {})
                    .sort((a, b) => b[1] - a[1]);
                  const protocolsDisplay = protocolEntries
                    .slice(0, 3)
                    .map(([proto, cnt]) => `${proto} ${cnt}`)
                    .join(" · ");
                  const remainingProtocols =
                    protocolEntries.length - 3;
                  const protocolsWithMore =
                    remainingProtocols > 0
                      ? `${protocolsDisplay} · +${remainingProtocols}`
                      : protocolsDisplay;

                  return (
                    <Fragment key={group.source_ip}>
                      <tr
                        className="cursor-pointer transition-colors hover:bg-muted/50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-[-2px] focus-visible:outline-foreground"
                        onClick={() =>
                          onToggleIpExpand?.(isExpanded ? null : group.source_ip)
                        }
                        onKeyDown={(event) => {
                          if (event.key === "Enter" || event.key === " ") {
                            event.preventDefault();
                            onToggleIpExpand?.(
                              isExpanded ? null : group.source_ip,
                            );
                          }
                        }}
                        tabIndex={0}
                        role="button"
                        aria-expanded={isExpanded}
                        aria-controls={`ip-detail-${group.source_ip}`}
                      >
                        <td className="px-3 py-2">
                          {isExpanded ? (
                            <ChevronUp className="mx-auto h-3.5 w-3.5" />
                          ) : (
                            <ChevronDown className="mx-auto h-3.5 w-3.5" />
                          )}
                        </td>
                        <td className="px-3 py-2 font-data-mono text-foreground">
                          {group.source_ip}
                        </td>
                        <td className="px-3 py-2 font-data-mono text-foreground">
                          {group.count}
                        </td>
                        <td className="px-3 py-2 text-xs text-secondary-foreground">
                          {protocolsWithMore || "—"}
                        </td>
                        <td className="px-3 py-2">
                          <SeverityBadge level={group.max_severity} />
                        </td>
                        <td className="px-3 py-2 text-secondary-foreground">
                          {formatDate(group.first_seen)}
                        </td>
                        <td className="px-3 py-2 text-secondary-foreground">
                          {formatDate(group.last_seen)}
                        </td>
                        <td className="px-3 py-2">
                          <StatusBadge
                            blocked={group.blocked}
                            pending={group.pending}
                          />
                        </td>
                        <td className="px-3 py-2 text-right">
                          <button
                            type="button"
                            onClick={(event) => {
                              event.stopPropagation();
                              onToggleIpExpand?.(
                                isExpanded ? null : group.source_ip,
                              );
                            }}
                            className="inline-flex items-center gap-1 rounded-sm border border-border px-2 py-1 text-[10px] font-bold uppercase text-foreground transition-colors hover:bg-muted"
                          >
                            {isExpanded ? (
                              <ChevronUp className="h-3 w-3" />
                            ) : (
                              <ChevronDown className="h-3 w-3" />
                            )}
                            {isExpanded ? "Replier" : "Déplier"}
                          </button>
                        </td>
                      </tr>

                      {isExpanded && (
                        <tr
                          id={`ip-detail-${group.source_ip}`}
                          className="bg-muted/30"
                        >
                          <td colSpan={9} className="px-4 py-3">
                            {ipDetailsLoading ? (
                              <div className="flex items-center justify-center gap-2 py-4 text-muted-foreground">
                                <svg
                                  className="h-4 w-4 animate-spin"
                                  viewBox="0 0 24 24"
                                  aria-hidden="true"
                                >
                                  <circle
                                    className="opacity-25"
                                    cx="12"
                                    cy="12"
                                    r="10"
                                    stroke="currentColor"
                                    strokeWidth="4"
                                    fill="none"
                                  />
                                  <path
                                    className="opacity-75"
                                    fill="currentColor"
                                    d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z"
                                  />
                                </svg>
                                Chargement des alertes pour {group.source_ip}...
                              </div>
                            ) : ipDetails.length === 0 ? (
                              <div className="py-4 text-center text-xs italic text-muted-foreground">
                                Aucune alerte pour cette IP.
                              </div>
                            ) : (
                              <>
                                <div className="overflow-x-auto">
                                  <table className="w-full min-w-[900px] border-collapse text-[11px]">
                                    <thead>
                                      <tr className="border-b border-border bg-muted text-[10px] uppercase tracking-wider text-muted-foreground">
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
                                      {ipDetails.map((alert) => {
                                        const status = alert.is_blocked
                                          ? "Bloquée"
                                          : alert.validated_by_admin
                                            ? "Validée"
                                            : "À traiter";
                                        return (
                                          <tr
                                            key={alert.id}
                                            className="transition-colors hover:bg-muted/50"
                                          >
                                            <td className="px-3 py-2 font-data-mono text-foreground">
                                              #{alert.id}
                                            </td>
                                            <td className="px-3 py-2 text-secondary-foreground">
                                              {formatDate(alert.timestamp)}
                                            </td>
                                            <td className="px-3 py-2">
                                              <SeverityBadge level={alert.severity} />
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
                                              <span className="inline-flex items-center gap-1 rounded-sm border border-border px-2 py-0.5 text-[10px] font-bold uppercase text-foreground">
                                                {status === "Bloquée" && (
                                                  <ShieldX className="h-3 w-3" />
                                                )}
                                                {status === "Validée" && (
                                                  <ShieldCheck className="h-3 w-3" />
                                                )}
                                                {status === "À traiter" && (
                                                  <ShieldAlert className="h-3 w-3" />
                                                )}
                                                {status}
                                              </span>
                                            </td>
                                            <td className="px-3 py-2 text-right">
                                              {!alert.is_blocked ? (
                                                <button
                                                  type="button"
                                                  onClick={() =>
                                                    onValidateBlock(
                                                      alert.id,
                                                      alert.source_ip,
                                                    )
                                                  }
                                                  className="rounded-sm border border-border px-2 py-1 text-[10px] font-bold uppercase text-foreground transition-colors hover:bg-muted"
                                                >
                                                  Bloquer
                                                </button>
                                              ) : (
                                                <span className="text-[10px] font-semibold uppercase text-muted-foreground">
                                                  Hôte bloqué
                                                </span>
                                              )}
                                            </td>
                                          </tr>
                                        );
                                      })}
                                    </tbody>
                                  </table>
                                </div>
                                {ipDetailsTotal > ipDetailsPageSize &&
                                  onIpDetailsPage && (
                                    <div className="mt-2 flex items-center justify-end gap-2">
                                      <button
                                        type="button"
                                        onClick={() =>
                                          onIpDetailsPage(Math.max(1, ipDetailsPage - 1))
                                        }
                                        disabled={ipDetailsPage <= 1}
                                        className="rounded-sm border border-border px-2 py-1 text-[11px] font-semibold text-foreground transition-colors hover:bg-muted disabled:opacity-50"
                                      >
                                        Précédent
                                      </button>
                                      <span className="font-data-mono text-[11px] text-muted-foreground">
                                        Page {ipDetailsPage} / {totalPages}
                                      </span>
                                      <button
                                        type="button"
                                        onClick={() =>
                                          onIpDetailsPage(
                                            Math.min(totalPages, ipDetailsPage + 1),
                                          )
                                        }
                                        disabled={ipDetailsPage >= totalPages}
                                        className="rounded-sm border border-border px-2 py-1 text-[11px] font-semibold text-foreground transition-colors hover:bg-muted disabled:opacity-50"
                                      >
                                        Suivant
                                      </button>
                                    </div>
                                  )}
                              </>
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
      </Panel>
    );
  }

  return (
    <Panel className="overflow-hidden">
      <div className="overflow-x-auto">
        <table
          className="w-full min-w-[700px] border-collapse text-[11px]"
          aria-label={`Alertes groupées par ${
            groupBy === "protocol"
              ? "protocole"
              : groupBy === "severity"
                ? "sévérité"
                : "type"
          }`}
        >
          <thead>
            <tr className="border-b border-border bg-muted text-[10px] uppercase tracking-wider text-muted-foreground">
              <th className="px-3 py-2 text-left">
                {groupBy === "protocol"
                  ? "Protocole"
                  : groupBy === "severity"
                    ? "Sévérité"
                    : "Type d'alerte"}
              </th>
              <th className="px-3 py-2 text-left">Alertes</th>
              <th className="px-3 py-2 text-left">Proportion</th>
              <th className="px-3 py-2 text-left">Sévérité max</th>
              <th className="px-3 py-2 text-left">Première activité</th>
              <th className="px-3 py-2 text-left">Dernière activité</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-border/40">
            {groups.length === 0 ? (
              <tr className="border-border">
                <td
                  colSpan={6}
                  className="h-24 text-center font-data-mono text-xs italic text-muted-foreground"
                >
                  Aucune alerte à afficher.
                </td>
              </tr>
            ) : (
              groups
                .filter((group): group is GenericGroup => !isIPGroup(group))
                .map((group) => (
                  <tr
                    key={group.key}
                    className="cursor-pointer transition-colors hover:bg-muted/50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-[-2px] focus-visible:outline-foreground"
                    onClick={() => onDrillDown({ key: groupBy, value: group.key })}
                    onKeyDown={(event) => {
                      if (event.key === "Enter" || event.key === " ") {
                        event.preventDefault();
                        onDrillDown({ key: groupBy, value: group.key });
                      }
                    }}
                    tabIndex={0}
                    role="button"
                  >
                    <td className="px-3 py-2 font-data-mono text-foreground">
                      {group.key}
                    </td>
                    <td className="px-3 py-2 font-data-mono text-foreground">
                      {group.count}
                    </td>
                    <td className="px-3 py-2">
                      <ProportionBar count={group.count} />
                    </td>
                    <td className="px-3 py-2">
                      <SeverityBadge level={group.max_severity} />
                    </td>
                    <td className="px-3 py-2 text-secondary-foreground">
                      {formatDate(group.first_seen)}
                    </td>
                    <td className="px-3 py-2 text-secondary-foreground">
                      {formatDate(group.last_seen)}
                    </td>
                  </tr>
                ))
            )}
          </tbody>
        </table>
      </div>
    </Panel>
  );
}
