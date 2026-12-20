import React from "react";
import { Activity, Eye, Network, ShieldX } from "lucide-react";
import { KpiCard } from "./dashboard/KpiCard";

interface MetricCardsGridProps {
  stats: {
    total_alerts: number;
    active_critical: number;
    blocked_hosts: number;
    avg_events_min: number;
    alerts_24h?: number;
    blocked_pending?: number;
    sniffer_running?: boolean;
    alerts_today?: number;
    critical_today?: number;
    blocked_today?: number;
    pending_today?: number;
    open_incidents_today?: number;
  };
  /** État du flux temps réel, utilisé pour la carte « Capteurs actifs ». */
  wsConnected?: boolean;
}

/**
 * Grille KPI de la vue d'ensemble. Toutes les valeurs viennent du backend :
 * aucun compteur de capteurs ni tendance n'est inventé.
 */
const MetricCardsGrid: React.FC<MetricCardsGridProps> = ({
  stats,
  wsConnected = false,
}) => {
  // Chantier A : utiliser sniffer_running du backend, fallback sur wsConnected
  const capturing = stats.sniffer_running ?? wsConnected;

  return (
    <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 min-[1100px]:grid-cols-4">
      <KpiCard
        label="Alertes détectées"
        value={(stats.alerts_today ?? stats.total_alerts).toLocaleString("fr-FR")}
        icon={<Activity className="h-4 w-4" aria-hidden="true" />}
        footnote={`Jour local · Total en base : ${stats.total_alerts.toLocaleString("fr-FR")}`}
      />
      <KpiCard
        label="Menaces bloquées"
        value={(stats.blocked_today ?? stats.blocked_hosts).toLocaleString("fr-FR")}
        icon={<ShieldX className="h-4 w-4" aria-hidden="true" />}
        footnote={stats.blocked_pending !== undefined
          ? `Jour local · Règles actives : ${stats.blocked_hosts.toLocaleString("fr-FR")} · ${stats.blocked_pending} en attente`
          : "Jour local · Netfilter actif"}
      />
      <KpiCard
        label="Incidents ouverts"
        value={(stats.open_incidents_today ?? stats.active_critical).toLocaleString("fr-FR")}
        icon={<Eye className="h-4 w-4" aria-hidden="true" />}
        footnote={`Jour local · ${(stats.critical_today ?? 0).toLocaleString("fr-FR")} critiques · ${(stats.pending_today ?? 0).toLocaleString("fr-FR")} à traiter`}
      />
      <KpiCard
        label="Capteurs actifs"
        value={capturing ? "Flux actif" : "Inactif"}
        icon={<Network className="h-4 w-4" aria-hidden="true" />}
        footnote={capturing ? "Capture armée" : "Capture désarmée"}
      />
    </div>
  );
};

export default MetricCardsGrid;
