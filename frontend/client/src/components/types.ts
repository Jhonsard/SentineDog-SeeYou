export interface Alert {
  id: number;
  timestamp: string;
  alert_type: string; // Ex: "DDoS Attack", "Port Scanning"
  description: string;
  source_ip: string;
  destination_ip: string;
  source_port?: number | null;
  destination_port?: number | null;
  protocol: string; // Ex: "TCP", "UDP", "ICMP"
  severity: "normal" | "warning" | "critique" | "tres_critique";
  event_count: number; // Nombre d'occurrences (agrégation)
  pps: number; // Reçu via WS pour mettre à jour les KPIs globaux
  is_blocked: boolean; // Pour savoir si Netfilter/Iptables l'a banni
  is_manual_block: boolean;
  validated_by_admin: boolean;
}

export interface AttackAverageData {
  time: string; // Ex: "09:15"
  normal_count: number; // Ligne verte du graphe
  attack_count: number; // Ligne rouge du graphe
}

export interface SnifferStats {
  pps: number;
  network_load: string;
  checksum_errors: number;
  total_alerts: number;
  active_critical: number;
  blocked_hosts: number;
  avg_events_min: number;
  // Champs optionnels pour le Chantier A — Dashboard exact
  alerts_24h?: number;
  blocked_pending?: number;
  sniffer_running?: boolean;
  // Compteurs du jour local du site (D3)
  alerts_today?: number;
  critical_today?: number;
  blocked_today?: number;
  pending_today?: number;
  open_incidents_today?: number;
}

// --- Types pour la recherche et le groupement d'alertes (Chantier Alertes) ---

export interface AlertSearchParams {
  limit?: number;
  offset?: number;
  ip?: string;
  protocol?: string;
  severity?: string;
  status?: string;
  alert_type?: string;
  since?: string;
  until?: string;
  q?: string;
  /** Jour local du site (AAAA-MM-JJ) ou paramètres de période */
  date?: string;
  period?: string;
  from?: string;
  to?: string;
}

export interface AlertSearchResponse {
  items: Alert[];
  total: number;
  limit: number;
  offset: number;
}

export type GroupBy = "ip" | "protocol" | "severity" | "type";

export interface GroupedAlertsParams extends AlertSearchParams {
  by: GroupBy;
}

export interface IPGroup {
  source_ip: string;
  count: number;
  protocols: Record<string, number>;
  max_severity: string;
  first_seen: string;
  last_seen: string;
  blocked: boolean;
  pending: boolean;
}

export interface GenericGroup {
  key: string;
  count: number;
  max_severity: string;
  first_seen: string;
  last_seen: string;
}

export interface GroupedAlertsResponse {
  groups: (IPGroup | GenericGroup)[];
  total_groups: number;
  total_alerts: number;
}
