import { useMemo, useState, useEffect, useCallback } from "react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  XAxis,
} from "recharts";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import {
  ChartContainer,
  ChartTooltip,
  ChartTooltipContent,
  type ChartConfig,
} from "@/components/ui/chart";
import { useAuth } from "@/contexts/AuthContext";
import { useSite } from "@/contexts/SiteContext";
import { API_ENDPOINTS } from "@/config";

export interface DailyStats {
  date: string;
  timezone: string;
  total: number;
  critical: number;
  blocked: number;
  pending: number;
  unique_sources: number;
  by_severity: Record<string, number>;
  by_protocol: { protocol: string; count: number }[];
  by_type: { type: string; count: number }[];
  by_hour: {
    hour: string;
    hour_index: number;
    total: number;
    critical: number;
    blocked: number;
  }[];
}

const hourConfig = {
  total: { label: "Alertes", color: "var(--chart-1)" },
  critical: { label: "Critiques", color: "var(--chart-2)" },
} satisfies ChartConfig;

const severityConfig = {
  count: { label: "Alertes", color: "var(--chart-1)" },
} satisfies ChartConfig;

const SEVERITY_LABELS: Record<string, string> = {
  tres_critique: "Très critique",
  critique: "Critique",
  critical: "Critical",
  high: "High",
  warning: "Warning",
  normal: "Normal",
  low: "Low",
  info: "Info",
};

interface DailyActivityPanelProps {
  /** Incrémenté quand de nouvelles alertes arrivent pour rafraîchir les stats. */
  refreshKey?: number;
  date?: string;
}

/** Graphiques du jour local du site, alimentés par /alerts/daily-stats. */
export function DailyActivityPanel({
  refreshKey = 0,
  date,
}: DailyActivityPanelProps) {
  const { token } = useAuth();
  const { today, timezone } = useSite();
  const targetDate = date ?? today;
  const [stats, setStats] = useState<DailyStats | null>(null);
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    if (!token) {
      setLoading(false);
      return;
    }
    setLoading(true);
    try {
      const res = await fetch(
        `${API_ENDPOINTS.ALERTS.DAILY_STATS}?date=${encodeURIComponent(targetDate)}`,
        { headers: { Authorization: `Bearer ${token}` } },
      );
      if (res.ok) {
        const data = (await res.json()) as DailyStats;
        setStats(data);
      }
    } catch {
      // Graphiques indisponibles : état vide.
    } finally {
      setLoading(false);
    }
  }, [token, targetDate]);

  useEffect(() => {
    void load();
  }, [load]);

  useEffect(() => {
    if (refreshKey === 0) return;
    const timer = setTimeout(() => void load(), 800);
    return () => clearTimeout(timer);
  }, [refreshKey, load]);

  const severityData = useMemo(() => {
    if (!stats) return [];
    return Object.entries(stats.by_severity ?? {}).map(([key, count]) => ({
      label: SEVERITY_LABELS[key] ?? key,
      count,
    }));
  }, [stats]);

  const hourData = stats?.by_hour ?? [];

  return (
    <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
      <Card className="border-border bg-card">
        <CardHeader>
          <CardTitle className="text-sm font-medium text-foreground">
            Activité horaire du jour
          </CardTitle>
          <CardDescription className="text-xs text-muted-foreground">
            Jour local {targetDate} ({stats?.timezone ?? timezone}) · bornes
            00:00 à 24:00
          </CardDescription>
        </CardHeader>
        <CardContent>
          {loading && !stats ? (
            <div className="flex h-[220px] items-center justify-center text-xs italic text-muted-foreground">
              Chargement…
            </div>
          ) : !stats || stats.total === 0 ? (
            <div className="flex h-[220px] items-center justify-center text-center font-data-mono text-xs italic text-muted-foreground">
              Aucune alerte sur ce jour.
            </div>
          ) : (
            <ChartContainer
              config={hourConfig}
              className="aspect-auto h-[220px] w-full"
            >
              <AreaChart data={hourData} margin={{ left: 4, right: 8 }}>
                <CartesianGrid vertical={false} stroke="var(--border)" />
                <XAxis
                  dataKey="hour"
                  tickLine={false}
                  axisLine={false}
                  tickMargin={8}
                  interval={3}
                  tick={{ fill: "var(--muted-foreground)", fontSize: 10 }}
                />
                <ChartTooltip
                  cursor={false}
                  content={<ChartTooltipContent indicator="line" />}
                />
                <Area
                  dataKey="total"
                  type="monotone"
                  fill="var(--color-total)"
                  fillOpacity={0.18}
                  stroke="var(--color-total)"
                  strokeWidth={2}
                />
                <Area
                  dataKey="critical"
                  type="monotone"
                  fill="var(--color-critical)"
                  fillOpacity={0.25}
                  stroke="var(--color-critical)"
                  strokeWidth={1.5}
                  strokeDasharray="5 3"
                />
              </AreaChart>
            </ChartContainer>
          )}
          {stats && (
            <div className="mt-3 grid grid-cols-2 gap-2 text-[11px] text-muted-foreground sm:grid-cols-4">
              <span>
                Total :{" "}
                <strong className="text-foreground">{stats.total}</strong>
              </span>
              <span>
                Critiques :{" "}
                <strong className="text-foreground">{stats.critical}</strong>
              </span>
              <span>
                Bloquées :{" "}
                <strong className="text-foreground">{stats.blocked}</strong>
              </span>
              <span>
                Sources :{" "}
                <strong className="text-foreground">
                  {stats.unique_sources}
                </strong>
              </span>
            </div>
          )}
        </CardContent>
      </Card>

      <Card className="border-border bg-card">
        <CardHeader>
          <CardTitle className="text-sm font-medium text-foreground">
            Répartition par sévérité (jour)
          </CardTitle>
          <CardDescription className="text-xs text-muted-foreground">
            Compteurs exacts de la journée sélectionnée
          </CardDescription>
        </CardHeader>
        <CardContent>
          {loading && !stats ? (
            <div className="flex h-[220px] items-center justify-center text-xs italic text-muted-foreground">
              Chargement…
            </div>
          ) : severityData.length === 0 ? (
            <div className="flex h-[220px] items-center justify-center text-center font-data-mono text-xs italic text-muted-foreground">
              Aucune alerte sur ce jour.
            </div>
          ) : (
            <ChartContainer
              config={severityConfig}
              className="aspect-auto h-[220px] w-full"
            >
              <BarChart data={severityData} margin={{ left: 4, right: 8 }}>
                <CartesianGrid vertical={false} stroke="var(--border)" />
                <XAxis
                  dataKey="label"
                  tickLine={false}
                  axisLine={false}
                  tickMargin={8}
                  tick={{ fill: "var(--muted-foreground)", fontSize: 10 }}
                />
                <ChartTooltip
                  cursor={false}
                  content={<ChartTooltipContent hideLabel />}
                />
                <Bar
                  dataKey="count"
                  fill="var(--color-count)"
                  radius={[4, 4, 0, 0]}
                />
              </BarChart>
            </ChartContainer>
          )}
          {stats && (
            <div className="mt-3 text-[11px] text-muted-foreground">
              À traiter :{" "}
              <strong className="text-foreground">{stats.pending}</strong> ·
              Bloquées :{" "}
              <strong className="text-foreground">{stats.blocked}</strong>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
