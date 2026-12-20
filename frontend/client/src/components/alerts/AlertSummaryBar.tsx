import { ShieldAlert, ShieldX, ShieldCheck, Pause, Play } from "lucide-react";
import type { IPActivity } from "@/hooks/useLiveAlertBuffer";
import { normalizeSeverity } from "@/lib/logs";

interface SeverityIconProps {
  level: IPActivity["maxSeverity"];
  className?: string;
}

const SeverityIcon = ({ level, className = "" }: SeverityIconProps) => {
  const normalized = normalizeSeverity(level);
  switch (normalized) {
    case "critique":
      return <ShieldX className={`h-3 w-3 ${className}`} aria-hidden="true" />;
    case "warning":
      return <ShieldAlert className={`h-3 w-3 ${className}`} aria-hidden="true" />;
    case "normal":
      return <ShieldCheck className={`h-3 w-3 ${className}`} aria-hidden="true" />;
    default:
      return null;
  }
};

interface AlertSummaryBarProps {
  /** IP actives (top 3) */
  topIPs: IPActivity[];
  /** Nombre total d'IP actives */
  activeIPCount?: number;
  /** Nombre total de nouvelles alertes */
  totalNewAlerts?: number;
  /** Nombre d'alertes arrivées pendant la pause */
  pendingCount: number;
  /** Temps réel en pause */
  isPaused: boolean;
  /** Callback pour basculer pause/reprise */
  onTogglePause: () => void;
  /** Callback pour forcer la reprise (clic sur badge) */
  onResume: () => void;
}

/**
 * Bandeau compact temps réel au-dessus du tableau.
 * - Affiche : "N IP actives · X nouvelles alertes" + top 3 IP avec sévérité max
 * - Mise à jour max 1 fois/seconde (géré par useLiveAlertBuffer)
 * - Bouton Pause/Reprendre + badge +N en pause
 * - aria-live="polite" pour lecteurs d'écran
 */
export function AlertSummaryBar({
  topIPs,
  activeIPCount,
  totalNewAlerts,
  pendingCount,
  isPaused,
  onTogglePause,
  onResume,
}: AlertSummaryBarProps) {
  const activeCount = activeIPCount ?? topIPs.length;
  const totalAlerts = totalNewAlerts ?? topIPs.reduce((sum, ip) => sum + ip.count, 0);

  if (activeCount === 0 && totalAlerts === 0 && pendingCount === 0 && !isPaused) {
    return null;
  }

  return (
    <div
      className="rounded-md border border-border bg-card p-3 transition-colors"
      role="status"
      aria-live="polite"
      aria-atomic="true"
    >
      <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
        <div className="flex flex-wrap items-center gap-3 text-[11px] text-muted-foreground">
          {(activeCount > 0 || totalAlerts > 0) && (
            <span className="font-data-mono font-semibold text-foreground">
              {activeCount} IP active{activeCount > 1 ? "s" : ""} ·{" "}
              {totalAlerts} nouvelle{totalAlerts > 1 ? "s" : ""} alerte
              {totalAlerts > 1 ? "s" : ""}
            </span>
          )}
          {isPaused && pendingCount > 0 && (
            <span className="font-data-mono font-semibold text-foreground">
              +{pendingCount} en attente
            </span>
          )}
        </div>

        {topIPs.length > 0 && (
          <div className="flex flex-wrap items-center gap-2 text-[11px]">
            {topIPs.slice(0, 3).map((ip) => (
              <span
                key={ip.ip}
                className="flex items-center gap-1 rounded-sm border border-border bg-background px-2 py-0.5 font-data-mono"
              >
                <SeverityIcon level={ip.maxSeverity} />
                <span className="font-medium">{ip.ip}</span>
                <span className="text-muted-foreground">({ip.count})</span>
              </span>
            ))}
          </div>
        )}

        <div className="flex items-center gap-2">
          {isPaused && pendingCount > 0 && (
            <button
              type="button"
              onClick={onResume}
              className="inline-flex items-center gap-1 rounded-sm border border-border bg-background px-2 py-1 text-[11px] font-semibold text-foreground transition-colors hover:bg-muted"
              aria-label={`${pendingCount} alerte${pendingCount > 1 ? "s" : ""} en attente - Cliquer pour reprendre`}
            >
              <span className="font-data-mono">+{pendingCount}</span>
              <span>Reprendre</span>
            </button>
          )}

          <button
            type="button"
            onClick={onTogglePause}
            aria-pressed={isPaused}
            aria-label={
              isPaused
                ? "Reprendre le flux temps réel"
                : "Mettre en pause le flux temps réel"
            }
            className="inline-flex items-center gap-1 rounded-sm border border-border bg-background px-2 py-1 text-[11px] font-semibold text-foreground transition-colors hover:bg-muted"
          >
            {isPaused ? (
              <Play className="h-3.5 w-3.5" aria-hidden="true" />
            ) : (
              <Pause className="h-3.5 w-3.5" aria-hidden="true" />
            )}
            {isPaused ? "Reprendre" : "Pause"}
          </button>
        </div>
      </div>
    </div>
  );
}
