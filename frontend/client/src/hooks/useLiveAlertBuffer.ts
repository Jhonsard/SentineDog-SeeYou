import { useCallback, useEffect, useRef, useState } from "react";
import type { Alert } from "@/components/types";

export type LiveSeverity = "normal" | "warning" | "critique" | "tres_critique";

export interface IPActivity {
  ip: string;
  count: number;
  maxSeverity: LiveSeverity;
  lastSeen: string;
}

interface UseLiveAlertBufferResult {
  /** Top 3 IP actives (mises à jour au plus 1 fois par seconde) */
  topIPs: IPActivity[];
  /** Total des nouvelles alertes à afficher */
  totalNewAlerts: number;
  /** Nombre d'IP actives distinctes */
  activeIPCount: number;
  /** Nombre d'alertes arrivées pendant la pause */
  pendingCount: number;
  /** Temps réel actif ou en pause */
  isPaused: boolean;
  /** Basculer pause/reprise */
  togglePause: () => void;
  /** Reprendre et appliquer une seule mise à jour groupée */
  resume: () => void;
  /** Appliquer immédiatement l'agrégat courant */
  flush: () => void;
}

const SEVERITY_ORDER: Record<LiveSeverity, number> = {
  normal: 0,
  warning: 1,
  critique: 2,
  tres_critique: 3,
};

function asSeverity(value: unknown): LiveSeverity {
  switch (String(value ?? "").toLowerCase()) {
    case "critique":
      return "critique";
    case "tres_critique":
      return "tres_critique";
    case "warning":
      return "warning";
    default:
      return "normal";
  }
}

/**
 * Agrège les nouvelles alertes reçues (prop `alerts`) par IP source.
 * - Les alertes déjà présentes au montage ne comptent pas comme nouvelles.
 * - Affichage mis à jour au maximum 1 fois par seconde (minuteur setTimeout).
 * - Pause : l'écran est figé et les arrivées sont comptées ; reprise : une
 *   seule mise à jour groupée.
 * - État uniquement en mémoire.
 */
export function useLiveAlertBuffer(alerts: Alert[]): UseLiveAlertBufferResult {
  const [topIPs, setTopIPs] = useState<IPActivity[]>([]);
  const [totalNewAlerts, setTotalNewAlerts] = useState<number>(0);
  const [activeIPCount, setActiveIPCount] = useState<number>(0);
  const [pendingCount, setPendingCount] = useState<number>(0);
  const [isPaused, setIsPaused] = useState<boolean>(false);

  const seenRef = useRef<Set<number>>(new Set());
  const initializedRef = useRef<boolean>(false);
  const aggregateRef = useRef<Map<string, IPActivity>>(new Map());
  const pausedQueueRef = useRef<Alert[]>([]);
  const pendingRef = useRef<number>(0);
  const pausedRef = useRef<boolean>(false);
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const dirtyRef = useRef<boolean>(false);
  const lastUpdateRef = useRef<number>(0);

  const applyDisplay = useCallback(() => {
    const values = Array.from(aggregateRef.current.values());
    const sorted = values.sort((a, b) => b.count - a.count);
    setTopIPs(sorted.slice(0, 3));
    setActiveIPCount(sorted.length);
    setTotalNewAlerts(sorted.reduce((sum, item) => sum + item.count, 0));
  }, []);

  const scheduleDisplay = useCallback(() => {
    if (timerRef.current) return;
    const elapsed = Date.now() - lastUpdateRef.current;
    const delay = Math.max(0, 1000 - elapsed);
    timerRef.current = setTimeout(() => {
      timerRef.current = null;
      lastUpdateRef.current = Date.now();
      applyDisplay();
      if (dirtyRef.current) {
        dirtyRef.current = false;
        scheduleDisplay();
      }
    }, delay);
  }, [applyDisplay]);

  const addToAggregate = useCallback((alert: Alert) => {
    const severity = asSeverity(alert.severity);
    const existing = aggregateRef.current.get(alert.source_ip);
    if (existing) {
      existing.count += 1;
      if (SEVERITY_ORDER[severity] > SEVERITY_ORDER[existing.maxSeverity]) {
        existing.maxSeverity = severity;
      }
      if (
        alert.timestamp &&
        new Date(alert.timestamp).getTime() > new Date(existing.lastSeen).getTime()
      ) {
        existing.lastSeen = alert.timestamp;
      }
    } else {
      aggregateRef.current.set(alert.source_ip, {
        ip: alert.source_ip,
        count: 1,
        maxSeverity: severity,
        lastSeen: alert.timestamp,
      });
    }
  }, []);

  // Détecter les nouvelles alertes (diff par identifiant)
  useEffect(() => {
    if (!initializedRef.current) {
      initializedRef.current = true;
      for (const alert of alerts) {
        seenRef.current.add(alert.id);
      }
      return;
    }

    const fresh = alerts.filter((alert) => !seenRef.current.has(alert.id));
    if (fresh.length === 0) return;

    for (const alert of fresh) {
      seenRef.current.add(alert.id);
    }

    if (pausedRef.current) {
      for (const alert of fresh) {
        if (pausedQueueRef.current.length < 500) {
          pausedQueueRef.current.push(alert);
        }
        pendingRef.current += 1;
      }
      setPendingCount(pendingRef.current);
      return;
    }

    for (const alert of fresh) {
      addToAggregate(alert);
    }
    dirtyRef.current = true;
    scheduleDisplay();
  }, [alerts, addToAggregate, scheduleDisplay]);

  const togglePause = useCallback(() => {
    if (pausedRef.current) {
      // Reprise : appliquer le tampon en une seule mise à jour
      pausedRef.current = false;
      for (const alert of pausedQueueRef.current) {
        addToAggregate(alert);
      }
      pausedQueueRef.current = [];
      pendingRef.current = 0;
      setPendingCount(0);
      dirtyRef.current = false;
      lastUpdateRef.current = Date.now();
      applyDisplay();
      setIsPaused(false);
    } else {
      pausedRef.current = true;
      setIsPaused(true);
    }
  }, [addToAggregate, applyDisplay]);

  const resume = useCallback(() => {
    if (!pausedRef.current) return;
    togglePause();
  }, [togglePause]);

  const flush = useCallback(() => {
    lastUpdateRef.current = Date.now();
    dirtyRef.current = false;
    applyDisplay();
  }, [applyDisplay]);

  useEffect(() => {
    return () => {
      if (timerRef.current) {
        clearTimeout(timerRef.current);
        timerRef.current = null;
      }
    };
  }, []);

  return {
    topIPs,
    totalNewAlerts,
    activeIPCount,
    pendingCount,
    isPaused,
    togglePause,
    resume,
    flush,
  };
}
