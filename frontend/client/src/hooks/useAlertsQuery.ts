import { useCallback, useEffect, useRef, useState } from "react";
import { API_ENDPOINTS } from "@/config";
import type {
  AlertSearchParams,
  AlertSearchResponse,
  GroupedAlertsParams,
  GroupedAlertsResponse,
} from "@/components/types";

type AlertsMode = "detailed" | "grouped";

interface UseAlertsQueryOptions {
  /** Jeton d'authentification (Bearer) */
  token: string | null;
  /** Mode de la vue : "detailed" pour /search, "grouped" pour /grouped */
  mode: AlertsMode;
  /** Paramètres de recherche/groupement (filtres) */
  params: AlertSearchParams | GroupedAlertsParams;
  /** Active ou non l'appel (vue non affichée, filtre non supporté par l'API) */
  enabled?: boolean;
}

interface UseAlertsQueryResult<T> {
  data: T | null;
  loading: boolean;
  error: Error | null;
  refetch: () => Promise<void>;
}

/**
 * Hook pour interroger /alerts/search ou /alerts/grouped avec :
 * - appel initial et sur changement de paramètres (anti-rebond géré par l'appelant)
 * - annulation des requêtes obsolètes (AbortController)
 * - un seul appel en vol
 * - jeton via le mécanisme existant (Bearer)
 */
export function useAlertsQuery<T = AlertSearchResponse | GroupedAlertsResponse>({
  token,
  mode,
  params,
  enabled = true,
}: UseAlertsQueryOptions): UseAlertsQueryResult<T> {
  const [data, setData] = useState<T | null>(null);
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<Error | null>(null);
  const abortRef = useRef<AbortController | null>(null);
  const seqRef = useRef<number>(0);
  const paramsKey = JSON.stringify(params);

  const run = useCallback(async () => {
    if (!token) {
      abortRef.current?.abort();
      setData(null);
      setLoading(false);
      setError(new Error("Session requise"));
      return;
    }

    // Annuler la requête précédente (une seule requête en vol par vue)
    if (abortRef.current) {
      abortRef.current.abort();
    }
    const controller = new AbortController();
    abortRef.current = controller;
    const seq = ++seqRef.current;

    const base =
      mode === "detailed"
        ? API_ENDPOINTS.ALERTS.SEARCH
        : API_ENDPOINTS.ALERTS.GROUPED;
    const searchParams = new URLSearchParams();
    Object.entries(JSON.parse(paramsKey) as Record<string, unknown>).forEach(
      ([key, value]) => {
        if (value !== undefined && value !== null && value !== "") {
          searchParams.append(key, String(value));
        }
      },
    );

    setLoading(true);
    setError(null);
    try {
      const response = await fetch(`${base}?${searchParams.toString()}`, {
        method: "GET",
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json",
        },
        signal: controller.signal,
      });
      if (!response.ok) {
        throw new Error(`Erreur HTTP ${response.status}`);
      }
      const json = (await response.json()) as T;
      if (seq !== seqRef.current) return;
      setData(json);
      setError(null);
    } catch (err) {
      if (err instanceof Error && err.name === "AbortError") return;
      if (seq !== seqRef.current) return;
      setData(null);
      setError(err instanceof Error ? err : new Error("Erreur inconnue"));
    } finally {
      if (seq === seqRef.current) {
        setLoading(false);
      }
    }
  }, [token, mode, paramsKey]);

  useEffect(() => {
    if (!enabled) {
      abortRef.current?.abort();
      setLoading(false);
      return;
    }
    void run();
    return () => {
      abortRef.current?.abort();
    };
  }, [enabled, run]);

  const refetch = useCallback(async () => {
    await run();
  }, [run]);

  return { data, loading, error, refetch };
}
