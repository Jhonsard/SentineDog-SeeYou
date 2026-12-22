import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useState,
  ReactNode,
} from "react";
import { useAuth } from "./AuthContext";
import { API_ENDPOINTS } from "@/config";

interface SiteInfo {
  id?: number;
  name?: string;
  timezone?: string;
  is_primary_admin?: boolean;
}

interface SiteContextType {
  /** Nom du site (identité centralisée, jamais stocké en localStorage). */
  siteName: string;
  /** Fuseau IANA du site (ex. Africa/Lubumbashi). */
  timezone: string;
  /** Vrai si l'utilisateur connecté est l'administrateur principal. */
  isPrimaryAdmin: boolean;
  /** Date locale du site au format AAAA-MM-JJ, mise à jour à minuit. */
  today: string;
  loading: boolean;
  refreshSite: () => Promise<void>;
  renameSite: (name: string) => Promise<{ ok: boolean; error?: string }>;
}

const DEFAULT_TIMEZONE = "Africa/Lubumbashi";

function localDateInZone(timezone: string): string {
  try {
    return new Intl.DateTimeFormat("en-CA", {
      timeZone: timezone || DEFAULT_TIMEZONE,
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
    }).format(new Date());
  } catch {
    return new Intl.DateTimeFormat("en-CA", {
      timeZone: DEFAULT_TIMEZONE,
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
    }).format(new Date());
  }
}

const SiteContext = createContext<SiteContextType | undefined>(undefined);

export function SiteProvider({ children }: { children: ReactNode }) {
  const { token } = useAuth();
  const [siteName, setSiteName] = useState("SeeYou");
  const [timezone, setTimezone] = useState(DEFAULT_TIMEZONE);
  const [isPrimaryAdmin, setIsPrimaryAdmin] = useState(false);
  const [today, setToday] = useState(() => localDateInZone(DEFAULT_TIMEZONE));
  const [loading, setLoading] = useState(true);

  const applySite = useCallback((data: SiteInfo) => {
    if (typeof data.name === "string" && data.name.trim()) {
      setSiteName(data.name.trim());
    }
    if (typeof data.timezone === "string" && data.timezone.trim()) {
      setTimezone(data.timezone.trim());
    }
    setIsPrimaryAdmin(Boolean(data.is_primary_admin));
  }, []);

  const refreshSite = useCallback(async () => {
    try {
      const url = token ? API_ENDPOINTS.SITE.INFO : API_ENDPOINTS.SITE.PUBLIC;
      const res = await fetch(url, {
        headers: token ? { Authorization: `Bearer ${token}` } : {},
      });
      if (!res.ok) return;
      const data = await res.json();
      applySite(data);
    } catch {
      // Identité indisponible : on garde les valeurs par défaut.
    } finally {
      setLoading(false);
    }
  }, [token, applySite]);

  useEffect(() => {
    setLoading(true);
    void refreshSite();
  }, [refreshSite]);

  // Date locale du site : recalcul périodique pour basculer à minuit.
  useEffect(() => {
    setToday(localDateInZone(timezone));
    const interval = setInterval(() => {
      setToday(localDateInZone(timezone));
    }, 30_000);
    return () => clearInterval(interval);
  }, [timezone]);

  useEffect(() => {
    document.title = `${siteName} · SeeYou`;
  }, [siteName]);

  const renameSite = useCallback(
    async (name: string): Promise<{ ok: boolean; error?: string }> => {
      if (!token) return { ok: false, error: "Session requise." };
      try {
        const res = await fetch(API_ENDPOINTS.SITE.INFO, {
          method: "PUT",
          headers: {
            Authorization: `Bearer ${token}`,
            "Content-Type": "application/json",
          },
          body: JSON.stringify({ name }),
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          return { ok: false, error: data.detail || "Renommage impossible." };
        }
        applySite(data);
        return { ok: true };
      } catch {
        return { ok: false, error: "Impossible de joindre le serveur." };
      }
    },
    [token, applySite],
  );

  return (
    <SiteContext.Provider
      value={{
        siteName,
        timezone,
        isPrimaryAdmin,
        today,
        loading,
        refreshSite,
        renameSite,
      }}
    >
      {children}
    </SiteContext.Provider>
  );
}

export function useSite() {
  const context = useContext(SiteContext);
  if (!context)
    throw new Error("useSite doit être utilisé au sein d'un SiteProvider");
  return context;
}
