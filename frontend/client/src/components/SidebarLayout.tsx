import React, { useState, useEffect, useCallback, useRef } from "react";
import { RefreshCw, Gavel } from "lucide-react";
import { toast } from "sonner";
import MetricCardsGrid from "./MetricCardsGrid";
import { TrafficAttackChart } from "./TrafficAttackChart";
import { AlertFeed } from "./AlertFeed";
import { AlertChartViews } from "./alerts/AlertChartViews";
import { EngineHealthPanel } from "./dashboard/EngineHealthPanel";
import { DailyActivityPanel } from "./dashboard/DailyActivityPanel";
import { RecentAlertsPanel } from "./dashboard/RecentAlertsPanel";
import { AIPanel } from "./dashboard/AIPanel";
import { NetworkTrafficView } from "./dashboard/NetworkTrafficView";
import { EndpointSecurityView } from "./dashboard/EndpointSecurityView";
import { Alert, AttackAverageData, SnifferStats } from "./types";
import BannedHosts from "./BannedHosts";
import Alerts from "../pages/Alerts";
import Reports from "../pages/Reports";
import ThreatIntel from "../pages/ThreatIntel";
import LogsHub from "../pages/LogsHub";
import AssetsHub from "../pages/AssetsHub";
import Settings from "../pages/Settings";
import AnalystsManagement from "../pages/AnalystsManagement";
import Account from "../pages/Account";
import NetworkInterfaceCard from "./NetworkInterfaceCard";
import { useAuth } from "../contexts/AuthContext";
import { useSite } from "../contexts/SiteContext";
import { useAI } from "../contexts/AIContext";
import { ThemeToggle } from "./ThemeToggle";
import { AppSidebar } from "./app-sidebar";
import {
  SidebarProvider,
  SidebarInset,
  SidebarTrigger,
} from "@/components/ui/sidebar";
import {
  Breadcrumb,
  BreadcrumbItem,
  BreadcrumbLink,
  BreadcrumbList,
  BreadcrumbPage,
  BreadcrumbSeparator,
} from "@/components/ui/breadcrumb";
import { Separator } from "@/components/ui/separator";
import { API_ENDPOINTS } from "../config";

type Tab =
  | "dashboard"
  | "alerts"
  | "reports"
  | "network"
  | "endpoint"
  | "blacklist"
  | "threat-intel"
  | "logs"
  | "assets"
  | "settings"
  | "profile"
  | "analysts"
  | "account"
  | "nodes"
  | "interface";

const PAGE_TITLES: Record<Tab, string> = {
  dashboard: "Vue d'ensemble",
  alerts: "Alertes",
  reports: "Rapports",
  network: "Réseau",
  endpoint: "Terminaux",
  logs: "Journaux",
  blacklist: "Liste noire",
  "threat-intel": "Threat intelligence",
  assets: "Actifs",
  settings: "Paramètres",
  profile: "Mon compte",
  interface: "Interface réseau",
  analysts: "Gestion des analystes",
  account: "Mon compte",
  nodes: "Nœuds",
};

// État d'apparence conservé entre deux rechargements.
const SIDEBAR_KEY = "sidebar-open";
const ACTIVE_TAB_KEY = "active-tab";
const ROUTE_TABS: Tab[] = ["alerts", "reports", "logs", "nodes"];

function getStoredSidebarOpen() {
  try {
    const stored = window.localStorage.getItem(SIDEBAR_KEY);
    if (stored === "true") return true;
    if (stored === "false") return false;
  } catch {
    // Stockage indisponible : repli sur l'état ouvert.
  }
  return true;
}

function getStoredTab(): Tab | null {
  try {
    const stored = window.localStorage.getItem(ACTIVE_TAB_KEY);
    if (!stored || !(stored in PAGE_TITLES)) return null;
    const tab = stored as Tab;
    return ROUTE_TABS.includes(tab) ? null : tab;
  } catch {
    return null;
  }
}

function formatSyncTime() {
  return new Intl.DateTimeFormat("fr-FR", {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  }).format(new Date());
}

interface SidebarLayoutProps {
  initialTab?: Tab;
}

export function SidebarLayout({ initialTab }: SidebarLayoutProps) {
  const { token, logout, role, mustChangePassword } = useAuth();
  const { siteName, isPrimaryAdmin } = useSite();
  const isAdmin = role === "admin";
  const { fetchStatus: loadAiStatus } = useAI();
  const tokenRef = useRef(token);
  tokenRef.current = token;
  const logoutRef = useRef(logout);
  logoutRef.current = logout;

  // --- ÉTATS GLOBALISÉS ET SYNCHRONISÉS ---
  const [isSidebarOpen, setIsSidebarOpen] =
    useState<boolean>(getStoredSidebarOpen);
  const [currentTab, setCurrentTab] = useState<Tab>(
    () => initialTab ?? getStoredTab() ?? "dashboard",
  );
  const [lastSync, setLastSync] = useState<string | null>(null);
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [history, setHistory] = useState<AttackAverageData[]>([]);
  const [wsConnected, setWsConnected] = useState<boolean>(false);
  const [isMonitoring, setIsMonitoring] = useState<boolean>(false);
  const [engineBusy, setEngineBusy] = useState<boolean>(false);
  const [interfaceReady, setInterfaceReady] = useState<boolean>(false);
  const [selectedInterface, setSelectedInterface] = useState<string | null>(null);
  const [refreshing, setRefreshing] = useState<boolean>(false);
  const [summaryTick, setSummaryTick] = useState(0);
  const [stats, setStats] = useState<SnifferStats>({
    pps: 0,
    network_load: "—",
    checksum_errors: 0,
    total_alerts: 0,
    active_critical: 0,
    blocked_hosts: 0,
    avg_events_min: 0,
  });
  const [showBanModal, setShowBanModal] = useState<{
    id: number;
    ip: string;
    reason: string;
  } | null>(null);
  const [profileIncomplete, setProfileIncomplete] = useState(false);
  const [profileForm, setProfileForm] = useState({
    full_name: "",
    telephone: "",
    site: "",
  });
  const [savingProfile, setSavingProfile] = useState(false);

  // --- CHANTIER A : Dashboard exact ---
  // Refs pour le rechargement groupé du résumé (débounce 500ms)
  const summaryTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const fetchSummaryRef = useRef<(() => Promise<void>) | null>(null);

  const scheduleSummaryRefresh = useCallback(() => {
    if (summaryTimerRef.current) {
      clearTimeout(summaryTimerRef.current);
    }
    summaryTimerRef.current = setTimeout(() => {
      if (fetchSummaryRef.current) {
        fetchSummaryRef.current();
      }
    }, 500);
  }, []);

  // Persiste l'état d'apparence : sidebar repliée et onglet actif.
  useEffect(() => {
    try {
      window.localStorage.setItem(SIDEBAR_KEY, String(isSidebarOpen));
    } catch {
      // Stockage indisponible : état conservé en mémoire.
    }
  }, [isSidebarOpen]);

  useEffect(() => {
    if (ROUTE_TABS.includes(currentTab)) return;
    try {
      window.localStorage.setItem(ACTIVE_TAB_KEY, currentTab);
    } catch {
      // Stockage indisponible : état conservé en mémoire.
    }
  }, [currentTab]);

  // --- CHARGEMENT INITIAL DE L'HISTORIQUE PERMANENT ---
  useEffect(() => {
    const fetchAlertsHistory = async () => {
      if (!token) return;

      try {
        const response = await fetch(
          `${API_ENDPOINTS.ALERTS.HISTORY}?limit=100`,
          {
            method: "GET",
            headers: {
              Authorization: `Bearer ${token}`,
              "Content-Type": "application/json",
            },
          },
        );

        if (response.ok) {
          const data = await response.json();
          setAlerts(data);
          setLastSync(formatSyncTime());
        } else {
          console.error(
            "Échec de synchronisation avec l'historique permanent de la BDD.",
          );
        }
      } catch (error) {
        console.error(
          "Erreur réseau lors du chargement de l'historique permanent:",
          error,
        );
      }
    };

    fetchAlertsHistory();
  }, [token]);

  // --- RÉCUPÉRATION DE L'HISTORIQUE DES GRAPHES ---
  useEffect(() => {
    const fetchHistory = async () => {
      try {
        const res = await fetch(API_ENDPOINTS.ALERTS.STATS_HISTORY);
        if (res.ok) {
          const data = await res.json();
          const adaptedData = data.map((item: any) => ({
            time: item.time,
            normal_count: 0,
            attack_count: item["Moyenne d'Attaques"] || 0,
          }));
          setHistory(adaptedData);
        }
      } catch (e) {
        console.error("Failed to fetch history", e);
      }
    };

    fetchHistory();
  }, []);

  // --- PIPELINE DE STREAMING TEMPS RÉEL OPTIMISÉ ---
  useEffect(() => {
    const wsRef: { current: WebSocket | null } = { current: null };
    let reconnectTimeout: NodeJS.Timeout;
    let heartbeatInterval: NodeJS.Timeout;

    const connectWebSocket = () => {
      if (!isMonitoring) return;

      wsRef.current = new WebSocket(API_ENDPOINTS.WEBSOCKET.ALERTS);

      wsRef.current.onopen = () => {
        if (tokenRef.current) {
          wsRef.current?.send(JSON.stringify({ token: tokenRef.current }));
        }
        setWsConnected(true);
        toast.success("Canal de streaming réseau établi avec le sniffer.");

        heartbeatInterval = setInterval(() => {
          if (wsRef.current && wsRef.current.readyState === WebSocket.OPEN) {
            wsRef.current.send("ping");
          }
        }, 30000);
      };

      wsRef.current.onmessage = (event) => {
        if (event.data === "pong") return;

        try {
          const message = JSON.parse(event.data);

          // CHANTIER A : filtrer les messages non-alertes (mitigation_pending, mitigation_updated, etc.)
          // et tout message sans adresse IP / type d'alerte (information backend).
          if (message.type || !message.source_ip || !message.alert_type) {
            // Message de contrôle ou information non-trafic : pas d'ajout au flux
            scheduleSummaryRefresh();
            return;
          }

          // C'est une alerte de trafic réseau
          const newAlert: Alert = message;

          // Utilisation d'une mise à jour fonctionnelle pure
          setAlerts((prevAlerts) => {
            const exists = prevAlerts.some((alt) => alt.id === newAlert.id);
            if (exists) return prevAlerts;

            // On limite à 100 éléments au premier plan pour maintenir les performances fluides
            return [newAlert, ...prevAlerts].slice(0, 100);
          });

          // Mise à jour incrémentale de pps seulement (les compteurs viennent de fetchSummary)
          setStats((prev) => ({
            ...prev,
            pps: (newAlert as any).pps || prev.pps,
          }));

          // Déclencher un refresh groupé des compteurs
          scheduleSummaryRefresh();
        } catch (e) {
          console.error("Erreur de parsing du paquet WebSocket:", e);
        }
      };

      wsRef.current.onclose = (event) => {
        setWsConnected(false);
        clearInterval(heartbeatInterval);

        // 1008 = violation de politique : le backend a rejeté le jeton (expiré/invalide).
        // Réessayer avec le même jeton ne peut pas aboutir, on termine la session.
        if (event.code === 1008) {
          toast.error("Session expirée : veuillez vous reconnecter.");
          logoutRef.current();
          return;
        }

        if (isMonitoring && !event.wasClean) {
          toast.info("Lien réseau perdu. Tentative de reconnexion dans 5s...");
          reconnectTimeout = setTimeout(() => {
            connectWebSocket();
          }, 5000);
        } else {
          toast.info("Flux temps réel suspendu.");
        }
      };
    };

    if (isMonitoring) {
      connectWebSocket();
    } else {
      if (wsRef.current) wsRef.current.close(1000, "Arrêt normal");
      setWsConnected(false);
    }

    return () => {
      if (wsRef.current) wsRef.current.close(1000, "Démontage");
      clearTimeout(reconnectTimeout);
      clearInterval(heartbeatInterval);
    };
  }, [isMonitoring, token]);

  // --- PILOTAGE RÉEL DU MOTEUR DE CAPTURE (SNIFFER) ---
  const fetchEngineStatus = useCallback(async () => {
    if (!token) return;
    try {
      const res = await fetch(API_ENDPOINTS.ENGINE.STATUS, {
        headers: { Authorization: `Bearer ${token}` },
      });
      if (res.ok) {
        const data = await res.json();
        setIsMonitoring(Boolean(data.sniffer_running));
        setInterfaceReady(Boolean(data.interface_ready));
        setSelectedInterface(data.selected_interface ?? null);
        setStats((prev) => ({
          ...prev,
          sniffer_running: Boolean(data.sniffer_running),
          pps: data?.queue?.packets_per_sec ?? prev.pps,
          network_load: `${data?.queue?.utilization_pct ?? 0}% file`,
          checksum_errors: data?.queue?.dropped_packets ?? 0,
        }));
      }
    } catch (error) {
      console.error("Impossible de lire l'état du moteur:", error);
    }
  }, [token]);

  useEffect(() => {
    if (!token) return;
    void fetchEngineStatus();
    const interval = setInterval(() => {
      void fetchEngineStatus();
    }, 5000);
    return () => clearInterval(interval);
  }, [token, fetchEngineStatus]);

  // --- CHANTIER A : fetchSummary pour le dashboard exact ---
  const fetchSummary = useCallback(async () => {
    if (!token) return;
    try {
      const res = await fetch(API_ENDPOINTS.DASHBOARD.SUMMARY, {
        headers: { Authorization: `Bearer ${token}` },
      });
      if (res.ok) {
        const data = await res.json();
        setStats((prev) => ({
          ...prev,
          total_alerts: data.total_alerts ?? prev.total_alerts,
          alerts_24h: data.alerts_24h,
          blocked_hosts: data.blocked_active ?? prev.blocked_hosts,
          blocked_pending: data.blocked_pending,
          active_critical: data.open_incidents ?? prev.active_critical,
          sniffer_running: data.sniffer_running,
          alerts_today: data.alerts_today,
          critical_today: data.critical_today,
          blocked_today: data.blocked_today,
          pending_today: data.pending_today,
          open_incidents_today: data.open_incidents_today,
        }));
        setSummaryTick((value) => value + 1);
      }
    } catch (error) {
      console.error("Échec fetchSummary:", error);
    }
  }, [token]);

  // Assigner la ref pour scheduleSummaryRefresh
  fetchSummaryRef.current = fetchSummary;

  // Chargement initial du résumé au montage
  useEffect(() => {
    if (token) {
      fetchSummary();
    }
  }, [fetchSummary]);

  // Rechargement périodique toutes les 10s même sniffer arrêté
  useEffect(() => {
    const interval = setInterval(() => {
      if (token) fetchSummary();
    }, 10000);
    return () => clearInterval(interval);
  }, [token, fetchSummary]);

  // Nettoyage du timer au démontage
  useEffect(() => {
    return () => {
      if (summaryTimerRef.current) {
        clearTimeout(summaryTimerRef.current);
      }
    };
  }, []);

  const handleStartEngine = useCallback(async () => {
    if (!token) {
      toast.error("Session administrateur requise pour armer le moteur.");
      return;
    }
    setEngineBusy(true);
    try {
      const res = await fetch(API_ENDPOINTS.ENGINE.SNIFFER_START, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` },
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok) {
        await fetchEngineStatus();
        await loadAiStatus();
        toast.success("Moteur de capture armé : le sniffer analyse le trafic.");
      } else {
        toast.error(data.detail || "Impossible d'armer le moteur de capture.");
      }
    } catch {
      toast.error("Contrôleur de capture injoignable.");
    } finally {
      setEngineBusy(false);
    }
  }, [token, fetchEngineStatus, loadAiStatus]);

  const handleStopEngine = useCallback(async () => {
    if (!token) return;
    setEngineBusy(true);
    try {
      const res = await fetch(API_ENDPOINTS.ENGINE.SNIFFER_STOP, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` },
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok) {
        await fetchEngineStatus();
        await loadAiStatus();
        toast.info("Moteur de capture désarmé.");
      } else {
        toast.error(
          data.detail || "Impossible de désarmer le moteur de capture.",
        );
      }
    } catch {
      toast.error("Contrôleur de capture injoignable.");
    } finally {
      setEngineBusy(false);
    }
  }, [token, fetchEngineStatus, loadAiStatus]);

  // --- ACTIONNEUR AUTOMATISÉ IPS MÉMOÏSÉ ---
  const handleValidateBlock = useCallback(
    async (alertId: number, sourceIp: string) => {
      if (!token) {
        toast.error("Opération refusée : session administrateur manquante.");
        return;
      }

      try {
        const response = await fetch(
          `${API_ENDPOINTS.ALERTS.VALIDATE_BLOCK(alertId)}`,
          {
            method: "POST",
            headers: {
              Authorization: `Bearer ${token}`,
              "Content-Type": "application/json",
            },
          },
        );

        const data = await response.json();

        if (response.ok) {
          toast.success(`Succès IPS : ${data.message}`);
          setAlerts((prevAlerts) =>
            prevAlerts.map((alt) =>
              alt.id === alertId
                ? {
                    ...alt,
                    is_blocked: true,
                    validated_by_admin: true,
                    is_manual_block: true,
                  }
                : alt,
            ),
          );
          // CHANTIER A : remplacer le +1 local par un refresh groupé
          scheduleSummaryRefresh();
        } else {
          toast.error(
            `Erreur IPS : ${data.detail || "Le pare-feu a rejeté la commande."}`,
          );
        }
      } catch (error) {
        toast.error(
          "Échec critique : le contrôleur de filtrage est injoignable.",
        );
      }
    },
    [token],
  );

  // --- HANDLERS ACTIONS DIRECTES SUR LE PARE-FEU RUTA (KERNEL INTERFACE) ---
  const handleOpenBanModal = async (alertId: number, ip: string) => {
    // Recherche du contexte du paquet pour documenter la justification du ban
    const targetAlert = alerts.find((a) => a.id === alertId);
    const reason = targetAlert
      ? `Interception d'une anomalie de type [${targetAlert.alert_type}] sur le protocole ${targetAlert.protocol}.`
      : "Activité malveillante répétée détectée par le moteur intelligent Snort.";

    setShowBanModal({ id: alertId, ip, reason });
  };

  const confirmBanHost = async () => {
    if (!showBanModal) return;

    // Utiliser le handler centralisé de validation de blocage
    await handleValidateBlock(showBanModal.id, showBanModal.ip);
    setShowBanModal(null);
  };

  // Rafraîchissement global des widgets du tableau de bord (KPIs) depuis le backend.
  // CHANTIER A : appelle fetchSummary() au lieu de compter sur 100 lignes.
  const refreshWidgets = async () => {
    setRefreshing(true);
    try {
      await fetchSummary();
      setLastSync(formatSyncTime());
    } catch (error) {
      console.error("Échec du rafraîchissement des widgets:", error);
    } finally {
      setTimeout(() => setRefreshing(false), 400);
    }
  };

  // Chargement initial du statut IA au montage et quand le token change
  useEffect(() => {
    if (token) {
      loadAiStatus();
    }
  }, [loadAiStatus, token]);

  // Étape « Compléter le profil » pour un administrateur dont le profil est incomplet
  useEffect(() => {
    if (!token) return;
    let active = true;
    (async () => {
      try {
        const res = await fetch(API_ENDPOINTS.AUTH.ME, {
          headers: { Authorization: `Bearer ${token}` },
        });
        if (!res.ok) return;
        const data = await res.json();
        if (!active) return;
        if (data.role === "admin" && data.profile_complete === false) {
          setProfileForm({
            full_name: data.full_name || "",
            telephone: data.telephone || "",
            site: data.nom_site || "",
          });
          setProfileIncomplete(true);
        }
      } catch {
        // Profil non vérifiable : pas de blocage.
      }
    })();
    return () => {
      active = false;
    };
  }, [token]);

  const saveProfile = useCallback(async () => {
    if (!token) return;
    setSavingProfile(true);
    try {
      const res = await fetch(API_ENDPOINTS.AUTH.PROFILE, {
        method: "PUT",
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify(profileForm),
      });
      if (res.ok) {
        setProfileIncomplete(false);
        toast.success("Profil complété.");
      } else {
        const data = await res.json().catch(() => ({}));
        toast.error(data.detail || "Enregistrement impossible.");
      }
    } catch {
      toast.error("Impossible de joindre le serveur.");
    } finally {
      setSavingProfile(false);
    }
  }, [token, profileForm]);

  const selectTab = (tab: Tab) => {
    setCurrentTab(tab);

    // /alerts est un vrai point d'entrée. On synchronise l'URL sans remonter
    // le shell : un remontage couperait le WebSocket et perdrait l'état
    // Start/Stop. Les autres onglets restent sous "/".
    if (typeof window !== "undefined") {
      const target =
        tab === "alerts"
          ? "/alerts"
          : tab === "reports"
            ? "/reports"
            : tab === "logs"
              ? "/logs"
              : tab === "nodes"
                ? "/nodes"
                : "/";
      if (window.location.pathname !== target) {
        window.history.replaceState({}, "", target);
      }
    }
  };

  if (mustChangePassword) {
    return <Account forceChange />;
  }

  return (
    <SidebarProvider
      open={isSidebarOpen}
      onOpenChange={setIsSidebarOpen}
      className="bg-background text-foreground antialiased"
    >
      <AppSidebar
        activeKey={currentTab}
        onSelect={(key) => selectTab(key as Tab)}
      />

      <SidebarInset className="h-svh overflow-hidden">
        <header className="flex h-[74px] shrink-0 items-center justify-between gap-3 border-b border-border bg-background px-4 lg:px-[30px]">
          <div className="flex min-w-0 items-center gap-3">
            <SidebarTrigger aria-label="Ouvrir ou fermer la navigation" />
            <Separator orientation="vertical" className="h-4" />
            <div className="min-w-0">
              <Breadcrumb>
                <BreadcrumbList>
                  <BreadcrumbItem className="hidden sm:block">
                    <BreadcrumbLink
                      href="#"
                      onClick={(event) => {
                        event.preventDefault();
                        selectTab("dashboard");
                      }}
                    >
                      SeeYou
                    </BreadcrumbLink>
                  </BreadcrumbItem>
                  <BreadcrumbSeparator className="hidden sm:block" />
                  <BreadcrumbItem>
                    <BreadcrumbPage>{PAGE_TITLES[currentTab]}</BreadcrumbPage>
                  </BreadcrumbItem>
                </BreadcrumbList>
              </Breadcrumb>
              <p className="mt-0.5 hidden truncate text-[11px] text-muted-foreground sm:block">
                Centre des opérations de sécurité · {siteName}
              </p>
            </div>
          </div>

          <div className="flex shrink-0 items-center gap-2.5">
            <span className="hidden items-center gap-1.5 text-[11px] font-semibold sm:inline-flex">
              <span
                aria-hidden="true"
                className={`h-[7px] w-[7px] rounded-full border border-current ${
                  wsConnected
                    ? "bg-foreground text-foreground"
                    : "bg-muted-foreground text-muted-foreground"
                }`}
              />
              {wsConnected ? "Systèmes opérationnels" : "Flux interrompu"}
            </span>
            <ThemeToggle />
            <button
              type="button"
              onClick={() => selectTab("account")}
              aria-label="Consulter le profil"
              className="grid h-9 w-9 place-items-center rounded-full border border-border bg-background text-[11px] font-bold text-foreground transition-colors hover:bg-muted"
            >
              AS
            </button>
          </div>
        </header>

        {/* Contenu */}
        <div className="custom-scrollbar flex-1 overflow-y-auto">
          <div className="mx-auto w-full max-w-[1500px]">
            {currentTab === "alerts" ? (
              <Alerts alerts={alerts} onValidateBlock={handleOpenBanModal} />
            ) : currentTab === "reports" ? (
              <Reports alerts={alerts} onBackToLogs={() => selectTab("logs")} />
            ) : currentTab === "blacklist" ? (
              <BannedHosts />
            ) : currentTab === "threat-intel" ? (
              <ThreatIntel liveAlerts={alerts} />
            ) : currentTab === "logs" ? (
              <LogsHub
                onOpenReports={() => selectTab("reports")}
                liveAlerts={alerts}
              />
            ) : currentTab === "assets" ? (
              <AssetsHub key="assets-hub" initialSection="assets" />
            ) : currentTab === "profile" ? (
              <Account />
            ) : currentTab === "nodes" ? (
              <AssetsHub key="nodes-hub" initialSection="nodes" />
            ) : currentTab === "analysts" ? (
              isAdmin ? (
                <AnalystsManagement />
              ) : (
                <div className="p-6 text-xs text-muted-foreground">
                  Accès réservé à l'administrateur.
                </div>
              )
            ) : currentTab === "interface" ? (
              <NetworkInterfaceCard />
            ) : currentTab === "account" ? (
              <Account />
            ) : currentTab === "settings" ? (
              <Settings />
            ) : currentTab === "network" ? (
              <div className="p-4 sm:p-6 lg:px-[30px] lg:py-[28px]">
                <NetworkTrafficView
                  stats={stats}
                  alerts={isMonitoring ? alerts : []}
                  engineRunning={isMonitoring}
                />
              </div>
            ) : currentTab === "endpoint" ? (
              <div className="p-4 sm:p-6 lg:px-[30px] lg:py-[28px]">
                <EndpointSecurityView />
              </div>
            ) : (
              <div className="flex flex-col gap-3 p-4 sm:gap-4 sm:p-6 lg:px-[30px] lg:py-[28px]">
                {/* EN-TÊTE DE LA VUE D'ENSEMBLE */}
                <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
                  <div>
                    <p className="text-[10px] font-bold uppercase tracking-[0.14em] text-muted-foreground">
                      Situation actuelle
                    </p>
                    <h2 className="mt-1 text-2xl font-semibold tracking-[-0.02em] text-foreground">
                      Bonjour, équipe SOC
                    </h2>
                    <p className="mt-1 text-[11px] text-muted-foreground">
                      {lastSync
                        ? `Dernière synchronisation à ${lastSync}`
                        : "Synchronisation en attente"}{" "}
                      ·{" "}
                      {wsConnected
                        ? "flux temps réel actif"
                        : "flux temps réel inactif"}
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={refreshWidgets}
                    disabled={refreshing}
                    className="inline-flex items-center gap-2 self-start rounded-[4px] border border-border bg-background px-3 py-2 text-xs font-semibold text-foreground transition-colors hover:bg-muted disabled:opacity-60 sm:self-auto"
                  >
                    <RefreshCw
                      className={`h-4 w-4 ${refreshing ? "animate-spin motion-reduce:animate-none" : ""}`}
                    />
                    Rafraîchir
                  </button>
                </div>

                {/* GRILLE DES COMPOSANTS KPI CARD */}
                <MetricCardsGrid stats={stats} wsConnected={wsConnected} />

                {/* GRAPHIQUES DU JOUR LOCAL DU SITE */}
                <DailyActivityPanel refreshKey={summaryTick} />

                {/* ANALYSE DES ALERTES : cinq lectures sur les alertes réelles */}
                <AlertChartViews alerts={alerts} />

                {/* GRILLE DU MILIEU : TÉLÉMÉTRIE + MOTEUR SNORT */}
                <div className="grid grid-cols-1 items-stretch gap-4 xl:grid-cols-3">
                  <div className="flex flex-col xl:col-span-2">
                    <TrafficAttackChart />
                  </div>
                  <div className="flex flex-col xl:col-span-1">
                    <EngineHealthPanel
                      stats={stats}
                      isMonitoring={isMonitoring}
                      busy={engineBusy}
                      canStart={interfaceReady}
                      startHint={
                        !selectedInterface
                          ? "Sélectionnez une interface réseau dans Paramètres ou Interface réseau avant de démarrer le moteur."
                          : !interfaceReady
                            ? `L'interface sélectionnée (${selectedInterface}) n'est pas détectée ou indisponible.`
                            : undefined
                      }
                      onStart={isAdmin ? handleStartEngine : undefined}
                      onStop={isAdmin ? handleStopEngine : undefined}
                    />
                  </div>
                </div>

                {/* GRILLE BASSE : ALERTES RÉCENTES + AGENT IA (maquette) */}
                <div className="grid grid-cols-1 items-stretch gap-4 xl:grid-cols-3">
                  <div className="flex flex-col xl:col-span-2">
                    <RecentAlertsPanel
                      alerts={alerts}
                      onSeeAll={() => selectTab("alerts")}
                    />
                  </div>
                  <div className="flex flex-col xl:col-span-1">
                    <AIPanel />
                  </div>
                </div>

                {/* FLUX DE CONSOLE D'INTERCEPTION DU BAS */}
                <AlertFeed
                  alerts={isMonitoring ? alerts : []}
                  wsConnected={isMonitoring && wsConnected}
                  onValidateBlock={handleOpenBanModal}
                />
              </div>
            )}
          </div>
        </div>
      </SidebarInset>

      {/* ================= MODALE COMPLÉTER LE PROFIL (administrateur) ================= */}
      {profileIncomplete && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
          <div className="w-full max-w-md rounded-md border border-border bg-card p-5">
            <h3 className="text-sm font-semibold text-foreground">
              Compléter le profil administrateur
            </h3>
            <p className="mt-1 text-[11px] text-muted-foreground">
              Renseignez les informations manquantes pour votre compte.
            </p>
            <div className="mt-4 flex flex-col gap-3">
              <label className="flex flex-col gap-1 text-[10px] font-bold uppercase tracking-[0.12em] text-muted-foreground">
                Nom complet
                <input
                  type="text"
                  value={profileForm.full_name}
                  onChange={(event) =>
                    setProfileForm((prev) => ({ ...prev, full_name: event.target.value }))
                  }
                  className="rounded-sm border border-input bg-background px-2 py-1.5 text-xs font-normal tracking-normal text-foreground"
                />
              </label>
              <label className="flex flex-col gap-1 text-[10px] font-bold uppercase tracking-[0.12em] text-muted-foreground">
                Téléphone
                <input
                  type="tel"
                  value={profileForm.telephone}
                  onChange={(event) =>
                    setProfileForm((prev) => ({ ...prev, telephone: event.target.value }))
                  }
                  className="rounded-sm border border-input bg-background px-2 py-1.5 text-xs font-normal tracking-normal text-foreground"
                />
              </label>
              <label className="flex flex-col gap-1 text-[10px] font-bold uppercase tracking-[0.12em] text-muted-foreground">
                Site ou organisation
                <input
                  type="text"
                  value={profileForm.site}
                  readOnly={!isPrimaryAdmin}
                  onChange={(event) =>
                    setProfileForm((prev) => ({ ...prev, site: event.target.value }))
                  }
                  className="rounded-sm border border-input bg-background px-2 py-1.5 text-xs font-normal tracking-normal text-foreground read-only:opacity-70"
                />
              </label>
              <div className="flex justify-end">
                <button
                  type="button"
                  disabled={savingProfile}
                  onClick={() => void saveProfile()}
                  className="rounded-[4px] bg-foreground px-3 py-2 text-xs font-semibold text-background transition-opacity hover:opacity-90 disabled:opacity-60"
                >
                  {savingProfile ? "Enregistrement..." : "Enregistrer"}
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* ================= DIALOGUE / MODAL DE CONFIRMATION DE BAN RUTA ================= */}
      {showBanModal && (
        <div className="fixed inset-0 bg-black/80 flex items-center justify-center z-50 p-4">
          <div className="bg-card border border-border p-6 rounded-md max-w-md w-full shadow-2xl font-mono">
            <h3 className="text-sm font-bold text-foreground flex items-center gap-2 uppercase tracking-wider mb-4">
              <Gavel className="h-4 w-4" />
              Confirmation Règle Pare-Feu
            </h3>
            <p className="text-xs text-secondary-foreground mb-4 leading-relaxed">
              Vous allez injecter une règle restrictive définitive de type{" "}
              <span className="text-foreground font-bold underline">DROP</span>{" "}
              dans la configuration réseau du site {siteName} pour bloquer l'hôte
              suivant :
            </p>
            <div className="bg-background p-3 border border-border rounded-md text-xs font-bold text-foreground mb-4">
              IP CIBLE : {showBanModal.ip}
            </div>
            <p className="text-[11px] text-muted-foreground mb-4 italic">
              {showBanModal.reason}
            </p>
            <div className="flex justify-end gap-3 text-xs font-sans font-semibold">
              <button
                onClick={() => setShowBanModal(null)}
                className="px-4 py-2 bg-muted text-foreground hover:underline transition-colors rounded-md"
              >
                Annuler
              </button>
              <button
                onClick={confirmBanHost}
                className="px-4 py-2 bg-primary text-primary-foreground hover:opacity-90 transition-colors rounded-md font-bold uppercase tracking-wide"
              >
                Bannir l'Hôte
              </button>
            </div>
          </div>
        </div>
      )}
    </SidebarProvider>
  );
}
