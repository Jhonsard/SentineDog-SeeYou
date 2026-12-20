import { useCallback, useEffect, useMemo, useState } from "react";
import { Check, Copy, Download, Plus, RefreshCw, X } from "lucide-react";
import { toast } from "sonner";
import { Panel } from "@/components/dashboard/Panel";
import { useAuth } from "@/contexts/AuthContext";
import { API_ENDPOINTS } from "@/config";

type PageTab = "analysts" | "requests" | "journal";

interface Analyst {
  id: number;
  username: string;
  full_name?: string | null;
  email: string;
  telephone?: string | null;
  role: string;
  is_active: boolean;
  status: string;
  permissions: string[];
  must_change_password: boolean;
  last_login?: string | null;
  created_at?: string | null;
}

interface AccessRequestRow {
  id: number;
  full_name: string;
  email: string;
  phone?: string | null;
  reason?: string | null;
  status: string;
  created_at?: string | null;
  decided_by?: string | null;
  decided_at?: string | null;
  decision_reason?: string | null;
}

interface AuditRow {
  id: number;
  timestamp?: string | null;
  actor: string;
  action: string;
  target?: string | null;
  detail?: string | null;
  ip_address?: string | null;
}

interface AnalystDetail {
  analyst: Analyst;
  permissions: string[];
  available_permissions: string[];
  default_permissions: string[];
  recent_actions: AuditRow[];
}

interface OneTimeCredentials {
  title: string;
  username: string;
  password: string;
  emailSent?: boolean;
}

const STATUS_LABELS: Record<string, string> = {
  active: "Actif",
  disabled: "Désactivé",
  locked: "Verrouillé",
  pending_password: "En attente de changement de mot de passe",
};

const REQUEST_STATUS_LABELS: Record<string, string> = {
  pending: "En attente",
  accepted: "Acceptée",
  rejected: "Refusée",
};

const PERMISSION_LABELS: Record<string, string> = {
  "alerts.view": "Consulter les alertes",
  "traffic.view": "Consulter les trafics",
  "history.view": "Consulter les historiques",
  "blocks.manage": "Gérer les blocages",
  "reports.generate": "Générer les rapports",
  "reports.export_json": "Exporter les rapports en JSON",
  "ui.customize": "Personnaliser l'interface",
};

function formatDate(value?: string | null) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return date.toLocaleString("fr-FR");
}

function StatusPill({ status }: { status: string }) {
  const label = STATUS_LABELS[status] || REQUEST_STATUS_LABELS[status] || status;
  return (
    <span className="inline-flex items-center rounded-sm border border-border bg-background px-2 py-0.5 text-[10px] font-bold uppercase text-foreground">
      {label}
    </span>
  );
}

function CredentialsPanel({
  credentials,
  onClose,
}: {
  credentials: OneTimeCredentials;
  onClose: () => void;
}) {
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(credentials.password);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      toast.error("Copie impossible.");
    }
  };
  return (
    <div className="rounded-md border border-border bg-muted/40 p-3 text-[11px] text-foreground">
      <p className="font-semibold">{credentials.title}</p>
      <p className="mt-1">
        Nom d&apos;utilisateur :{" "}
        <span className="font-data-mono">{credentials.username}</span>
      </p>
      <div className="mt-2 flex items-center gap-2 rounded-sm border border-border bg-background p-2">
        <code className="min-w-0 flex-1 break-all font-data-mono text-xs">
          {credentials.password}
        </code>
        <button
          type="button"
          onClick={() => void copy()}
          className="inline-flex items-center gap-1 rounded-sm border border-border px-2 py-1 text-[10px] font-bold uppercase text-foreground transition-colors hover:bg-muted"
        >
          {copied ? (
            <Check className="h-3 w-3" aria-hidden="true" />
          ) : (
            <Copy className="h-3 w-3" aria-hidden="true" />
          )}
          {copied ? "Copié" : "Copier"}
        </button>
      </div>
      <p className="mt-2 text-muted-foreground">
        Ce mot de passe temporaire est affiché une seule fois (valable 72 h,
        changement obligatoire à la première connexion).
        {credentials.emailSent === false
          ? " E-mail non envoyé (service SMTP indisponible) : transmettez ces identifiants vous-même."
          : credentials.emailSent === true
            ? " E-mail envoyé à l'analyste."
            : ""}
      </p>
      <button
        type="button"
        onClick={onClose}
        className="mt-2 rounded-sm border border-border px-2 py-1 text-[10px] font-bold uppercase text-foreground transition-colors hover:bg-muted"
      >
        J&apos;ai conservé le mot de passe
      </button>
    </div>
  );
}

export default function AnalystsManagement() {
  const { token } = useAuth();
  const [tab, setTab] = useState<PageTab>("analysts");
  const [error, setError] = useState<string | null>(null);

  // --- Liste des analystes ---
  const [items, setItems] = useState<Analyst[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(false);
  const [search, setSearch] = useState("");
  const [debouncedSearch, setDebouncedSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [sort, setSort] = useState("created_at");
  const [order, setOrder] = useState<"asc" | "desc">("desc");
  const [page, setPage] = useState(1);
  const pageSize = 10;
  const [selectedIds, setSelectedIds] = useState<number[]>([]);

  // --- Création ---
  const [createOpen, setCreateOpen] = useState(false);
  const [createForm, setCreateForm] = useState({
    full_name: "",
    email: "",
    telephone: "",
  });
  const [createSourceRequestId, setCreateSourceRequestId] = useState<number | null>(null);
  const [creating, setCreating] = useState(false);
  const [credentials, setCredentials] = useState<OneTimeCredentials | null>(null);

  // --- Fiche détaillée ---
  const [detailId, setDetailId] = useState<number | null>(null);
  const [detail, setDetail] = useState<AnalystDetail | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [editForm, setEditForm] = useState({
    full_name: "",
    email: "",
    telephone: "",
  });
  const [deleteConfirm, setDeleteConfirm] = useState("");

  // --- Demandes d'accès ---
  const [requests, setRequests] = useState<AccessRequestRow[]>([]);
  const [requestStatus, setRequestStatus] = useState("");
  const [requestsLoading, setRequestsLoading] = useState(false);

  // --- Journal ---
  const [journal, setJournal] = useState<AuditRow[]>([]);
  const [journalTotal, setJournalTotal] = useState(0);
  const [journalLoading, setJournalLoading] = useState(false);
  const [journalActor, setJournalActor] = useState("");
  const [journalAction, setJournalAction] = useState("");
  const [journalSince, setJournalSince] = useState("");
  const [journalUntil, setJournalUntil] = useState("");
  const [journalPage, setJournalPage] = useState(1);

  useEffect(() => {
    const timer = setTimeout(() => setDebouncedSearch(search), 300);
    return () => clearTimeout(timer);
  }, [search]);

  const apiFetch = useCallback(
    async (url: string, options: RequestInit = {}) => {
      const response = await fetch(url, {
        ...options,
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json",
          ...(options.headers || {}),
        },
      });
      const data = await response.json().catch(() => ({}));
      if (!response.ok) {
        throw new Error(
          typeof data.detail === "string" ? data.detail : "Opération impossible.",
        );
      }
      return data;
    },
    [token],
  );

  const loadAnalysts = useCallback(async () => {
    if (!token) return;
    setLoading(true);
    setError(null);
    try {
      const params = new URLSearchParams({
        sort,
        order,
        limit: String(pageSize),
        offset: String((page - 1) * pageSize),
      });
      if (debouncedSearch.trim()) params.set("search", debouncedSearch.trim());
      if (statusFilter) params.set("status", statusFilter);
      const data = await apiFetch(`${API_ENDPOINTS.ANALYSTS.LIST}?${params.toString()}`);
      setItems(data.items || []);
      setTotal(data.total || 0);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Erreur de chargement.");
    } finally {
      setLoading(false);
    }
  }, [token, sort, order, page, debouncedSearch, statusFilter, apiFetch]);

  useEffect(() => {
    if (tab === "analysts") void loadAnalysts();
  }, [tab, loadAnalysts]);

  const loadDetail = useCallback(
    async (analystId: number) => {
      if (!token) return;
      setDetailLoading(true);
      try {
        const data = (await apiFetch(API_ENDPOINTS.ANALYSTS.DETAIL(analystId))) as AnalystDetail;
        setDetail(data);
        setEditForm({
          full_name: data.analyst.full_name || "",
          email: data.analyst.email || "",
          telephone: data.analyst.telephone || "",
        });
        setDeleteConfirm("");
      } catch (err) {
        toast.error(err instanceof Error ? err.message : "Fiche indisponible.");
        setDetailId(null);
      } finally {
        setDetailLoading(false);
      }
    },
    [token, apiFetch],
  );

  useEffect(() => {
    if (detailId !== null) void loadDetail(detailId);
  }, [detailId, loadDetail]);

  const loadRequests = useCallback(async () => {
    if (!token) return;
    setRequestsLoading(true);
    try {
      const params = new URLSearchParams({ limit: "100", offset: "0" });
      if (requestStatus) params.set("status", requestStatus);
      const data = await apiFetch(`${API_ENDPOINTS.ACCESS.LIST}?${params.toString()}`);
      setRequests(data.items || []);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Demandes indisponibles.");
    } finally {
      setRequestsLoading(false);
    }
  }, [token, requestStatus, apiFetch]);

  useEffect(() => {
    if (tab === "requests") void loadRequests();
  }, [tab, loadRequests]);

  const loadJournal = useCallback(async () => {
    if (!token) return;
    setJournalLoading(true);
    try {
      const params = new URLSearchParams({
        limit: "50",
        offset: String((journalPage - 1) * 50),
      });
      if (journalActor.trim()) params.set("actor", journalActor.trim());
      if (journalAction.trim()) params.set("action", journalAction.trim());
      if (journalSince) params.set("since", new Date(journalSince).toISOString());
      if (journalUntil) params.set("until", new Date(journalUntil).toISOString());
      const data = await apiFetch(`${API_ENDPOINTS.AUDIT.LIST}?${params.toString()}`);
      setJournal(data.items || []);
      setJournalTotal(data.total || 0);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Journal indisponible.");
    } finally {
      setJournalLoading(false);
    }
  }, [token, journalPage, journalActor, journalAction, journalSince, journalUntil, apiFetch]);

  useEffect(() => {
    if (tab === "journal") void loadJournal();
  }, [tab, loadJournal]);

  const pageCount = Math.max(1, Math.ceil(total / pageSize));
  const journalPageCount = Math.max(1, Math.ceil(journalTotal / 50));

  // --- Actions ---
  const openCreate = (prefill?: Partial<AccessRequestRow>, sourceRequestId?: number) => {
    setCreateForm({
      full_name: prefill?.full_name || "",
      email: prefill?.email || "",
      telephone: prefill?.phone || "",
    });
    setCreateSourceRequestId(sourceRequestId ?? null);
    setCredentials(null);
    setCreateOpen(true);
  };

  const submitCreate = async (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setCreating(true);
    try {
      const data = await apiFetch(API_ENDPOINTS.ANALYSTS.LIST, {
        method: "POST",
        body: JSON.stringify(createForm),
      });
      setCredentials({
        title: "Compte analyste créé",
        username: data.username,
        password: data.initial_password,
        emailSent: data.email_sent,
      });
      if (createSourceRequestId !== null) {
        try {
          await apiFetch(API_ENDPOINTS.ACCESS.ACCEPT(createSourceRequestId), {
            method: "POST",
            body: JSON.stringify({ reason: "Compte créé" }),
          });
        } catch {
          // La demande restera en attente ; le compte est déjà créé.
        }
      }
      toast.success("Compte analyste créé.");
      setCreateForm({ full_name: "", email: "", telephone: "" });
      setCreateSourceRequestId(null);
      await loadAnalysts();
      if (tab === "requests") await loadRequests();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Création impossible.");
    } finally {
      setCreating(false);
    }
  };

  const toggleActive = async (analyst: Analyst) => {
    try {
      await apiFetch(API_ENDPOINTS.ANALYSTS.ACTIVE(analyst.id), {
        method: "PATCH",
        body: JSON.stringify({ is_active: !analyst.is_active }),
      });
      toast.success(
        analyst.is_active ? "Compte désactivé." : "Compte activé.",
      );
      await loadAnalysts();
      if (detailId === analyst.id) await loadDetail(analyst.id);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Action impossible.");
    }
  };

  const resetPassword = async (analystId: number) => {
    try {
      const data = await apiFetch(API_ENDPOINTS.ANALYSTS.RESET_PASSWORD(analystId), {
        method: "POST",
      });
      setCredentials({
        title: "Mot de passe réinitialisé",
        username: data.username,
        password: data.initial_password,
        emailSent: data.email_sent,
      });
      if (detailId === analystId) await loadDetail(analystId);
      await loadAnalysts();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Réinitialisation impossible.");
    }
  };

  const unlockAnalyst = async (analystId: number) => {
    try {
      await apiFetch(API_ENDPOINTS.ANALYSTS.UNLOCK(analystId), { method: "POST" });
      toast.success("Compte déverrouillé.");
      if (detailId === analystId) await loadDetail(analystId);
      await loadAnalysts();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Action impossible.");
    }
  };

  const revokeSessions = async (analystId: number) => {
    try {
      await apiFetch(API_ENDPOINTS.ANALYSTS.REVOKE_SESSIONS(analystId), {
        method: "POST",
      });
      toast.success("Sessions révoquées.");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Action impossible.");
    }
  };

  const saveAnalyst = async (analystId: number) => {
    try {
      await apiFetch(API_ENDPOINTS.ANALYSTS.DETAIL(analystId), {
        method: "PUT",
        body: JSON.stringify(editForm),
      });
      toast.success("Informations enregistrées.");
      await loadDetail(analystId);
      await loadAnalysts();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Modification impossible.");
    }
  };

  const deleteAnalyst = async (analyst: Analyst) => {
    try {
      await apiFetch(API_ENDPOINTS.ANALYSTS.DETAIL(analyst.id), { method: "DELETE" });
      toast.success("Compte supprimé.");
      setDetailId(null);
      setDetail(null);
      await loadAnalysts();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Suppression impossible.");
    }
  };

  const togglePermission = async (permission: string) => {
    if (!detail) return;
    const current = detail.permissions || [];
    const next = current.includes(permission)
      ? current.filter((item) => item !== permission)
      : [...current, permission];
    try {
      await apiFetch(API_ENDPOINTS.ANALYSTS.PERMISSIONS(detail.analyst.id), {
        method: "PATCH",
        body: JSON.stringify({ permissions: next }),
      });
      toast.success("Permissions mises à jour.");
      await loadDetail(detail.analyst.id);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Modification impossible.");
    }
  };

  const bulkUpdate = async (isActive: boolean) => {
    if (selectedIds.length === 0) return;
    if (
      !window.confirm(
        `${isActive ? "Activer" : "Désactiver"} ${selectedIds.length} analyste(s) ?`,
      )
    ) {
      return;
    }
    try {
      await apiFetch(API_ENDPOINTS.ANALYSTS.BULK, {
        method: "POST",
        body: JSON.stringify({ ids: selectedIds, is_active: isActive }),
      });
      toast.success("Action groupée appliquée.");
      setSelectedIds([]);
      await loadAnalysts();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Action impossible.");
    }
  };

  const rejectRequest = async (requestId: number) => {
    const reason = window.prompt("Motif du refus (facultatif) :") ?? "";
    try {
      await apiFetch(API_ENDPOINTS.ACCESS.REJECT(requestId), {
        method: "POST",
        body: JSON.stringify({ reason: reason.trim() || null }),
      });
      toast.success("Demande refusée.");
      await loadRequests();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Action impossible.");
    }
  };

  const downloadExport = async (format: "csv" | "json") => {
    try {
      const response = await fetch(API_ENDPOINTS.ANALYSTS.EXPORT(format), {
        headers: { Authorization: `Bearer ${token}` },
      });
      if (!response.ok) throw new Error("Export impossible.");
      const blob = await response.blob();
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = `analystes.${format}`;
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(url);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Export impossible.");
    }
  };

  const toggleSelected = (id: number) => {
    setSelectedIds((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id],
    );
  };

  const allSelected = useMemo(
    () => items.length > 0 && items.every((item) => selectedIds.includes(item.id)),
    [items, selectedIds],
  );

  return (
    <div className="flex flex-col gap-4 p-4 sm:p-6 lg:px-[30px] lg:py-[28px]">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <p className="text-[10px] font-bold uppercase tracking-[0.14em] text-muted-foreground">
            Administration
          </p>
          <h2 className="mt-1 text-2xl font-semibold tracking-[-0.02em] text-foreground">
            Gestion des analystes
          </h2>
          <p className="mt-1 text-[11px] text-muted-foreground">
            Comptes analystes, demandes d&apos;accès et journal des actions.
          </p>
        </div>
        <div
          role="tablist"
          aria-label="Sections de gestion"
          className="flex flex-wrap items-center gap-1 rounded-md border border-border bg-background p-0.5"
        >
          {(
            [
              ["analysts", "Analystes"],
              ["requests", "Demandes d'accès"],
              ["journal", "Journal"],
            ] as const
          ).map(([id, label]) => (
            <button
              key={id}
              type="button"
              role="tab"
              aria-selected={tab === id}
              onClick={() => setTab(id)}
              className={`rounded-sm px-2 py-1 text-[11px] font-semibold transition-colors ${
                tab === id
                  ? "bg-foreground text-background"
                  : "text-muted-foreground hover:text-foreground"
              }`}
            >
              {label}
            </button>
          ))}
        </div>
      </div>

      {error && (
        <div role="alert" className="rounded-md border border-border bg-muted/40 px-3 py-2 text-[11px] text-foreground">
          {error}
        </div>
      )}

      {tab === "analysts" && (
        <>
          <Panel className="flex flex-col gap-3 p-3">
            <div className="flex flex-col gap-2 xl:flex-row xl:flex-wrap xl:items-center">
              <input
                type="search"
                value={search}
                onChange={(event) => {
                  setSearch(event.target.value);
                  setPage(1);
                }}
                placeholder="Rechercher nom, utilisateur, e-mail..."
                aria-label="Rechercher un analyste"
                className="min-w-[200px] flex-1 rounded-sm border border-input bg-background px-3 py-1.5 text-xs text-foreground outline-none placeholder:text-muted-foreground"
              />
              <select
                value={statusFilter}
                onChange={(event) => {
                  setStatusFilter(event.target.value);
                  setPage(1);
                }}
                aria-label="Filtrer par statut"
                className="rounded-sm border border-input bg-background px-2 py-1.5 text-[11px] text-foreground"
              >
                <option value="">Tous les statuts</option>
                <option value="active">Actif</option>
                <option value="disabled">Désactivé</option>
                <option value="locked">Verrouillé</option>
                <option value="pending_password">En attente de changement</option>
              </select>
              <select
                value={`${sort}:${order}`}
                onChange={(event) => {
                  const [nextSort, nextOrder] = event.target.value.split(":");
                  setSort(nextSort);
                  setOrder(nextOrder as "asc" | "desc");
                }}
                aria-label="Trier les analystes"
                className="rounded-sm border border-input bg-background px-2 py-1.5 text-[11px] text-foreground"
              >
                <option value="created_at:desc">Création (récent)</option>
                <option value="created_at:asc">Création (ancien)</option>
                <option value="full_name:asc">Nom (A→Z)</option>
                <option value="full_name:desc">Nom (Z→A)</option>
                <option value="username:asc">Utilisateur (A→Z)</option>
                <option value="email:asc">E-mail (A→Z)</option>
                <option value="last_login:desc">Dernière connexion</option>
              </select>
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() => openCreate()}
                  className="inline-flex items-center gap-1.5 rounded-[4px] bg-foreground px-3 py-1.5 text-xs font-semibold text-background transition-opacity hover:opacity-90"
                >
                  <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                  Ajouter un analyste
                </button>
                <button
                  type="button"
                  onClick={() => void downloadExport("csv")}
                  className="inline-flex items-center gap-1 rounded-sm border border-border bg-background px-2 py-1.5 text-[11px] font-semibold text-foreground transition-colors hover:bg-muted"
                >
                  <Download className="h-3.5 w-3.5" aria-hidden="true" />
                  CSV
                </button>
                <button
                  type="button"
                  onClick={() => void downloadExport("json")}
                  className="inline-flex items-center gap-1 rounded-sm border border-border bg-background px-2 py-1.5 text-[11px] font-semibold text-foreground transition-colors hover:bg-muted"
                >
                  <Download className="h-3.5 w-3.5" aria-hidden="true" />
                  JSON
                </button>
                <button
                  type="button"
                  onClick={() => void loadAnalysts()}
                  aria-label="Recharger la liste"
                  className="inline-flex items-center gap-1 rounded-sm border border-border bg-background px-2 py-1.5 text-[11px] font-semibold text-foreground transition-colors hover:bg-muted"
                >
                  <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
              </div>
            </div>
            {selectedIds.length > 0 && (
              <div className="flex flex-wrap items-center gap-2 text-[11px] text-muted-foreground">
                <span>{selectedIds.length} sélectionné(s)</span>
                <button
                  type="button"
                  onClick={() => void bulkUpdate(true)}
                  className="rounded-sm border border-border bg-background px-2 py-1 font-semibold text-foreground hover:bg-muted"
                >
                  Activer
                </button>
                <button
                  type="button"
                  onClick={() => void bulkUpdate(false)}
                  className="rounded-sm border border-border bg-background px-2 py-1 font-semibold text-foreground hover:bg-muted"
                >
                  Désactiver
                </button>
              </div>
            )}
          </Panel>

          <Panel className="overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full min-w-[980px] border-collapse text-[11px]" aria-label="Liste des analystes">
                <thead>
                  <tr className="border-b border-border bg-muted text-[10px] uppercase tracking-wider text-muted-foreground">
                    <th className="w-8 px-3 py-2">
                      <input
                        type="checkbox"
                        checked={allSelected}
                        onChange={() =>
                          setSelectedIds(allSelected ? [] : items.map((item) => item.id))
                        }
                        aria-label="Tout sélectionner"
                      />
                    </th>
                    <th className="px-3 py-2 text-left">Nom complet</th>
                    <th className="px-3 py-2 text-left">Nom d&apos;utilisateur</th>
                    <th className="px-3 py-2 text-left">E-mail</th>
                    <th className="px-3 py-2 text-left">Téléphone</th>
                    <th className="px-3 py-2 text-left">Statut</th>
                    <th className="px-3 py-2 text-left">Création</th>
                    <th className="px-3 py-2 text-left">Dernière connexion</th>
                    <th className="px-3 py-2 text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border/40">
                  {loading ? (
                    <tr>
                      <td colSpan={9} className="h-20 text-center text-xs text-muted-foreground">
                        Chargement...
                      </td>
                    </tr>
                  ) : items.length === 0 ? (
                    <tr>
                      <td colSpan={9} className="h-20 text-center text-xs italic text-muted-foreground">
                        Aucun analyste trouvé.
                      </td>
                    </tr>
                  ) : (
                    items.map((analyst) => (
                      <tr key={analyst.id} className="transition-colors hover:bg-muted/50">
                        <td className="px-3 py-2">
                          <input
                            type="checkbox"
                            checked={selectedIds.includes(analyst.id)}
                            onChange={() => toggleSelected(analyst.id)}
                            aria-label={`Sélectionner ${analyst.username}`}
                          />
                        </td>
                        <td className="px-3 py-2 text-foreground">{analyst.full_name || "—"}</td>
                        <td className="px-3 py-2 font-data-mono text-foreground">{analyst.username}</td>
                        <td className="px-3 py-2 font-data-mono text-secondary-foreground">{analyst.email}</td>
                        <td className="px-3 py-2 font-data-mono text-secondary-foreground">{analyst.telephone || "—"}</td>
                        <td className="px-3 py-2"><StatusPill status={analyst.status} /></td>
                        <td className="px-3 py-2 text-secondary-foreground">{formatDate(analyst.created_at)}</td>
                        <td className="px-3 py-2 text-secondary-foreground">{formatDate(analyst.last_login)}</td>
                        <td className="px-3 py-2 text-right">
                          <button
                            type="button"
                            onClick={() => setDetailId(analyst.id)}
                            className="rounded-sm border border-border px-2 py-1 text-[10px] font-bold uppercase text-foreground transition-colors hover:bg-muted"
                          >
                            Fiche
                          </button>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
            <div className="flex items-center justify-between border-t border-border px-4 py-2 text-[11px] text-muted-foreground">
              <span>
                {total} analyste(s) · Page {page} / {pageCount}
              </span>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => setPage((value) => Math.max(1, value - 1))}
                  disabled={page <= 1 || loading}
                  className="rounded-sm border border-border px-2 py-1 font-semibold text-foreground hover:bg-muted disabled:opacity-50"
                >
                  Précédent
                </button>
                <button
                  type="button"
                  onClick={() => setPage((value) => Math.min(pageCount, value + 1))}
                  disabled={page >= pageCount || loading}
                  className="rounded-sm border border-border px-2 py-1 font-semibold text-foreground hover:bg-muted disabled:opacity-50"
                >
                  Suivant
                </button>
              </div>
            </div>
          </Panel>
        </>
      )}

      {tab === "requests" && (
        <>
          <Panel className="flex flex-wrap items-center gap-2 p-3">
            <select
              value={requestStatus}
              onChange={(event) => setRequestStatus(event.target.value)}
              aria-label="Filtrer les demandes"
              className="rounded-sm border border-input bg-background px-2 py-1.5 text-[11px] text-foreground"
            >
              <option value="">Toutes</option>
              <option value="pending">En attente</option>
              <option value="accepted">Acceptée</option>
              <option value="rejected">Refusée</option>
            </select>
            <button
              type="button"
              onClick={() => void loadRequests()}
              className="inline-flex items-center gap-1 rounded-sm border border-border bg-background px-2 py-1.5 text-[11px] font-semibold text-foreground hover:bg-muted"
            >
              <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
              Recharger
            </button>
          </Panel>
          <Panel className="overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full min-w-[900px] border-collapse text-[11px]" aria-label="Demandes d'accès">
                <thead>
                  <tr className="border-b border-border bg-muted text-[10px] uppercase tracking-wider text-muted-foreground">
                    <th className="px-3 py-2 text-left">Nom complet</th>
                    <th className="px-3 py-2 text-left">E-mail</th>
                    <th className="px-3 py-2 text-left">Téléphone</th>
                    <th className="px-3 py-2 text-left">Motif</th>
                    <th className="px-3 py-2 text-left">Date</th>
                    <th className="px-3 py-2 text-left">Statut</th>
                    <th className="px-3 py-2 text-left">Décision</th>
                    <th className="px-3 py-2 text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border/40">
                  {requestsLoading ? (
                    <tr>
                      <td colSpan={8} className="h-20 text-center text-xs text-muted-foreground">
                        Chargement...
                      </td>
                    </tr>
                  ) : requests.length === 0 ? (
                    <tr>
                      <td colSpan={8} className="h-20 text-center text-xs italic text-muted-foreground">
                        Aucune demande d&apos;accès.
                      </td>
                    </tr>
                  ) : (
                    requests.map((item) => (
                      <tr key={item.id} className="transition-colors hover:bg-muted/50">
                        <td className="px-3 py-2 text-foreground">{item.full_name}</td>
                        <td className="px-3 py-2 font-data-mono text-secondary-foreground">{item.email}</td>
                        <td className="px-3 py-2 font-data-mono text-secondary-foreground">{item.phone || "—"}</td>
                        <td className="max-w-[220px] truncate px-3 py-2 text-secondary-foreground" title={item.reason || ""}>
                          {item.reason || "—"}
                        </td>
                        <td className="px-3 py-2 text-secondary-foreground">{formatDate(item.created_at)}</td>
                        <td className="px-3 py-2"><StatusPill status={item.status} /></td>
                        <td className="px-3 py-2 text-secondary-foreground">
                          {item.decided_by ? `${item.decided_by} · ${formatDate(item.decided_at)}` : "—"}
                        </td>
                        <td className="px-3 py-2 text-right">
                          {item.status === "pending" ? (
                            <div className="flex items-center justify-end gap-1.5">
                              <button
                                type="button"
                                onClick={() => openCreate(item, item.id)}
                                className="rounded-sm border border-border px-2 py-1 text-[10px] font-bold uppercase text-foreground transition-colors hover:bg-muted"
                              >
                                Créer le compte
                              </button>
                              <button
                                type="button"
                                onClick={() => void rejectRequest(item.id)}
                                className="rounded-sm border border-border px-2 py-1 text-[10px] font-bold uppercase text-foreground transition-colors hover:bg-muted"
                              >
                                Refuser
                              </button>
                            </div>
                          ) : (
                            <span className="text-[10px] text-muted-foreground">—</span>
                          )}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </Panel>
        </>
      )}

      {tab === "journal" && (
        <>
          <Panel className="flex flex-wrap items-center gap-2 p-3">
            <input
              type="text"
              value={journalActor}
              onChange={(event) => {
                setJournalActor(event.target.value);
                setJournalPage(1);
              }}
              placeholder="Acteur"
              aria-label="Filtrer par acteur"
              className="w-36 rounded-sm border border-input bg-background px-2 py-1.5 text-[11px] text-foreground"
            />
            <input
              type="text"
              value={journalAction}
              onChange={(event) => {
                setJournalAction(event.target.value);
                setJournalPage(1);
              }}
              placeholder="Action"
              aria-label="Filtrer par action"
              className="w-44 rounded-sm border border-input bg-background px-2 py-1.5 text-[11px] text-foreground"
            />
            <label className="flex items-center gap-1.5 text-[11px] text-muted-foreground">
              Depuis
              <input
                type="datetime-local"
                value={journalSince}
                onChange={(event) => {
                  setJournalSince(event.target.value);
                  setJournalPage(1);
                }}
                className="rounded-sm border border-input bg-background px-2 py-1 text-[11px] text-foreground"
              />
            </label>
            <label className="flex items-center gap-1.5 text-[11px] text-muted-foreground">
              Jusqu&apos;à
              <input
                type="datetime-local"
                value={journalUntil}
                onChange={(event) => {
                  setJournalUntil(event.target.value);
                  setJournalPage(1);
                }}
                className="rounded-sm border border-input bg-background px-2 py-1 text-[11px] text-foreground"
              />
            </label>
            <button
              type="button"
              onClick={() => void loadJournal()}
              className="inline-flex items-center gap-1 rounded-sm border border-border bg-background px-2 py-1.5 text-[11px] font-semibold text-foreground hover:bg-muted"
            >
              <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
              Recharger
            </button>
          </Panel>
          <Panel className="overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full min-w-[900px] border-collapse text-[11px]" aria-label="Journal d'audit">
                <thead>
                  <tr className="border-b border-border bg-muted text-[10px] uppercase tracking-wider text-muted-foreground">
                    <th className="px-3 py-2 text-left">Horodatage</th>
                    <th className="px-3 py-2 text-left">Acteur</th>
                    <th className="px-3 py-2 text-left">Action</th>
                    <th className="px-3 py-2 text-left">Cible</th>
                    <th className="px-3 py-2 text-left">Détail</th>
                    <th className="px-3 py-2 text-left">Adresse source</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border/40">
                  {journalLoading ? (
                    <tr>
                      <td colSpan={6} className="h-20 text-center text-xs text-muted-foreground">
                        Chargement...
                      </td>
                    </tr>
                  ) : journal.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="h-20 text-center text-xs italic text-muted-foreground">
                        Aucune entrée.
                      </td>
                    </tr>
                  ) : (
                    journal.map((row) => (
                      <tr key={row.id} className="transition-colors hover:bg-muted/50">
                        <td className="px-3 py-2 text-secondary-foreground">{formatDate(row.timestamp)}</td>
                        <td className="px-3 py-2 font-data-mono text-foreground">{row.actor}</td>
                        <td className="px-3 py-2 font-data-mono text-foreground">{row.action}</td>
                        <td className="px-3 py-2 font-data-mono text-secondary-foreground">{row.target || "—"}</td>
                        <td className="max-w-[260px] truncate px-3 py-2 text-secondary-foreground" title={row.detail || ""}>
                          {row.detail || "—"}
                        </td>
                        <td className="px-3 py-2 font-data-mono text-secondary-foreground">{row.ip_address || "—"}</td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
            <div className="flex items-center justify-between border-t border-border px-4 py-2 text-[11px] text-muted-foreground">
              <span>
                {journalTotal} entrée(s) · Page {journalPage} / {journalPageCount}
              </span>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => setJournalPage((value) => Math.max(1, value - 1))}
                  disabled={journalPage <= 1 || journalLoading}
                  className="rounded-sm border border-border px-2 py-1 font-semibold text-foreground hover:bg-muted disabled:opacity-50"
                >
                  Précédent
                </button>
                <button
                  type="button"
                  onClick={() => setJournalPage((value) => Math.min(journalPageCount, value + 1))}
                  disabled={journalPage >= journalPageCount || journalLoading}
                  className="rounded-sm border border-border px-2 py-1 font-semibold text-foreground hover:bg-muted disabled:opacity-50"
                >
                  Suivant
                </button>
              </div>
            </div>
          </Panel>
        </>
      )}

      {/* Modale de création */}
      {createOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
          <div className="max-h-[90svh] w-full max-w-lg overflow-y-auto rounded-md border border-border bg-card p-5">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold text-foreground">
                Ajouter un analyste
              </h3>
              <button
                type="button"
                onClick={() => setCreateOpen(false)}
                aria-label="Fermer"
                className="text-muted-foreground hover:text-foreground"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            {credentials ? (
              <div className="mt-4">
                <CredentialsPanel
                  credentials={credentials}
                  onClose={() => {
                    setCredentials(null);
                    setCreateOpen(false);
                  }}
                />
              </div>
            ) : (
              <form className="mt-4 flex flex-col gap-3" onSubmit={submitCreate}>
                <label className="flex flex-col gap-1 text-[10px] font-bold uppercase tracking-[0.12em] text-muted-foreground">
                  Nom complet
                  <input
                    type="text"
                    value={createForm.full_name}
                    onChange={(event) =>
                      setCreateForm((prev) => ({ ...prev, full_name: event.target.value }))
                    }
                    required
                    className="rounded-sm border border-input bg-background px-2 py-1.5 text-xs font-normal tracking-normal text-foreground"
                  />
                </label>
                <label className="flex flex-col gap-1 text-[10px] font-bold uppercase tracking-[0.12em] text-muted-foreground">
                  Adresse e-mail
                  <input
                    type="email"
                    value={createForm.email}
                    onChange={(event) =>
                      setCreateForm((prev) => ({ ...prev, email: event.target.value }))
                    }
                    required
                    className="rounded-sm border border-input bg-background px-2 py-1.5 text-xs font-normal tracking-normal text-foreground"
                  />
                </label>
                <label className="flex flex-col gap-1 text-[10px] font-bold uppercase tracking-[0.12em] text-muted-foreground">
                  Numéro de téléphone
                  <input
                    type="tel"
                    value={createForm.telephone}
                    onChange={(event) =>
                      setCreateForm((prev) => ({ ...prev, telephone: event.target.value }))
                    }
                    required
                    className="rounded-sm border border-input bg-background px-2 py-1.5 text-xs font-normal tracking-normal text-foreground"
                  />
                </label>
                <p className="text-[11px] text-muted-foreground">
                  Le nom d&apos;utilisateur et le mot de passe initial seront
                  générés par le serveur. Le mot de passe ne sera affiché
                  qu&apos;une seule fois.
                </p>
                <div className="flex justify-end gap-2">
                  <button
                    type="button"
                    onClick={() => setCreateOpen(false)}
                    className="rounded-sm border border-border px-3 py-1.5 text-[11px] font-semibold text-foreground hover:bg-muted"
                  >
                    Annuler
                  </button>
                  <button
                    type="submit"
                    disabled={creating}
                    className="rounded-[4px] bg-foreground px-3 py-1.5 text-xs font-semibold text-background transition-opacity hover:opacity-90 disabled:opacity-60"
                  >
                    {creating ? "Création..." : "Créer le compte"}
                  </button>
                </div>
              </form>
            )}
          </div>
        </div>
      )}

      {/* Modale fiche détaillée */}
      {detailId !== null && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
          <div className="max-h-[90svh] w-full max-w-3xl overflow-y-auto rounded-md border border-border bg-card p-5">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold text-foreground">
                Fiche analyste
              </h3>
              <button
                type="button"
                onClick={() => {
                  setDetailId(null);
                  setDetail(null);
                }}
                aria-label="Fermer la fiche"
                className="text-muted-foreground hover:text-foreground"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            {credentials && (
              <div className="mt-3">
                <CredentialsPanel
                  credentials={credentials}
                  onClose={() => setCredentials(null)}
                />
              </div>
            )}

            {detailLoading || !detail ? (
              <p className="mt-4 text-xs text-muted-foreground">Chargement...</p>
            ) : (
              <div className="mt-4 flex flex-col gap-4">
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <label className="flex flex-col gap-1 text-[10px] font-bold uppercase tracking-[0.12em] text-muted-foreground">
                    Nom complet
                    <input
                      type="text"
                      value={editForm.full_name}
                      onChange={(event) =>
                        setEditForm((prev) => ({ ...prev, full_name: event.target.value }))
                      }
                      className="rounded-sm border border-input bg-background px-2 py-1.5 text-xs font-normal tracking-normal text-foreground"
                    />
                  </label>
                  <label className="flex flex-col gap-1 text-[10px] font-bold uppercase tracking-[0.12em] text-muted-foreground">
                    Adresse e-mail
                    <input
                      type="email"
                      value={editForm.email}
                      onChange={(event) =>
                        setEditForm((prev) => ({ ...prev, email: event.target.value }))
                      }
                      className="rounded-sm border border-input bg-background px-2 py-1.5 text-xs font-normal tracking-normal text-foreground"
                    />
                  </label>
                  <label className="flex flex-col gap-1 text-[10px] font-bold uppercase tracking-[0.12em] text-muted-foreground">
                    Téléphone
                    <input
                      type="tel"
                      value={editForm.telephone}
                      onChange={(event) =>
                        setEditForm((prev) => ({ ...prev, telephone: event.target.value }))
                      }
                      className="rounded-sm border border-input bg-background px-2 py-1.5 text-xs font-normal tracking-normal text-foreground"
                    />
                  </label>
                  <div className="flex flex-col gap-1 text-[10px] font-bold uppercase tracking-[0.12em] text-muted-foreground">
                    Compte
                    <span className="font-data-mono text-xs font-normal tracking-normal text-foreground">
                      {detail.analyst.username} · <StatusPill status={detail.analyst.status} />
                    </span>
                    <span className="text-[10px] font-normal normal-case tracking-normal text-muted-foreground">
                      Créé le {formatDate(detail.analyst.created_at)} · Dernière connexion{" "}
                      {formatDate(detail.analyst.last_login)}
                    </span>
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    onClick={() => void saveAnalyst(detail.analyst.id)}
                    className="rounded-[4px] bg-foreground px-3 py-1.5 text-[11px] font-semibold text-background hover:opacity-90"
                  >
                    Enregistrer les informations
                  </button>
                  <button
                    type="button"
                    onClick={() => void toggleActive(detail.analyst)}
                    className="rounded-sm border border-border px-2 py-1.5 text-[11px] font-semibold text-foreground hover:bg-muted"
                  >
                    {detail.analyst.is_active ? "Désactiver" : "Activer"}
                  </button>
                  <button
                    type="button"
                    onClick={() => void resetPassword(detail.analyst.id)}
                    className="rounded-sm border border-border px-2 py-1.5 text-[11px] font-semibold text-foreground hover:bg-muted"
                  >
                    Réinitialiser le mot de passe
                  </button>
                  <button
                    type="button"
                    onClick={() => void revokeSessions(detail.analyst.id)}
                    className="rounded-sm border border-border px-2 py-1.5 text-[11px] font-semibold text-foreground hover:bg-muted"
                  >
                    Révoquer les sessions
                  </button>
                  {detail.analyst.status === "locked" && (
                    <button
                      type="button"
                      onClick={() => void unlockAnalyst(detail.analyst.id)}
                      className="rounded-sm border border-border px-2 py-1.5 text-[11px] font-semibold text-foreground hover:bg-muted"
                    >
                      Déverrouiller
                    </button>
                  )}
                </div>

                <div>
                  <h4 className="text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">
                    Permissions
                  </h4>
                  <div className="mt-2 grid grid-cols-1 gap-2 sm:grid-cols-2">
                    {detail.available_permissions.map((permission) => {
                      const checked = detail.permissions.includes(permission);
                      return (
                        <div
                          key={permission}
                          className="flex items-center justify-between gap-2 rounded-sm border border-border bg-background px-2 py-1.5"
                        >
                          <div>
                            <p className="text-[11px] font-semibold text-foreground">
                              {PERMISSION_LABELS[permission] || permission}
                            </p>
                            <p className="font-data-mono text-[10px] text-muted-foreground">
                              {permission}
                            </p>
                          </div>
                          <button
                            type="button"
                            role="switch"
                            aria-checked={checked}
                            aria-label={`${checked ? "Retirer" : "Accorder"} ${permission}`}
                            onClick={() => void togglePermission(permission)}
                            className={`relative h-5 w-9 shrink-0 rounded-full border border-border transition-colors ${
                              checked ? "bg-foreground" : "bg-muted"
                            }`}
                          >
                            <span
                              className={`absolute top-0.5 h-3.5 w-3.5 rounded-full bg-background transition-all ${
                                checked ? "left-[18px]" : "left-0.5"
                              }`}
                            />
                          </button>
                        </div>
                      );
                    })}
                  </div>
                  <p className="mt-2 text-[10px] text-muted-foreground">
                    Le contrôle du moteur et la gestion des comptes ne sont
                    jamais accordables à un analyste.
                  </p>
                </div>

                <div>
                  <h4 className="text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">
                    Actions récentes
                  </h4>
                  <div className="mt-2 overflow-x-auto">
                    <table className="w-full min-w-[520px] border-collapse text-[11px]">
                      <thead>
                        <tr className="border-b border-border bg-muted text-[10px] uppercase tracking-wider text-muted-foreground">
                          <th className="px-2 py-1.5 text-left">Date</th>
                          <th className="px-2 py-1.5 text-left">Acteur</th>
                          <th className="px-2 py-1.5 text-left">Action</th>
                          <th className="px-2 py-1.5 text-left">Cible</th>
                          <th className="px-2 py-1.5 text-left">Détail</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-border/40">
                        {detail.recent_actions.length === 0 ? (
                          <tr>
                            <td colSpan={5} className="px-2 py-3 text-center text-[11px] italic text-muted-foreground">
                              Aucune action récente.
                            </td>
                          </tr>
                        ) : (
                          detail.recent_actions.map((action) => (
                            <tr key={action.id}>
                              <td className="px-2 py-1.5 text-secondary-foreground">
                                {formatDate(action.timestamp)}
                              </td>
                              <td className="px-2 py-1.5 font-data-mono text-foreground">
                                {action.actor}
                              </td>
                              <td className="px-2 py-1.5 font-data-mono text-foreground">
                                {action.action}
                              </td>
                              <td className="px-2 py-1.5 font-data-mono text-secondary-foreground">
                                {action.target || "—"}
                              </td>
                              <td className="px-2 py-1.5 text-secondary-foreground">
                                {action.detail || "—"}
                              </td>
                            </tr>
                          ))
                        )}
                      </tbody>
                    </table>
                  </div>
                </div>

                <div className="rounded-md border border-border bg-muted/30 p-3">
                  <h4 className="text-[11px] font-semibold text-foreground">
                    Supprimer le compte
                  </h4>
                  <p className="mt-1 text-[11px] text-muted-foreground">
                    Action irréversible. Saisissez le nom d&apos;utilisateur{" "}
                    <span className="font-data-mono text-foreground">
                      {detail.analyst.username}
                    </span>{" "}
                    pour confirmer.
                  </p>
                  <div className="mt-2 flex flex-wrap items-center gap-2">
                    <input
                      type="text"
                      value={deleteConfirm}
                      onChange={(event) => setDeleteConfirm(event.target.value)}
                      aria-label="Confirmer la suppression par nom d'utilisateur"
                      className="w-48 rounded-sm border border-input bg-background px-2 py-1.5 text-xs text-foreground"
                    />
                    <button
                      type="button"
                      disabled={deleteConfirm !== detail.analyst.username}
                      onClick={() => void deleteAnalyst(detail.analyst)}
                      className="rounded-sm border border-border px-2 py-1.5 text-[11px] font-semibold text-foreground transition-colors hover:bg-muted disabled:opacity-50"
                    >
                      Supprimer définitivement
                    </button>
                  </div>
                </div>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
