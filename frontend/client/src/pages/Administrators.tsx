import { useCallback, useEffect, useState } from "react";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import {
  ShieldCheck,
  UserPlus,
  RefreshCw,
  KeyRound,
  Trash2,
  Check,
  X,
  Copy,
} from "lucide-react";
import { toast } from "sonner";
import { useAuth } from "@/contexts/AuthContext";
import { API_ENDPOINTS } from "@/config";

interface Capability {
  key: string;
  label: string;
}

interface AdminDelegate {
  id: number;
  username: string;
  full_name: string | null;
  email: string;
  telephone: string | null;
  is_primary: boolean;
  site_id: number | null;
  is_active: boolean;
  status: string;
  capabilities: string[];
  access_expires_at: string | null;
  must_change_password?: boolean;
  last_login: string | null;
  created_at: string | null;
}

interface AdminsResponse {
  primary?: AdminDelegate;
  items: AdminDelegate[];
  total: number;
  capabilities: Capability[];
}

const STATUS_LABELS: Record<string, string> = {
  active: "Actif",
  disabled: "Désactivé",
  locked: "Verrouillé",
  expired: "Accès expiré",
  pending_password: "Mot de passe temporaire",
};

function formatDate(value: string | null) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "—";
  return date.toLocaleString("fr-FR");
}

function toIsoOrNull(localValue: string): string | null {
  if (!localValue) return null;
  const date = new Date(localValue);
  if (Number.isNaN(date.getTime())) return null;
  return date.toISOString();
}

function toLocalInput(value: string | null): string {
  if (!value) return "";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "";
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(
    date.getDate(),
  )}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

export default function Administrators() {
  const { token } = useAuth();
  const [data, setData] = useState<AdminsResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [showCreate, setShowCreate] = useState(false);
  const [creating, setCreating] = useState(false);
  const [createForm, setCreateForm] = useState({
    full_name: "",
    email: "",
    telephone: "",
    capabilities: [] as string[],
    access_expires_at: "",
  });

  const [editing, setEditing] = useState<AdminDelegate | null>(null);
  const [editForm, setEditForm] = useState({
    full_name: "",
    email: "",
    telephone: "",
    capabilities: [] as string[],
    access_expires_at: "",
  });
  const [savingEdit, setSavingEdit] = useState(false);

  const [tempResult, setTempResult] = useState<{
    username: string;
    email?: string;
    initial_password: string;
    email_sent?: boolean;
  } | null>(null);
  const [copied, setCopied] = useState(false);

  const load = useCallback(async () => {
    if (!token) return;
    setLoading(true);
    setError(null);
    try {
      const res = await fetch(API_ENDPOINTS.ADMINS.LIST, {
        headers: { Authorization: `Bearer ${token}` },
      });
      const body = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(
          typeof body.detail === "string"
            ? body.detail
            : "Chargement impossible.",
        );
        return;
      }
      setData(body);
    } catch {
      setError("Impossible de joindre le serveur.");
    } finally {
      setLoading(false);
    }
  }, [token]);

  useEffect(() => {
    void load();
  }, [load]);

  const capabilities: Capability[] = data?.capabilities ?? [];

  const toggleCapability = (
    list: string[],
    key: string,
    setList: (value: string[]) => void,
  ) => {
    setList(
      list.includes(key) ? list.filter((item) => item !== key) : [...list, key],
    );
  };

  const handleCreate = async (event: React.FormEvent) => {
    event.preventDefault();
    if (!token) return;
    setCreating(true);
    try {
      const res = await fetch(API_ENDPOINTS.ADMINS.LIST, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          full_name: createForm.full_name.trim(),
          email: createForm.email.trim(),
          telephone: createForm.telephone.trim() || null,
          capabilities: createForm.capabilities,
          access_expires_at: toIsoOrNull(createForm.access_expires_at),
        }),
      });
      const body = await res.json().catch(() => ({}));
      if (!res.ok) {
        toast.error(body.detail || "Création impossible.");
        return;
      }
      toast.success("Administrateur délégué créé.");
      setTempResult({
        username: body.username,
        email: createForm.email.trim(),
        initial_password: body.initial_password,
        email_sent: body.email_sent,
      });
      setShowCreate(false);
      setCreateForm({
        full_name: "",
        email: "",
        telephone: "",
        capabilities: [],
        access_expires_at: "",
      });
      await load();
    } catch {
      toast.error("Impossible de joindre le serveur.");
    } finally {
      setCreating(false);
    }
  };

  const openEdit = (admin: AdminDelegate) => {
    setEditing(admin);
    setEditForm({
      full_name: admin.full_name ?? "",
      email: admin.email,
      telephone: admin.telephone ?? "",
      capabilities: [...admin.capabilities],
      access_expires_at: toLocalInput(admin.access_expires_at),
    });
  };

  const handleUpdate = async (event: React.FormEvent) => {
    event.preventDefault();
    if (!token || !editing) return;
    setSavingEdit(true);
    try {
      const res = await fetch(API_ENDPOINTS.ADMINS.DETAIL(editing.id), {
        method: "PUT",
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          full_name: editForm.full_name.trim(),
          email: editForm.email.trim(),
          telephone: editForm.telephone.trim() || null,
          capabilities: editForm.capabilities,
          access_expires_at: toIsoOrNull(editForm.access_expires_at),
        }),
      });
      const body = await res.json().catch(() => ({}));
      if (!res.ok) {
        toast.error(body.detail || "Enregistrement impossible.");
        return;
      }
      toast.success("Administrateur délégué mis à jour.");
      setEditing(null);
      await load();
    } catch {
      toast.error("Impossible de joindre le serveur.");
    } finally {
      setSavingEdit(false);
    }
  };

  const toggleActive = async (admin: AdminDelegate) => {
    if (!token) return;
    try {
      const res = await fetch(API_ENDPOINTS.ADMINS.ACTIVE(admin.id), {
        method: "PATCH",
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ is_active: !admin.is_active }),
      });
      const body = await res.json().catch(() => ({}));
      if (!res.ok) {
        toast.error(body.detail || "Action impossible.");
        return;
      }
      toast.success(admin.is_active ? "Compte désactivé." : "Compte activé.");
      await load();
    } catch {
      toast.error("Impossible de joindre le serveur.");
    }
  };

  const resetPassword = async (admin: AdminDelegate) => {
    if (!token) return;
    try {
      const res = await fetch(API_ENDPOINTS.ADMINS.RESET_PASSWORD(admin.id), {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` },
      });
      const body = await res.json().catch(() => ({}));
      if (!res.ok) {
        toast.error(body.detail || "Réinitialisation impossible.");
        return;
      }
      setTempResult({
        username: body.username,
        email: admin.email,
        initial_password: body.initial_password,
        email_sent: body.email_sent,
      });
      await load();
    } catch {
      toast.error("Impossible de joindre le serveur.");
    }
  };

  const removeAdmin = async (admin: AdminDelegate) => {
    if (!token) return;
    if (
      !window.confirm(
        `Supprimer définitivement le compte administrateur délégué « ${admin.username} » ?`,
      )
    ) {
      return;
    }
    try {
      const res = await fetch(API_ENDPOINTS.ADMINS.DETAIL(admin.id), {
        method: "DELETE",
        headers: { Authorization: `Bearer ${token}` },
      });
      const body = await res.json().catch(() => ({}));
      if (!res.ok) {
        toast.error(body.detail || "Suppression impossible.");
        return;
      }
      toast.success(body.message || "Compte supprimé.");
      await load();
    } catch {
      toast.error("Impossible de joindre le serveur.");
    }
  };

  const copyPassword = async () => {
    if (!tempResult) return;
    try {
      await navigator.clipboard.writeText(tempResult.initial_password);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      toast.error("Copie impossible.");
    }
  };

  return (
    <div className="p-4 sm:p-6 lg:px-[30px] lg:py-[28px]">
      <div className="mb-6 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div className="flex items-center gap-3">
          <ShieldCheck className="h-6 w-6 text-foreground" />
          <div>
            <h1 className="text-xl font-bold text-foreground">
              Administrateurs délégués
            </h1>
            <p className="text-xs text-muted-foreground">
              Comptes administrateurs secondaires du site, avec capacités et
              durée d'accès limitées.
            </p>
          </div>
        </div>
        <div className="flex flex-wrap gap-2">
          <Button
            variant="outline"
            size="sm"
            className="gap-2"
            onClick={() => void load()}
            disabled={loading}
          >
            <RefreshCw
              className={`h-4 w-4 ${loading ? "animate-spin motion-reduce:animate-none" : ""}`}
            />
            Rafraîchir
          </Button>
          <Button
            size="sm"
            className="gap-2"
            onClick={() => setShowCreate((value) => !value)}
          >
            <UserPlus className="h-4 w-4" />
            Nouvel administrateur délégué
          </Button>
        </div>
      </div>

      {error && (
        <Card className="mb-4 border-destructive bg-card">
          <CardContent className="pt-6 text-sm text-destructive">
            {error}
          </CardContent>
        </Card>
      )}

      {tempResult && (
        <Card className="mb-4 border-border bg-muted/40">
          <CardHeader className="pb-2">
            <CardTitle className="text-xs uppercase tracking-wider text-muted-foreground">
              Mot de passe initial (affiché une seule fois)
            </CardTitle>
            <CardDescription>
              Compte <span className="font-mono">{tempResult.username}</span>
              {tempResult.email ? ` · ${tempResult.email}` : ""} ·{" "}
              {tempResult.email_sent
                ? "e-mail d'identifiants envoyé"
                : "envoi e-mail non effectué"}
            </CardDescription>
          </CardHeader>
          <CardContent>
            <div className="flex items-center gap-2">
              <code className="min-w-0 flex-1 break-all rounded-sm border border-border bg-background px-2 py-1 font-mono text-sm text-foreground">
                {tempResult.initial_password}
              </code>
              <Button
                variant="outline"
                size="sm"
                className="gap-1"
                onClick={() => void copyPassword()}
              >
                {copied ? (
                  <Check className="h-3 w-3" />
                ) : (
                  <Copy className="h-3 w-3" />
                )}
                {copied ? "Copié" : "Copier"}
              </Button>
              <Button
                variant="ghost"
                size="sm"
                onClick={() => setTempResult(null)}
              >
                <X className="h-3 w-3" />
              </Button>
            </div>
            <p className="mt-2 text-[11px] text-muted-foreground">
              Le mot de passe devra être changé à la première connexion.
            </p>
          </CardContent>
        </Card>
      )}

      {showCreate && (
        <Card className="mb-4 border-border bg-card">
          <CardHeader>
            <CardTitle className="text-sm">
              Créer un administrateur délégué
            </CardTitle>
            <CardDescription>
              Aucune capacité n'est accordée par défaut.
            </CardDescription>
          </CardHeader>
          <CardContent>
            <form className="flex flex-col gap-4" onSubmit={handleCreate}>
              <div className="grid gap-3 sm:grid-cols-3">
                <label className="flex flex-col gap-1 text-[10px] font-bold uppercase tracking-[0.12em] text-muted-foreground">
                  Nom complet
                  <Input
                    value={createForm.full_name}
                    onChange={(event) =>
                      setCreateForm((prev) => ({
                        ...prev,
                        full_name: event.target.value,
                      }))
                    }
                    required
                  />
                </label>
                <label className="flex flex-col gap-1 text-[10px] font-bold uppercase tracking-[0.12em] text-muted-foreground">
                  E-mail
                  <Input
                    type="email"
                    value={createForm.email}
                    onChange={(event) =>
                      setCreateForm((prev) => ({
                        ...prev,
                        email: event.target.value,
                      }))
                    }
                    required
                  />
                </label>
                <label className="flex flex-col gap-1 text-[10px] font-bold uppercase tracking-[0.12em] text-muted-foreground">
                  Téléphone (optionnel)
                  <Input
                    type="tel"
                    value={createForm.telephone}
                    onChange={(event) =>
                      setCreateForm((prev) => ({
                        ...prev,
                        telephone: event.target.value,
                      }))
                    }
                  />
                </label>
              </div>
              <label className="flex flex-col gap-1 text-[10px] font-bold uppercase tracking-[0.12em] text-muted-foreground sm:max-w-xs">
                Expiration de l'accès (optionnel)
                <Input
                  type="datetime-local"
                  value={createForm.access_expires_at}
                  onChange={(event) =>
                    setCreateForm((prev) => ({
                      ...prev,
                      access_expires_at: event.target.value,
                    }))
                  }
                />
              </label>
              <div>
                <p className="mb-2 text-[10px] font-bold uppercase tracking-[0.12em] text-muted-foreground">
                  Capacités
                </p>
                <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
                  {capabilities.map((capability) => (
                    <label
                      key={capability.key}
                      className="flex items-center gap-2 rounded-sm border border-border bg-background px-2 py-1.5 text-xs text-foreground"
                    >
                      <input
                        type="checkbox"
                        checked={createForm.capabilities.includes(
                          capability.key,
                        )}
                        onChange={() =>
                          toggleCapability(
                            createForm.capabilities,
                            capability.key,
                            (value) =>
                              setCreateForm((prev) => ({
                                ...prev,
                                capabilities: value,
                              })),
                          )
                        }
                      />
                      {capability.label}
                    </label>
                  ))}
                </div>
              </div>
              <div className="flex justify-end gap-2">
                <Button
                  type="button"
                  variant="outline"
                  onClick={() => setShowCreate(false)}
                >
                  Annuler
                </Button>
                <Button type="submit" disabled={creating}>
                  {creating ? "Création..." : "Créer"}
                </Button>
              </div>
            </form>
          </CardContent>
        </Card>
      )}

      {editing && (
        <Card className="mb-4 border-border bg-card">
          <CardHeader>
            <CardTitle className="text-sm">
              Modifier {editing.username}
            </CardTitle>
            <CardDescription>
              Capacités et durée d'accès de l'administrateur délégué.
            </CardDescription>
          </CardHeader>
          <CardContent>
            <form className="flex flex-col gap-4" onSubmit={handleUpdate}>
              <div className="grid gap-3 sm:grid-cols-3">
                <label className="flex flex-col gap-1 text-[10px] font-bold uppercase tracking-[0.12em] text-muted-foreground">
                  Nom complet
                  <Input
                    value={editForm.full_name}
                    onChange={(event) =>
                      setEditForm((prev) => ({
                        ...prev,
                        full_name: event.target.value,
                      }))
                    }
                    required
                  />
                </label>
                <label className="flex flex-col gap-1 text-[10px] font-bold uppercase tracking-[0.12em] text-muted-foreground">
                  E-mail
                  <Input
                    type="email"
                    value={editForm.email}
                    onChange={(event) =>
                      setEditForm((prev) => ({
                        ...prev,
                        email: event.target.value,
                      }))
                    }
                    required
                  />
                </label>
                <label className="flex flex-col gap-1 text-[10px] font-bold uppercase tracking-[0.12em] text-muted-foreground">
                  Téléphone (optionnel)
                  <Input
                    type="tel"
                    value={editForm.telephone}
                    onChange={(event) =>
                      setEditForm((prev) => ({
                        ...prev,
                        telephone: event.target.value,
                      }))
                    }
                  />
                </label>
              </div>
              <label className="flex flex-col gap-1 text-[10px] font-bold uppercase tracking-[0.12em] text-muted-foreground sm:max-w-xs">
                Expiration de l'accès
                <Input
                  type="datetime-local"
                  value={editForm.access_expires_at}
                  onChange={(event) =>
                    setEditForm((prev) => ({
                      ...prev,
                      access_expires_at: event.target.value,
                    }))
                  }
                />
              </label>
              <div>
                <p className="mb-2 text-[10px] font-bold uppercase tracking-[0.12em] text-muted-foreground">
                  Capacités
                </p>
                <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
                  {capabilities.map((capability) => (
                    <label
                      key={capability.key}
                      className="flex items-center gap-2 rounded-sm border border-border bg-background px-2 py-1.5 text-xs text-foreground"
                    >
                      <input
                        type="checkbox"
                        checked={editForm.capabilities.includes(
                          capability.key,
                        )}
                        onChange={() =>
                          toggleCapability(
                            editForm.capabilities,
                            capability.key,
                            (value) =>
                              setEditForm((prev) => ({
                                ...prev,
                                capabilities: value,
                              })),
                          )
                        }
                      />
                      {capability.label}
                    </label>
                  ))}
                </div>
              </div>
              <div className="flex justify-end gap-2">
                <Button
                  type="button"
                  variant="outline"
                  onClick={() => setEditing(null)}
                >
                  Annuler
                </Button>
                <Button type="submit" disabled={savingEdit}>
                  {savingEdit ? "Enregistrement..." : "Enregistrer"}
                </Button>
              </div>
            </form>
          </CardContent>
        </Card>
      )}

      <Card className="border-border bg-card">
        <CardHeader>
          <CardTitle className="text-sm">Comptes délégués</CardTitle>
          <CardDescription>
            {data?.primary
              ? `Administrateur principal : ${data.primary.username}`
              : "Chargement…"}
          </CardDescription>
        </CardHeader>
        <CardContent className="p-0">
          <Table>
            <TableHeader>
              <TableRow className="border-border bg-muted hover:bg-muted">
                <TableHead>Compte</TableHead>
                <TableHead>E-mail</TableHead>
                <TableHead>Statut</TableHead>
                <TableHead>Capacités</TableHead>
                <TableHead>Expiration</TableHead>
                <TableHead className="text-right">Actions</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {(data?.items ?? []).length === 0 ? (
                <TableRow className="border-border">
                  <TableCell
                    colSpan={6}
                    className="h-24 text-center text-xs italic text-muted-foreground"
                  >
                    {loading
                      ? "Chargement…"
                      : "Aucun administrateur délégué pour ce site."}
                  </TableCell>
                </TableRow>
              ) : (
                (data?.items ?? []).map((admin) => (
                  <TableRow key={admin.id} className="border-border">
                    <TableCell className="text-xs">
                      <div className="font-semibold text-foreground">
                        {admin.full_name || admin.username}
                      </div>
                      <div className="font-mono text-[11px] text-muted-foreground">
                        {admin.username}
                      </div>
                    </TableCell>
                    <TableCell className="text-xs">{admin.email}</TableCell>
                    <TableCell className="text-xs">
                      <span
                        className={`rounded-sm border border-border px-1.5 py-0.5 text-[10px] font-semibold ${
                          admin.status === "active"
                            ? "bg-foreground text-background"
                            : admin.status === "expired" || admin.status === "disabled"
                              ? "bg-destructive/10 text-destructive"
                              : "bg-muted text-foreground"
                        }`}
                      >
                        {STATUS_LABELS[admin.status] ?? admin.status}
                      </span>
                    </TableCell>
                    <TableCell className="text-[11px] text-muted-foreground">
                      {admin.capabilities.length === 0
                        ? "Aucune"
                        : admin.capabilities
                            .map((key) => {
                              const label = capabilities.find(
                                (item) => item.key === key,
                              )?.label;
                              return label ?? key;
                            })
                            .join(", ")}
                    </TableCell>
                    <TableCell className="text-xs">
                      {formatDate(admin.access_expires_at)}
                    </TableCell>
                    <TableCell className="text-right">
                      <div className="flex flex-wrap justify-end gap-1">
                        <Button
                          variant="outline"
                          size="sm"
                          onClick={() => openEdit(admin)}
                        >
                          Modifier
                        </Button>
                        <Button
                          variant="outline"
                          size="sm"
                          onClick={() => void toggleActive(admin)}
                        >
                          {admin.is_active ? "Désactiver" : "Activer"}
                        </Button>
                        <Button
                          variant="outline"
                          size="sm"
                          className="gap-1"
                          onClick={() => void resetPassword(admin)}
                        >
                          <KeyRound className="h-3 w-3" />
                          Mot de passe
                        </Button>
                        <Button
                          variant="outline"
                          size="sm"
                          className="gap-1 text-destructive"
                          onClick={() => void removeAdmin(admin)}
                        >
                          <Trash2 className="h-3 w-3" />
                        </Button>
                      </div>
                    </TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>
        </CardContent>
      </Card>
    </div>
  );
}
