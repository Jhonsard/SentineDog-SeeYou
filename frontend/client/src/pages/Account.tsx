import { useCallback, useEffect, useState } from "react";
import { KeyRound, Save, User as UserIcon } from "lucide-react";
import { toast } from "sonner";
import { Panel } from "@/components/dashboard/Panel";
import { useAuth } from "@/contexts/AuthContext";
import { useSite } from "@/contexts/SiteContext";
import { API_ENDPOINTS } from "@/config";

function formatDateTime(value?: string | null) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return date.toLocaleString("fr-FR", {
    day: "2-digit",
    month: "2-digit",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

interface MeProfile {
  username: string;
  full_name?: string | null;
  email: string;
  role: string;
  telephone?: string | null;
  nom_site?: string | null;
  is_active: boolean;
  profile_complete?: boolean;
  last_login?: string | null;
  created_at?: string | null;
}

interface AccountProps {
  /** Affichage forcé du changement de mot de passe (mot de passe temporaire). */
  forceChange?: boolean;
}

export default function Account({ forceChange = false }: AccountProps) {
  const { token, replaceToken, username } = useAuth();
  const { siteName, timezone } = useSite();
  const [profile, setProfile] = useState<MeProfile | null>(null);
  const [profileForm, setProfileForm] = useState({
    full_name: "",
    telephone: "",
    site: "",
  });
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [savingProfile, setSavingProfile] = useState(false);
  const [savingPassword, setSavingPassword] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadProfile = useCallback(async () => {
    if (!token) return;
    try {
      const res = await fetch(API_ENDPOINTS.AUTH.ME, {
        headers: { Authorization: `Bearer ${token}` },
      });
      if (res.ok) {
        const data = (await res.json()) as MeProfile;
        setProfile(data);
        setProfileForm({
          full_name: data.full_name || "",
          telephone: data.telephone || "",
          site: data.nom_site || "",
        });
      }
    } catch {
      // Profil indisponible : le formulaire reste utilisable.
    }
  }, [token]);

  useEffect(() => {
    void loadProfile();
  }, [loadProfile]);

  const saveProfile = async () => {
    if (!token) return;
    setSavingProfile(true);
    setError(null);
    try {
      const res = await fetch(API_ENDPOINTS.AUTH.PROFILE, {
        method: "PUT",
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json",
        },
        // Le nom du site n'est plus modifiable ici (identité centralisée, D10).
        body: JSON.stringify({
          full_name: profileForm.full_name,
          telephone: profileForm.telephone,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok) {
        setProfile(data);
        toast.success("Profil mis à jour.");
      } else {
        setError(typeof data.detail === "string" ? data.detail : "Mise à jour impossible.");
      }
    } catch {
      setError("Impossible de joindre le serveur.");
    } finally {
      setSavingProfile(false);
    }
  };

  const changePassword = async (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!token) return;
    setError(null);
    if (newPassword !== confirmPassword) {
      setError("Les deux mots de passe ne correspondent pas.");
      return;
    }
    setSavingPassword(true);
    try {
      const res = await fetch(API_ENDPOINTS.AUTH.CHANGE_PASSWORD, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          current_password: currentPassword,
          new_password: newPassword,
          confirm_password: confirmPassword,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok && data.access_token) {
        replaceToken(data.access_token);
        setCurrentPassword("");
        setNewPassword("");
        setConfirmPassword("");
        toast.success("Mot de passe modifié.");
      } else {
        setError(typeof data.detail === "string" ? data.detail : "Modification impossible.");
      }
    } catch {
      setError("Impossible de joindre le serveur.");
    } finally {
      setSavingPassword(false);
    }
  };

  const passwordForm = (
    <Panel className="p-4">
      <div className="flex items-center gap-2">
        <KeyRound className="h-4 w-4" aria-hidden="true" />
        <h3 className="text-[13px] font-semibold text-foreground">
          Changer le mot de passe
        </h3>
      </div>
      <p className="mt-0.5 text-[11px] text-muted-foreground">
        {forceChange
          ? "Votre mot de passe est temporaire : choisissez un nouveau mot de passe pour continuer."
          : "Au moins 10 caractères, avec majuscule, minuscule et chiffre. Différent de l'actuel."}
      </p>
      <form className="mt-4 flex flex-col gap-3" onSubmit={changePassword}>
        <label className="flex flex-col gap-1 text-[10px] font-bold uppercase tracking-[0.12em] text-muted-foreground">
          Mot de passe actuel
          <input
            type="password"
            value={currentPassword}
            onChange={(event) => setCurrentPassword(event.target.value)}
            autoComplete="current-password"
            required
            className="rounded-sm border border-input bg-background px-2 py-1.5 text-xs font-normal tracking-normal text-foreground"
          />
        </label>
        <label className="flex flex-col gap-1 text-[10px] font-bold uppercase tracking-[0.12em] text-muted-foreground">
          Nouveau mot de passe
          <input
            type="password"
            value={newPassword}
            onChange={(event) => setNewPassword(event.target.value)}
            autoComplete="new-password"
            required
            className="rounded-sm border border-input bg-background px-2 py-1.5 text-xs font-normal tracking-normal text-foreground"
          />
        </label>
        <label className="flex flex-col gap-1 text-[10px] font-bold uppercase tracking-[0.12em] text-muted-foreground">
          Confirmer le nouveau mot de passe
          <input
            type="password"
            value={confirmPassword}
            onChange={(event) => setConfirmPassword(event.target.value)}
            autoComplete="new-password"
            required
            className="rounded-sm border border-input bg-background px-2 py-1.5 text-xs font-normal tracking-normal text-foreground"
          />
        </label>
        {error && <p className="text-[11px] text-destructive">{error}</p>}
        <button
          type="submit"
          disabled={savingPassword}
          className="inline-flex items-center justify-center gap-2 rounded-[4px] bg-foreground px-3 py-2 text-xs font-semibold text-background transition-opacity hover:opacity-90 disabled:opacity-60"
        >
          <Save className="h-4 w-4" aria-hidden="true" />
          {savingPassword ? "Modification..." : "Modifier le mot de passe"}
        </button>
      </form>
    </Panel>
  );

  if (forceChange) {
    return (
      <div className="mx-auto flex min-h-svh w-full max-w-lg items-center justify-center p-4">
        {passwordForm}
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-4 p-4 sm:p-6 lg:px-[30px] lg:py-[28px]">
      <div>
        <p className="text-[10px] font-bold uppercase tracking-[0.14em] text-muted-foreground">
          Compte
        </p>
        <h2 className="mt-1 text-2xl font-semibold tracking-[-0.02em] text-foreground">
          Mon compte
        </h2>
        <p className="mt-1 text-[11px] text-muted-foreground">
          Informations, profil et mot de passe.
        </p>
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <Panel className="p-4">
          <div className="flex items-center gap-2">
            <UserIcon className="h-4 w-4" aria-hidden="true" />
            <h3 className="text-[13px] font-semibold text-foreground">
              Informations du compte
            </h3>
          </div>
          <dl className="mt-4 grid grid-cols-1 gap-2 text-[11px] sm:grid-cols-2">
            <div>
              <dt className="text-muted-foreground">Nom d&apos;utilisateur</dt>
              <dd className="font-data-mono text-foreground">
                {profile?.username || username || "—"}
              </dd>
            </div>
            <div>
              <dt className="text-muted-foreground">Rôle</dt>
              <dd className="text-foreground">
                {profile?.role === "admin" ? "Administrateur" : "Analyste"}
              </dd>
            </div>
            <div>
              <dt className="text-muted-foreground">E-mail</dt>
              <dd className="font-data-mono text-foreground">
                {profile?.email || "—"}
              </dd>
            </div>
            <div>
              <dt className="text-muted-foreground">Dernière connexion</dt>
              <dd className="text-foreground">
                {formatDateTime(profile?.last_login)}
              </dd>
            </div>
            <div>
              <dt className="text-muted-foreground">Site</dt>
              <dd className="text-foreground">{siteName}</dd>
            </div>
            <div>
              <dt className="text-muted-foreground">Fuseau du site</dt>
              <dd className="font-data-mono text-foreground">{timezone}</dd>
            </div>
            <div>
              <dt className="text-muted-foreground">Compte créé le</dt>
              <dd className="text-foreground">
                {formatDateTime(profile?.created_at)}
              </dd>
            </div>
            <div>
              <dt className="text-muted-foreground">Statut</dt>
              <dd className="text-foreground">
                {profile?.is_active === false ? "Suspendu" : "Actif"}
              </dd>
            </div>
          </dl>

          <div className="mt-4 border-t border-border pt-4">
            <h4 className="text-[11px] font-semibold text-foreground">
              Compléter le profil
            </h4>
            <div className="mt-3 flex flex-col gap-3">
              <label className="flex flex-col gap-1 text-[10px] font-bold uppercase tracking-[0.12em] text-muted-foreground">
                Nom complet
                <input
                  type="text"
                  value={profileForm.full_name}
                  onChange={(event) =>
                    setProfileForm((prev) => ({
                      ...prev,
                      full_name: event.target.value,
                    }))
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
                    setProfileForm((prev) => ({
                      ...prev,
                      telephone: event.target.value,
                    }))
                  }
                  className="rounded-sm border border-input bg-background px-2 py-1.5 text-xs font-normal tracking-normal text-foreground"
                />
              </label>
              <label className="flex flex-col gap-1 text-[10px] font-bold uppercase tracking-[0.12em] text-muted-foreground">
                Site (identité centralisée)
                <input
                  type="text"
                  value={siteName}
                  readOnly
                  className="rounded-sm border border-input bg-background px-2 py-1.5 text-xs font-normal tracking-normal text-foreground opacity-70"
                />
                <span className="text-[10px] font-normal normal-case tracking-normal text-muted-foreground">
                  Le nom du site se modifie dans Paramètres (administrateur
                  principal uniquement).
                </span>
              </label>
              <button
                type="button"
                onClick={() => void saveProfile()}
                disabled={savingProfile}
                className="inline-flex items-center justify-center gap-2 self-start rounded-[4px] border border-border bg-background px-3 py-2 text-xs font-semibold text-foreground transition-colors hover:bg-muted disabled:opacity-60"
              >
                <Save className="h-4 w-4" aria-hidden="true" />
                {savingProfile ? "Enregistrement..." : "Enregistrer le profil"}
              </button>
            </div>
          </div>
        </Panel>

        {passwordForm}
      </div>
    </div>
  );
}
