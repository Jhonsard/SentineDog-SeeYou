import { useState } from "react";
import { toast } from "sonner";
import { Check, Copy } from "lucide-react";
import { cn } from "@/lib/utils";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  Field,
  FieldDescription,
  FieldError,
  FieldGroup,
  FieldLabel,
} from "@/components/ui/field";
import { API_ENDPOINTS } from "@/config";

interface InitAdminFormProps extends React.ComponentProps<"form"> {
  secretRequired: boolean;
}

/** Page d'initialisation du premier administrateur (désactivée dès qu'un admin existe). */
export function InitAdminForm({
  className,
  secretRequired,
  ...props
}: InitAdminFormProps) {
  const [values, setValues] = useState({
    full_name: "",
    username: "",
    email: "",
    telephone: "",
    site: "",
    secret: "",
  });
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<{
    username: string;
    email: string;
    initial_password: string;
  } | null>(null);
  const [copied, setCopied] = useState(false);

  const update = (key: keyof typeof values, value: string) =>
    setValues((previous) => ({ ...previous, [key]: value }));

  const handleSubmit = async (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setError(null);
    setIsLoading(true);
    try {
      const response = await fetch(API_ENDPOINTS.AUTH.INITIALIZE_ADMIN, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          ...values,
          secret: secretRequired ? values.secret : null,
        }),
      });
      const data = await response.json().catch(() => ({}));
      if (response.ok && data.initial_password) {
        setResult({
          username: data.username,
          email: data.email,
          initial_password: data.initial_password,
        });
        toast.success("Compte administrateur créé.");
      } else {
        setError(
          typeof data.detail === "string"
            ? data.detail
            : "Initialisation impossible.",
        );
      }
    } catch {
      setError("Impossible de joindre le serveur.");
    } finally {
      setIsLoading(false);
    }
  };

  const copyPassword = async () => {
    if (!result) return;
    try {
      await navigator.clipboard.writeText(result.initial_password);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      toast.error("Copie impossible.");
    }
  };

  if (result) {
    return (
      <div className="flex flex-col gap-4">
        <h1 className="text-2xl font-semibold tracking-tight text-foreground">
          Administrateur créé
        </h1>
        <div
          role="status"
          className="rounded-md border border-border bg-muted/40 p-3 text-sm text-foreground"
        >
          <p>
            Identifiant : <span className="font-data-mono">{result.username}</span>
            <br />
            E-mail : <span className="font-data-mono">{result.email}</span>
          </p>
        </div>
        <div className="rounded-md border border-border bg-background p-3">
          <p className="text-[10px] font-bold uppercase tracking-wider text-muted-foreground">
            Mot de passe initial (affiché une seule fois)
          </p>
          <div className="mt-2 flex items-center gap-2">
            <code className="min-w-0 flex-1 break-all font-data-mono text-sm text-foreground">
              {result.initial_password}
            </code>
            <button
              type="button"
              onClick={() => void copyPassword()}
              className="inline-flex items-center gap-1 rounded-sm border border-border bg-background px-2 py-1 text-[11px] font-semibold text-foreground transition-colors hover:bg-muted"
            >
              {copied ? (
                <Check className="h-3 w-3" aria-hidden="true" />
              ) : (
                <Copy className="h-3 w-3" aria-hidden="true" />
              )}
              {copied ? "Copié" : "Copier"}
            </button>
          </div>
          <p className="mt-2 text-[11px] text-muted-foreground">
            Conservez ce mot de passe : il ne sera plus jamais affiché. Il devra
            être changé à la première connexion.
          </p>
        </div>
        <Button type="button" onClick={() => window.location.assign("/login")}>
          Aller à la connexion
        </Button>
      </div>
    );
  }

  return (
    <form
      className={cn("flex flex-col gap-5", className)}
      onSubmit={handleSubmit}
      noValidate
      {...props}
    >
      <FieldGroup>
        <div className="flex flex-col items-center gap-1 text-center">
          <h1 className="text-2xl font-semibold tracking-tight text-foreground">
            Initialisation
          </h1>
          <p className="text-sm text-balance text-muted-foreground">
            Créez le premier compte administrateur. Le mot de passe initial sera
            généré automatiquement.
          </p>
        </div>

        <Field>
          <FieldLabel htmlFor="init-fullname">Nom complet</FieldLabel>
          <Input
            id="init-fullname"
            value={values.full_name}
            onChange={(event) => update("full_name", event.target.value)}
            required
          />
        </Field>
        <Field>
          <FieldLabel htmlFor="init-username">Nom d'utilisateur</FieldLabel>
          <Input
            id="init-username"
            value={values.username}
            onChange={(event) => update("username", event.target.value)}
            required
          />
        </Field>
        <Field>
          <FieldLabel htmlFor="init-email">Adresse e-mail</FieldLabel>
          <Input
            id="init-email"
            type="email"
            value={values.email}
            onChange={(event) => update("email", event.target.value)}
            required
          />
        </Field>
        <Field>
          <FieldLabel htmlFor="init-phone">Numéro de téléphone</FieldLabel>
          <Input
            id="init-phone"
            type="tel"
            value={values.telephone}
            onChange={(event) => update("telephone", event.target.value)}
            required
          />
        </Field>
        <Field>
          <FieldLabel htmlFor="init-site">Site ou organisation administrée</FieldLabel>
          <Input
            id="init-site"
            value={values.site}
            onChange={(event) => update("site", event.target.value)}
            required
          />
        </Field>
        {secretRequired && (
          <Field>
            <FieldLabel htmlFor="init-secret">Secret d'installation</FieldLabel>
            <Input
              id="init-secret"
              type="password"
              value={values.secret}
              onChange={(event) => update("secret", event.target.value)}
              required
            />
          </Field>
        )}

        {error && <FieldError>{error}</FieldError>}

        <Field>
          <Button type="submit" className="w-full" disabled={isLoading}>
            {isLoading ? "Création..." : "Créer l'administrateur"}
          </Button>
          <FieldDescription className="text-center">
            Cette page se désactive définitivement dès qu'un administrateur
            existe.
          </FieldDescription>
        </Field>
      </FieldGroup>
    </form>
  );
}
