import { useState } from "react";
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

interface AccessRequestFormProps extends React.ComponentProps<"form"> {
  onBackToLogin: () => void;
}

const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

/** Formulaire public de demande d'accès analyste : ne crée jamais de compte. */
export function AccessRequestForm({
  className,
  onBackToLogin,
  ...props
}: AccessRequestFormProps) {
  const [fullName, setFullName] = useState("");
  const [email, setEmail] = useState("");
  const [telephone, setTelephone] = useState("");
  const [reason, setReason] = useState("");
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);

  const handleSubmit = async (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setError(null);
    setMessage(null);

    if (fullName.trim().length < 2) {
      setError("Le nom complet est requis.");
      return;
    }
    if (!EMAIL_PATTERN.test(email.trim())) {
      setError("Format d'e-mail invalide.");
      return;
    }
    if (telephone.trim().length < 3) {
      setError("Le numéro de téléphone est requis.");
      return;
    }

    setIsLoading(true);
    try {
      const response = await fetch(API_ENDPOINTS.ACCESS.REQUEST, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          full_name: fullName.trim(),
          email: email.trim(),
          telephone: telephone.trim(),
          reason: reason.trim() || null,
        }),
      });
      const data = await response.json().catch(() => ({}));
      if (response.ok) {
        setMessage(
          data.message ||
            "Votre demande d'accès a été transmise à l'administrateur.",
        );
        setFullName("");
        setEmail("");
        setTelephone("");
        setReason("");
      } else {
        setError(
          typeof data.detail === "string"
            ? data.detail
            : "Impossible d'envoyer la demande.",
        );
      }
    } catch {
      setError("Impossible de joindre le serveur.");
    } finally {
      setIsLoading(false);
    }
  };

  return (
    <form
      className={cn("flex flex-col gap-6", className)}
      onSubmit={handleSubmit}
      noValidate
      {...props}
    >
      <FieldGroup>
        <div className="flex flex-col items-center gap-1 text-center">
          <h1 className="text-2xl font-semibold tracking-tight text-foreground">
            Demander un accès
          </h1>
          <p className="text-sm text-balance text-muted-foreground">
            Votre demande sera étudiée par l'administrateur. Aucun compte n'est
            créé automatiquement.
          </p>
        </div>

        <Field>
          <FieldLabel htmlFor="access-fullname">Nom complet</FieldLabel>
          <Input
            id="access-fullname"
            type="text"
            autoComplete="name"
            value={fullName}
            onChange={(event) => setFullName(event.target.value)}
            required
          />
        </Field>

        <Field>
          <FieldLabel htmlFor="access-email">E-mail</FieldLabel>
          <Input
            id="access-email"
            type="email"
            autoComplete="email"
            value={email}
            onChange={(event) => setEmail(event.target.value)}
            required
          />
        </Field>

        <Field>
          <FieldLabel htmlFor="access-phone">Numéro de téléphone</FieldLabel>
          <Input
            id="access-phone"
            type="tel"
            autoComplete="tel"
            value={telephone}
            onChange={(event) => setTelephone(event.target.value)}
            required
          />
        </Field>

        <Field>
          <FieldLabel htmlFor="access-reason">Motif (facultatif)</FieldLabel>
          <textarea
            id="access-reason"
            value={reason}
            onChange={(event) => setReason(event.target.value)}
            rows={3}
            maxLength={1000}
            className="w-full rounded-md border border-input bg-background px-3 py-2 text-sm text-foreground outline-none focus:border-foreground"
          />
        </Field>

        {error && <FieldError>{error}</FieldError>}
        {message && (
          <div
            role="status"
            className="rounded-md border border-border bg-muted/40 p-3 text-sm text-foreground"
          >
            {message}
          </div>
        )}

        <Field>
          <Button type="submit" className="w-full" disabled={isLoading}>
            {isLoading ? "Envoi..." : "Envoyer la demande"}
          </Button>
          <FieldDescription className="text-center">
            <button
              type="button"
              onClick={onBackToLogin}
              className="font-medium text-foreground underline underline-offset-4"
            >
              Retour à la connexion
            </button>
          </FieldDescription>
        </Field>
      </FieldGroup>
    </form>
  );
}
