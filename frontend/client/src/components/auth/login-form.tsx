import { useState } from "react";
import { toast } from "sonner";
import { cn } from "@/lib/utils";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { PasswordInput } from "@/components/ui/password-input";
import {
  Field,
  FieldDescription,
  FieldError,
  FieldGroup,
  FieldLabel,
} from "@/components/ui/field";
import { useAuth } from "@/contexts/AuthContext";
import { API_ENDPOINTS } from "@/config";

export type AuthSpace = "admin" | "analyst";

interface LoginFormProps extends React.ComponentProps<"form"> {
  /** Espace d'authentification : administrateur (e-mail) ou analyste (nom d'utilisateur). */
  space?: AuthSpace;
  onForgotPassword?: () => void;
  onRequestAccess?: () => void;
}

export function LoginForm({
  className,
  space = "admin",
  onForgotPassword,
  onRequestAccess,
  ...props
}: LoginFormProps) {
  const { login } = useAuth();
  const [identifier, setIdentifier] = useState("");
  const [password, setPassword] = useState("");
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const isAdmin = space === "admin";

  const handleSubmit = async (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setError(null);
    setIsLoading(true);

    // Le point d'entrée reste POST /auth/token (OAuth2 form) ; `space` choisit le rôle exigé.
    const formData = new URLSearchParams();
    formData.append("username", identifier.trim());
    formData.append("password", password);

    try {
      const response = await fetch(
        `${API_ENDPOINTS.AUTH.TOKEN}?space=${space}`,
        {
          method: "POST",
          headers: { "Content-Type": "application/x-www-form-urlencoded" },
          body: formData.toString(),
        },
      );

      const data = await response.json().catch(() => ({}));

      if (response.ok && data.access_token) {
        login(data.access_token);
        toast.success(
          isAdmin
            ? "Connexion administrateur réussie."
            : "Connexion analyste réussie.",
        );
      } else {
        const message =
          typeof data.detail === "string"
            ? data.detail
            : isAdmin
              ? "Identifiant ou mot de passe incorrect."
              : "Nom d'utilisateur ou mot de passe incorrect.";
        setError(message);
        toast.error(message);
      }
    } catch {
      const message = "Impossible de joindre le serveur d'authentification.";
      setError(message);
      toast.error(message);
    } finally {
      setIsLoading(false);
    }
  };

  return (
    <form
      className={cn("flex flex-col gap-6", className)}
      onSubmit={handleSubmit}
      {...props}
    >
      <FieldGroup>
        <div className="flex flex-col items-center gap-1 text-center">
          <h1 className="text-2xl font-semibold tracking-tight text-foreground">
            {isAdmin ? "Connexion administrateur" : "Connexion analyste"}
          </h1>
          <p className="text-sm text-balance text-muted-foreground">
            {isAdmin
              ? "Saisissez votre adresse e-mail et votre mot de passe."
              : "Saisissez votre nom d'utilisateur et votre mot de passe."}
          </p>
        </div>

        <Field>
          <FieldLabel htmlFor={isAdmin ? "login-email" : "login-username"}>
            {isAdmin ? "E-mail" : "Nom d'utilisateur"}
          </FieldLabel>
          <Input
            id={isAdmin ? "login-email" : "login-username"}
            name="username"
            type={isAdmin ? "email" : "text"}
            autoComplete="username"
            placeholder={isAdmin ? "admin@exemple.com" : "nom.analyste"}
            value={identifier}
            onChange={(event) => setIdentifier(event.target.value)}
            required
          />
        </Field>

        <Field>
          <div className="flex items-center">
            <FieldLabel htmlFor="login-password">Mot de passe</FieldLabel>
            {isAdmin && onForgotPassword && (
              <button
                type="button"
                onClick={onForgotPassword}
                className="ml-auto text-sm text-foreground underline underline-offset-4"
              >
                Mot de passe oublié ?
              </button>
            )}
          </div>
          <PasswordInput
            id="login-password"
            name="password"
            autoComplete="current-password"
            value={password}
            onChange={(event) => setPassword(event.target.value)}
            required
          />
        </Field>

        {error && <FieldError>{error}</FieldError>}

        <Field>
          <Button type="submit" className="w-full" disabled={isLoading}>
            {isLoading ? "Connexion..." : "Se connecter"}
          </Button>
          {!isAdmin && onRequestAccess && (
            <FieldDescription className="text-center">
              Pas encore de compte analyste ?{" "}
              <button
                type="button"
                onClick={onRequestAccess}
                className="font-medium text-foreground underline underline-offset-4"
              >
                Demander un accès
              </button>
            </FieldDescription>
          )}
        </Field>
      </FieldGroup>
    </form>
  );
}
