import { useEffect, useState } from "react";
import { useLocation } from "wouter";
import { Card, CardContent } from "@/components/ui/card";
import { LoginForm, type AuthSpace } from "@/components/auth/login-form";
import { ForgotPasswordForm } from "@/components/auth/forgot-password-form";
import { ResetPasswordForm } from "@/components/auth/reset-password-form";
import { AccessRequestForm } from "@/components/auth/access-request-form";
import { InitAdminForm } from "@/components/auth/init-admin-form";
import { API_ENDPOINTS } from "@/config";
import { useSite } from "@/contexts/SiteContext";

type AuthMode = "login" | "forgot" | "request";

/**
 * Page d'authentification à deux espaces distincts :
 * administrateur (e-mail) et analyste (nom d'utilisateur).
 * Si aucun administrateur n'existe, la page d'initialisation s'affiche.
 */
export default function AuthPage() {
  const { siteName } = useSite();
  const [space, setSpace] = useState<AuthSpace>("admin");
  const [mode, setMode] = useState<AuthMode>("login");
  const [needsInit, setNeedsInit] = useState<boolean | null>(null);
  const [secretRequired, setSecretRequired] = useState(false);
  const [location, setLocation] = useLocation();
  const isReset = location.startsWith("/reset-password");
  const resetToken = isReset
    ? (new URLSearchParams(window.location.search).get("token") ?? "")
    : "";

  useEffect(() => {
    let active = true;
    (async () => {
      try {
        const response = await fetch(API_ENDPOINTS.AUTH.BOOTSTRAP_STATUS);
        if (!response.ok) {
          if (active) setNeedsInit(false);
          return;
        }
        const data = await response.json();
        if (!active) return;
        setNeedsInit(Boolean(data.needs_initialization));
        setSecretRequired(Boolean(data.secret_required));
      } catch {
        if (active) setNeedsInit(false);
      }
    })();
    return () => {
      active = false;
    };
  }, []);

  return (
    <div className="flex min-h-svh items-center justify-center bg-background p-4 font-ui sm:p-6">
      <Card className="w-full max-w-4xl gap-0 overflow-hidden border-border bg-card p-0 shadow-none">
        <CardContent className="p-0">
          <div className="grid md:grid-cols-2">
            {/* Colonne formulaire */}
            <div className="flex flex-col justify-center px-6 py-8 sm:px-10 sm:py-10">
              <div className="mb-8 flex items-center gap-3">
                <span className="flex h-11 w-11 items-center justify-center overflow-hidden rounded-lg border border-border bg-card">
                  <img
                    src="/Seeyou.webp"
                    alt="SeeYou"
                    className="h-full w-full object-cover"
                  />
                </span>
                <div>
                  <p className="text-lg font-semibold tracking-tight text-foreground">
                    SeeYou
                  </p>
                  <p className="text-[11px] text-muted-foreground">
                    Console de sécurité · {siteName}
                  </p>
                </div>
              </div>

              {isReset ? (
                <div
                  key="reset"
                  className="animate-in fade-in-0 slide-in-from-bottom-1 duration-200 motion-reduce:animate-none"
                >
                  <ResetPasswordForm
                    token={resetToken}
                    onSuccess={() => setLocation("/login")}
                    onBackToLogin={() => setLocation("/login")}
                  />
                </div>
              ) : needsInit === null ? (
                <p className="text-sm text-muted-foreground">Chargement…</p>
              ) : needsInit ? (
                <InitAdminForm secretRequired={secretRequired} />
              ) : (
                <div className="flex flex-col gap-5">
                  {/* Deux espaces d'authentification */}
                  <div
                    role="tablist"
                    aria-label="Espace d'authentification"
                    className="flex rounded-sm border border-border bg-background p-0.5"
                  >
                    {(
                      [
                        { id: "admin", label: "Administrateur" },
                        { id: "analyst", label: "Analyste" },
                      ] as const
                    ).map((item) => (
                      <button
                        key={item.id}
                        type="button"
                        role="tab"
                        aria-selected={space === item.id}
                        onClick={() => {
                          setSpace(item.id);
                          setMode("login");
                        }}
                        className={`flex-1 rounded-sm px-2 py-1.5 text-[11px] font-semibold transition-colors ${
                          space === item.id
                            ? "bg-foreground text-background"
                            : "text-muted-foreground hover:text-foreground"
                        }`}
                      >
                        {item.label}
                      </button>
                    ))}
                  </div>

                  <div
                    key={`${space}-${mode}`}
                    className="animate-in fade-in-0 slide-in-from-bottom-1 duration-200 motion-reduce:animate-none"
                  >
                    {mode === "login" ? (
                      <LoginForm
                        space={space}
                        onForgotPassword={
                          space === "admin" ? () => setMode("forgot") : undefined
                        }
                        onRequestAccess={
                          space === "analyst"
                            ? () => setMode("request")
                            : undefined
                        }
                      />
                    ) : mode === "forgot" ? (
                      <ForgotPasswordForm onBackToLogin={() => setMode("login")} />
                    ) : (
                      <AccessRequestForm onBackToLogin={() => setMode("login")} />
                    )}
                  </div>
                </div>
              )}
            </div>

            {/* Colonne illustration */}
            <div className="relative hidden bg-muted md:block">
              <img
                src="/hero-banner.png"
                alt=""
                aria-hidden="true"
                className="absolute inset-0 h-full w-full object-cover dark:brightness-[0.2] dark:grayscale"
              />
            </div>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
