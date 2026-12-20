import {
  createContext,
  useContext,
  useState,
  useEffect,
  ReactNode,
} from "react";
import { useLocation } from "wouter";
import { toast } from "sonner";

export type AuthRole = "admin" | "analyst" | null;

interface AuthContextType {
  token: string | null;
  isAuthenticated: boolean;
  role: AuthRole;
  username: string | null;
  mustChangePassword: boolean;
  login: (token: string) => void;
  replaceToken: (token: string) => void;
  logout: () => void;
}

const INACTIVITY_TIMEOUT = 60 * 60 * 1000; // 1 heure en millisecondes
const TOKEN_CHECK_INTERVAL = 30 * 1000; // Vérification de l'expiration toutes les 30 secondes

const AuthContext = createContext<AuthContextType | undefined>(undefined);

interface TokenClaims {
  sub?: string;
  role?: string;
  tv?: number;
  mcp?: boolean;
  exp?: number;
}

function decodeTokenClaims(token: string | null): TokenClaims | null {
  if (!token) return null;
  try {
    const payloadPart = token.split(".")[1];
    if (!payloadPart) return null;
    const base64 = payloadPart.replace(/-/g, "+").replace(/_/g, "/");
    const padded = base64 + "=".repeat((4 - (base64.length % 4)) % 4);
    const payload = JSON.parse(atob(padded));
    return typeof payload === "object" && payload !== null ? payload : null;
  } catch {
    return null;
  }
}

/**
 * Contrôle local de l'expiration d'un JWT (lecture du payload, sans vérifier la signature :
 * seule l'autorité de validation reste le backend).
 */
export function isTokenValid(token: string | null): boolean {
  if (!token) return false;
  const payload = decodeTokenClaims(token);
  if (!payload) return false;
  // Sans champ `exp`, on laisse le backend trancher (il renverra 401 si besoin).
  if (typeof payload.exp !== "number") return true;
  return payload.exp * 1000 > Date.now();
}

/** Récupère le jeton stocké en purgeant immédiatement tout jeton expiré ou illisible. */
function readStoredToken(): string | null {
  const stored = localStorage.getItem("jwt_token");
  if (!isTokenValid(stored)) {
    localStorage.removeItem("jwt_token");
    return null;
  }
  return stored;
}

function roleFromToken(token: string | null): AuthRole {
  const claims = decodeTokenClaims(token);
  if (!claims) return null;
  return String(claims.role || "").toLowerCase() === "admin" ? "admin" : "analyst";
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const [token, setToken] = useState<string | null>(() => readStoredToken());
  const [, setLocation] = useLocation();
  const [lastActivity, setLastActivity] = useState<number>(Date.now());

  const applyToken = (newToken: string) => {
    localStorage.setItem("jwt_token", newToken);
    setToken(newToken);
    setLastActivity(Date.now());
  };

  const login = (newToken: string) => {
    applyToken(newToken);
    setLocation("/");
  };

  const replaceToken = (newToken: string) => {
    applyToken(newToken);
  };

  const logout = () => {
    localStorage.removeItem("jwt_token");
    setToken(null);
    setLocation("/login");
  };

  // Mettre à jour l'activité utilisateur
  const updateActivity = () => {
    setLastActivity(Date.now());
  };

  // Purge des jetons expirés : au montage, puis périodiquement tant que l'onglet est ouvert.
  useEffect(() => {
    if (!token) return;

    const checkExpiry = () => {
      if (!isTokenValid(token)) {
        toast.error("Session expirée. Veuillez vous reconnecter.");
        logout();
      }
    };

    checkExpiry();
    const interval = setInterval(checkExpiry, TOKEN_CHECK_INTERVAL);

    return () => clearInterval(interval);
  }, [token]);

  // Vérifier l'inactivité et déconnecter si nécessaire
  useEffect(() => {
    if (!token) return;

    const checkInactivity = () => {
      const now = Date.now();
      const inactiveTime = now - lastActivity;

      if (inactiveTime >= INACTIVITY_TIMEOUT) {
        logout();
      }
    };

    const interval = setInterval(checkInactivity, 60000);

    return () => clearInterval(interval);
  }, [token, lastActivity]);

  // Écouter les événements d'activité utilisateur
  useEffect(() => {
    if (!token) return;

    const events = [
      "mousedown",
      "mousemove",
      "keypress",
      "scroll",
      "touchstart",
      "click",
    ];

    const handleActivity = () => {
      updateActivity();
    };

    events.forEach((event) => {
      window.addEventListener(event, handleActivity);
    });

    return () => {
      events.forEach((event) => {
        window.removeEventListener(event, handleActivity);
      });
    };
  }, [token]);

  const claims = decodeTokenClaims(token);
  const role = roleFromToken(token);
  const username = claims?.sub ?? null;
  const mustChangePassword = Boolean(claims?.mcp);

  return (
    <AuthContext.Provider
      value={{
        token,
        isAuthenticated: !!token,
        role,
        username,
        mustChangePassword,
        login,
        replaceToken,
        logout,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const context = useContext(AuthContext);
  if (!context)
    throw new Error("useAuth doit être utilisé au sein d'un AuthProvider");
  return context;
}
