// Configuration centralisée de l'application
// En développement avec proxy Vite : utiliser URLs relatives (VITE_API_BASE_URL="")
// En production : définir VITE_API_BASE_URL=https://votre-backend.onrender.com
const isDev = import.meta.env.DEV;
const rawBaseUrl = import.meta.env.VITE_API_BASE_URL;

export const API_BASE_URL =
  isDev && (!rawBaseUrl || rawBaseUrl === "")
    ? "" // URLs relatives pour passer par le proxy Vite (/api/v1/...)
    : rawBaseUrl || "https://seeyou-87vn.onrender.com";

export const API_VERSION = "v1";

export const API_ENDPOINTS = {
  BASE: `${API_BASE_URL}/api/${API_VERSION}`,
  SITE: {
    PUBLIC: `${API_BASE_URL}/api/${API_VERSION}/site/public`,
    INFO: `${API_BASE_URL}/api/${API_VERSION}/site`,
  },
  AUTH: {
    TOKEN: `${API_BASE_URL}/api/${API_VERSION}/auth/token`,
    REGISTER: `${API_BASE_URL}/api/${API_VERSION}/auth/register`,
    FORGOT_PASSWORD: `${API_BASE_URL}/api/${API_VERSION}/auth/forgot-password`,
    RESET_PASSWORD: `${API_BASE_URL}/api/${API_VERSION}/auth/reset-password`,
    ME: `${API_BASE_URL}/api/${API_VERSION}/auth/me`,
    PROFILE: `${API_BASE_URL}/api/${API_VERSION}/auth/me/profile`,
    CHANGE_PASSWORD: `${API_BASE_URL}/api/${API_VERSION}/auth/change-password`,
    BOOTSTRAP_STATUS: `${API_BASE_URL}/api/${API_VERSION}/auth/bootstrap-status`,
    INITIALIZE_ADMIN: `${API_BASE_URL}/api/${API_VERSION}/auth/initialize-admin`,
    ADMIN: `${API_BASE_URL}/api/${API_VERSION}/auth/admin`,
  },
  ACCESS: {
    REQUEST: `${API_BASE_URL}/api/${API_VERSION}/access-requests`,
    LIST: `${API_BASE_URL}/api/${API_VERSION}/access-requests`,
    ACCEPT: (requestId: number) =>
      `${API_BASE_URL}/api/${API_VERSION}/access-requests/${requestId}/accept`,
    REJECT: (requestId: number) =>
      `${API_BASE_URL}/api/${API_VERSION}/access-requests/${requestId}/reject`,
  },
  ANALYSTS: {
    LIST: `${API_BASE_URL}/api/${API_VERSION}/analysts`,
    EXPORT: (format: "csv" | "json") =>
      `${API_BASE_URL}/api/${API_VERSION}/analysts/export?format=${format}`,
    BULK: `${API_BASE_URL}/api/${API_VERSION}/analysts/bulk`,
    DETAIL: (analystId: number) =>
      `${API_BASE_URL}/api/${API_VERSION}/analysts/${analystId}`,
    ACTIVE: (analystId: number) =>
      `${API_BASE_URL}/api/${API_VERSION}/analysts/${analystId}/active`,
    RESET_PASSWORD: (analystId: number) =>
      `${API_BASE_URL}/api/${API_VERSION}/analysts/${analystId}/reset-password`,
    REVOKE_SESSIONS: (analystId: number) =>
      `${API_BASE_URL}/api/${API_VERSION}/analysts/${analystId}/revoke-sessions`,
    UNLOCK: (analystId: number) =>
      `${API_BASE_URL}/api/${API_VERSION}/analysts/${analystId}/unlock`,
    PERMISSIONS: (analystId: number) =>
      `${API_BASE_URL}/api/${API_VERSION}/analysts/${analystId}/permissions`,
  },
  AUDIT: {
    LIST: `${API_BASE_URL}/api/${API_VERSION}/audit-logs`,
    WRITE: `${API_BASE_URL}/api/${API_VERSION}/audit-logs/write`,
  },
  ALERTS: {
    HISTORY: `${API_BASE_URL}/api/${API_VERSION}/alerts/history`,
    SEARCH: `${API_BASE_URL}/api/${API_VERSION}/alerts/search`,
    GROUPED: `${API_BASE_URL}/api/${API_VERSION}/alerts/grouped`,
    BANNED_HOSTS: `${API_BASE_URL}/api/${API_VERSION}/alerts/banned-hosts`,
    DAILY_STATS: `${API_BASE_URL}/api/${API_VERSION}/alerts/daily-stats`,
    VALIDATE_BLOCK: (alertId: number) =>
      `${API_BASE_URL}/api/${API_VERSION}/alerts/${alertId}/validate-block`,
    UNBAN: (alertId: number) =>
      `${API_BASE_URL}/api/${API_VERSION}/alerts/${alertId}/unban`,
    STATS_HISTORY: `${API_BASE_URL}/api/${API_VERSION}/alerts/stats/history`,
  },
  MITIGATIONS: {
    CANCEL: (ruleId: number) =>
      `${API_BASE_URL}/api/${API_VERSION}/mitigations/${ruleId}/cancel`,
  },
  EMAIL: {
    CONFIG: `${API_BASE_URL}/api/${API_VERSION}/email/config`,
    TEST: `${API_BASE_URL}/api/${API_VERSION}/email/test`,
  },
  NODES: {
    HIERARCHY: `${API_BASE_URL}/api/${API_VERSION}/nodes/hierarchy`,
    STATS_AGGREGATED: `${API_BASE_URL}/api/${API_VERSION}/nodes/stats/aggregated`,
    CHECK_ALL: `${API_BASE_URL}/api/${API_VERSION}/nodes/check-all`,
    CHECK: (nodeId: number) =>
      `${API_BASE_URL}/api/${API_VERSION}/nodes/${nodeId}/check`,
    LIST: `${API_BASE_URL}/api/${API_VERSION}/nodes/nodes`,
    CREATE: `${API_BASE_URL}/api/${API_VERSION}/nodes/nodes`,
    UPDATE: (nodeId: number) =>
      `${API_BASE_URL}/api/${API_VERSION}/nodes/${nodeId}`,
    DELETE: (nodeId: number) =>
      `${API_BASE_URL}/api/${API_VERSION}/nodes/${nodeId}`,
    MONITOR_START: (nodeId: number) =>
      `${API_BASE_URL}/api/${API_VERSION}/nodes/${nodeId}/monitor/start`,
    MONITOR_STOP: (nodeId: number) =>
      `${API_BASE_URL}/api/${API_VERSION}/nodes/${nodeId}/monitor/stop`,
    CAMPUSES: `${API_BASE_URL}/api/${API_VERSION}/nodes/campuses`,
    CAMPUS_DETAIL: (campusId: number) =>
      `${API_BASE_URL}/api/${API_VERSION}/nodes/campuses/${campusId}`,
    DEPARTMENTS: `${API_BASE_URL}/api/${API_VERSION}/nodes/departments`,
    DEPARTMENT_DETAIL: (deptId: number) =>
      `${API_BASE_URL}/api/${API_VERSION}/nodes/departments/${deptId}`,
  },
  AI: {
    DECIDE: `${API_BASE_URL}/api/${API_VERSION}/ai/decide`,
    FEEDBACK: `${API_BASE_URL}/api/${API_VERSION}/ai/feedback`,
    RELOAD: `${API_BASE_URL}/api/${API_VERSION}/ai/reload`,
    STATUS: `${API_BASE_URL}/api/${API_VERSION}/ai/status`,
    ALIGNMENT: `${API_BASE_URL}/api/${API_VERSION}/ai/alignment`,
    MODE: `${API_BASE_URL}/api/${API_VERSION}/ai/mode`,
  },
  ENGINE: {
    STATUS: `${API_BASE_URL}/api/${API_VERSION}/engine/status`,
    SNIFFER_START: `${API_BASE_URL}/api/${API_VERSION}/engine/sniffer/start`,
    SNIFFER_STOP: `${API_BASE_URL}/api/${API_VERSION}/engine/sniffer/stop`,
  },
  KEYS: {
    ROTATE: `${API_BASE_URL}/api/${API_VERSION}/keys/rotate`,
    CURRENT: `${API_BASE_URL}/api/${API_VERSION}/keys/current`,
  },
  DASHBOARD: {
    SUMMARY: `${API_BASE_URL}/api/${API_VERSION}/dashboard/summary`,
    TIMELINE: `${API_BASE_URL}/api/${API_VERSION}/dashboard/stats/timeline`,
    THREATS: `${API_BASE_URL}/api/${API_VERSION}/dashboard/stats/threats`,
    REPORT: `${API_BASE_URL}/api/${API_VERSION}/dashboard/stats/report`,
  },
  INTERFACE: {
    LIST: `${API_BASE_URL}/api/${API_VERSION}/interface/list`,
    SELECT: `${API_BASE_URL}/api/${API_VERSION}/interface/select`,
  },
  WEBSOCKET: {
    ALERTS: (() => {
      if (isDev && (!rawBaseUrl || rawBaseUrl === "")) {
        // En dev avec proxy Vite : se connecter au serveur Vite (ws://localhost:3000)
        return `ws://localhost:3000/api/${API_VERSION}/alerts/ws/alerts`;
      }
      // En prod ou sans proxy : se connecter directement au backend
      const host = (rawBaseUrl || "https://seeyou-87vn.onrender.com")
        .replace("http://", "")
        .replace("https://", "");
      return `wss://${host}/api/${API_VERSION}/alerts/ws/alerts`;
    })(),
  },
} as const;

export default { API_ENDPOINTS };

