/**
 * Centralized API client for SHADOWEYE Phase 4.
 *
 * SECURITY NOTE ON TOKEN STORAGE:
 * For local learning/demo simplicity, we store the JWT in `localStorage` and
 * the active Agent API key in `sessionStorage` (tab-scoped). In production web
 * apps, prefer `HttpOnly`, `Secure`, `SameSite` cookies for session tokens to
 * protect against XSS token theft.
 */

export const API_BASE_URL = (
  import.meta.env.VITE_API_BASE_URL || "http://localhost:8000"
).replace(/\/+$/, "");

const TOKEN_STORAGE_KEY = "shadoweye_jwt";
const AGENT_KEY_STORAGE_KEY = "shadoweye_agent_key";

let unauthorizedHandler: (() => void) | null = null;

export function setUnauthorizedHandler(handler: () => void): void {
  unauthorizedHandler = handler;
}

export function getStoredToken(): string | null {
  return window.localStorage.getItem(TOKEN_STORAGE_KEY);
}

export function setStoredToken(token: string | null): void {
  if (token) {
    window.localStorage.setItem(TOKEN_STORAGE_KEY, token);
  } else {
    window.localStorage.removeItem(TOKEN_STORAGE_KEY);
  }
}

export function getStoredAgentKey(): string {
  return window.sessionStorage.getItem(AGENT_KEY_STORAGE_KEY) || "";
}

export function setStoredAgentKey(key: string): void {
  const trimmed = key.trim();
  if (trimmed) {
    window.sessionStorage.setItem(AGENT_KEY_STORAGE_KEY, trimmed);
  } else {
    window.sessionStorage.removeItem(AGENT_KEY_STORAGE_KEY);
  }
}

export interface ApiFetchOptions extends RequestInit {
  includeAgentKey?: boolean;
  skipAuthRedirect?: boolean;
}

/**
 * Fetch wrapper that attaches Bearer JWT (and optional X-Agent-Key).
 * On HTTP 401 for protected routes, clears the expired token and notifies the app.
 */
export async function apiFetch(
  path: string,
  options: ApiFetchOptions = {}
): Promise<Response> {
  const { includeAgentKey = false, skipAuthRedirect = false, headers, ...rest } = options;

  const finalHeaders = new Headers(headers);
  if (!finalHeaders.has("Accept")) {
    finalHeaders.set("Accept", "application/json");
  }

  const token = getStoredToken();
  if (token) {
    finalHeaders.set("Authorization", `Bearer ${token}`);
  }

  if (includeAgentKey) {
    const agentKey = getStoredAgentKey();
    if (agentKey) {
      finalHeaders.set("X-Agent-Key", agentKey);
    }
  }

  const response = await fetch(`${API_BASE_URL}${path}`, {
    ...rest,
    headers: finalHeaders,
  });

  if (response.status === 401 && !skipAuthRedirect) {
    // Only kick the user back to Login if the JWT itself failed (not a missing X-Agent-Key).
    const clone = response.clone();
    let detail = "";
    try {
      const body = (await clone.json()) as { detail?: string };
      detail = (body.detail || "").toLowerCase();
    } catch {
      detail = "";
    }

    const isAgentKeyError =
      detail.includes("x-agent-key") || detail.includes("agent api key");

    if (!isAgentKeyError) {
      setStoredToken(null);
      if (unauthorizedHandler) {
        unauthorizedHandler();
      }
    }
  }

  return response;
}
