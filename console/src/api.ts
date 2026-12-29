import type { LoginResponse, User } from "./types";

const TOKEN_KEY = "aegis.session.token";

export class ApiError extends Error {
  status: number;
  code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
  }
}

export function getToken(): string | null {
  try {
    return sessionStorage.getItem(TOKEN_KEY);
  } catch {
    return null;
  }
}

export function setToken(token: string): void {
  sessionStorage.setItem(TOKEN_KEY, token);
}

export function clearToken(): void {
  try {
    sessionStorage.removeItem(TOKEN_KEY);
  } catch {
    /* ignore */
  }
}

interface RequestOptions extends RequestInit {
  /** Skip the unauthorized event (used by the login call). */
  skipUnauthorizedEvent?: boolean;
}

export async function api<T = any>(path: string, options: RequestOptions = {}): Promise<T> {
  const { skipUnauthorizedEvent, headers: rawHeaders, ...rest } = options;
  const headers = new Headers(rawHeaders);
  headers.set("Accept", "application/json");
  if (rest.body !== undefined && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  const token = getToken();
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }
  let response: Response;
  try {
    response = await fetch(path, { ...rest, headers });
  } catch (err) {
    throw new ApiError(0, "NETWORK_ERROR", err instanceof Error ? err.message : "network error");
  }
  if (response.status === 401 && !skipUnauthorizedEvent) {
    clearToken();
    window.dispatchEvent(new Event("aegis:unauthorized"));
  }
  if (!response.ok) {
    let code = `HTTP_${response.status}`;
    let message = response.statusText || "request failed";
    try {
      const payload = await response.json();
      if (payload && payload.error && typeof payload.error === "object") {
        code = String(payload.error.code || code);
        message = String(payload.error.message || message);
      }
    } catch {
      /* keep default message */
    }
    throw new ApiError(response.status, code, message);
  }
  if (response.status === 204) {
    return undefined as T;
  }
  const contentType = response.headers.get("content-type") || "";
  if (!contentType.includes("application/json")) {
    return (await response.text()) as unknown as T;
  }
  return (await response.json()) as T;
}

export function post<T = any>(path: string, body?: unknown, options: RequestOptions = {}): Promise<T> {
  return api<T>(path, {
    method: "POST",
    body: body === undefined ? undefined : JSON.stringify(body),
    ...options,
  });
}

export async function login(username: string, password: string): Promise<LoginResponse> {
  const result = await post<LoginResponse>(
    "/api/v1/auth/login",
    { username, password },
    { skipUnauthorizedEvent: true },
  );
  setToken(result.token);
  return result;
}

export async function logout(): Promise<void> {
  try {
    await post("/api/v1/auth/logout");
  } catch {
    /* token may already be invalid; clear locally either way */
  } finally {
    clearToken();
  }
}

export async function me(): Promise<User> {
  return api<User>("/api/v1/me");
}

export function errorText(err: unknown): string {
  if (err instanceof ApiError) {
    return `${err.code}: ${err.message}`;
  }
  if (err instanceof Error) {
    return err.message;
  }
  return String(err);
}
