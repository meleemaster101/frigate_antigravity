import { baseUrl } from "./baseUrl";

// Module-level flag to prevent multiple simultaneous redirects
// (eg, when multiple SWR queries fail with 401 at once, or when
// both ApiProvider and ProtectedRoute try to redirect)
let _isRedirectingToLogin = false;

export function isRedirectingToLogin(): boolean {
  return _isRedirectingToLogin;
}

export function setRedirectingToLogin(value: boolean): void {
  _isRedirectingToLogin = value;
}

const REDIRECT_PARAM = "redirect";

function isAllowedHttpProtocol(protocol: string): boolean {
  return protocol === "http:" || protocol === "https:";
}

export function sanitizeLogoutUrl(
  rawUrl: string | undefined,
  fallback?: string,
): string | null {
  if (!rawUrl) {
    return fallback ?? null;
  }

  const trimmed = rawUrl.trim();
  if (trimmed.startsWith("/") && !trimmed.startsWith("//")) {
    return trimmed;
  }

  try {
    const parsed = new URL(trimmed);
    if (isAllowedHttpProtocol(parsed.protocol)) {
      return parsed.href;
    }
  } catch {
    // Reject invalid URLs
  }

  return fallback ?? null;
}

// Build the login page url, carrying the current location along
// so the user can be returned to it after logging in
export function getLoginUrl(loginPage: string = `${baseUrl}login`): string {
  const defaultLoginUrl = `${baseUrl}login`;
  let url: URL;
  try {
    url = new URL(loginPage, window.location.href);
  } catch {
    url = new URL(defaultLoginUrl, window.location.href);
  }

  if (!isAllowedHttpProtocol(url.protocol)) {
    url = new URL(defaultLoginUrl, window.location.href);
  }

  // an external login page (eg, an auth proxy) handles its own return url
  if (url.origin !== window.location.origin) {
    return url.href;
  }

  const { pathname, search, hash } = window.location;
  const current = `${pathname}${search}${hash}`;

  // no need to carry the home page, it is the default after logging in
  if (current !== new URL(baseUrl).pathname) {
    url.searchParams.set(REDIRECT_PARAM, current);
  }

  return url.href;
}

// Resolve where to send the user after a successful login
export function getPostLoginUrl(): string {
  const target = new URLSearchParams(window.location.search).get(
    REDIRECT_PARAM,
  );

  if (!target) {
    return baseUrl;
  }

  // only return to urls on this origin under basePath (excluding api/ and login)
  try {
    const base = new URL(baseUrl, window.location.origin);
    const url = new URL(target, window.location.origin);
    if (
      url.origin !== window.location.origin ||
      !isAllowedHttpProtocol(url.protocol)
    ) {
      return baseUrl;
    }
    const basePath = base.pathname.endsWith("/")
      ? base.pathname
      : `${base.pathname}/`;
    if (
      !url.pathname.startsWith(basePath) ||
      url.pathname.startsWith(`${basePath}api/`) ||
      url.pathname === `${basePath}login` ||
      url.pathname.startsWith(`${basePath}login/`)
    ) {
      return baseUrl;
    }
    return url.href;
  } catch {
    return baseUrl;
  }
}
