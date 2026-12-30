/*
 * How a cookie is read off a request. The native differential reads the same
 * function (native/differential/authority.cjs), so both sides of a comparison
 * see one value.
 */
interface CookieRequest {
  readonly headers: { readonly cookie?: string | undefined };
}

/* A cookie's value as the request sent it, or null. The first of a repeated name wins. */
export function readCookie(req: CookieRequest, name: string): string | null {
  const header = req.headers.cookie;
  if (!header) return null;
  for (const part of header.split(';')) {
    const at = part.indexOf('=');
    if (at > -1 && part.slice(0, at).trim() === name) return part.slice(at + 1).trim();
  }
  return null;
}
