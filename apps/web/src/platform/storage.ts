/*
 * The browser's storage for this page, where it may be reached. A browser
 * that refuses it -- a private window, cleared or blocked site data -- leaves
 * the page working, with nothing kept.
 */
export function localStore(): Storage | null {
  try { return localStorage; } catch { return null; }
}
