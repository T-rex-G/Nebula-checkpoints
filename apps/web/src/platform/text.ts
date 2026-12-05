/*
 * Values the page says in words: how long ago a moment was, how large a file
 * is, and a file's text from the base64 its answer carries.
 */

/* How long ago an ISO moment was: just now, then minutes, hours and days, then the date itself. Nothing for no moment. */
export function timeAgo(iso: string | null | undefined, now: number = Date.now()): string {
  if (!iso) return '';
  const seconds = (now - new Date(iso).getTime()) / 1000;
  if (seconds < 60) return 'just now';
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ago`;
  if (seconds < 2592000) return `${Math.floor(seconds / 86400)}d ago`;
  return new Date(iso).toLocaleDateString();
}

/* A size in bytes, in the unit that reads best: bytes, then KB and MB to one place, GB to two. Nothing for no size. */
export function formatSize(bytes: number | null | undefined): string {
  if (bytes == null) return '';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1048576) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1073741824) return `${(bytes / 1048576).toFixed(1)} MB`;
  return `${(bytes / 1073741824).toFixed(2)} GB`;
}

/* A file's text from the base64 its answer carries, read as UTF-8; the line breaks the encoding wraps at are not the file's, and atob drops them. */
export function textFromBase64(base64: string | null | undefined): string {
  const binary = atob(base64 || '');
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index++) bytes[index] = binary.charCodeAt(index);
  return new TextDecoder('utf-8').decode(bytes);
}
