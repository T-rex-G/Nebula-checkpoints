/*
 * Markdown as the page draws it: what a provider sends -- a pull request's
 * description, an issue, a comment, release notes -- and a Markdown file's
 * preview alike. Parsed by marked, then sanitised by DOMPurify with forms,
 * frames and embeds forbidden, and style sheets and inline style with them,
 * which would restyle the workbench around it. Links open in a new tab
 * without an opener. Both libraries are imported here, so nothing the page
 * draws as Markdown is drawn without them.
 */
import DOMPurify from 'dompurify';
import { marked } from 'marked';

export const MARKDOWN_SANITIZE = Object.freeze({
  USE_PROFILES: { html: true },
  FORBID_TAGS: ['form', 'iframe', 'object', 'embed', 'style'],
  FORBID_ATTR: ['srcdoc', 'style']
});

/* `source` drawn into `host` as sanitised HTML, its links opened apart. */
export function drawMarkdown(host: HTMLElement, source: string): void {
  host.innerHTML = DOMPurify.sanitize(marked.parse(source, { async: false }), MARKDOWN_SANITIZE);
  host.querySelectorAll<HTMLAnchorElement>('a[href]').forEach(link => {
    link.target = '_blank';
    link.rel = 'noopener noreferrer nofollow';
  });
}

/* A provider's Markdown, drawn in the page's Markdown body; nothing at all is drawn as nothing. */
export function renderMarkdownInto(host: HTMLElement, source: unknown): void {
  host.classList.add('md-body');
  drawMarkdown(host, String(source || ''));
}
