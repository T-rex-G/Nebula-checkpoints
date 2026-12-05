/*
 * The comments on a pull request or an issue, drawn in order: who wrote
 * each, their picture where the provider has one, when, and what they wrote
 * as Markdown the page makes safe. A name, a picture's address and a time
 * are set as text or a quoted attribute, never as markup. The document is
 * handed in, so the same code runs on the page and under a test.
 */

import { escapeAttribute, escapeHtml } from '../platform/html.ts';
import { field, items } from '../platform/values.ts';

export interface CommentDrawing {
  /* Markdown drawn into an element, made safe by the page. */
  readonly markdown: (el: HTMLElement, text: unknown) => void;
  readonly ago: (date: unknown) => string;
}

/* The comments, each appended to `host` in turn; anything that is not a list draws none. */
export function drawComments(doc: { createElement(tag: string): HTMLElement }, host: HTMLElement, comments: unknown, drawing: CommentDrawing): void {
  for (const comment of items(comments)) {
    const el = doc.createElement('div');
    el.className = 'comment';
    const avatar = field(comment, 'avatar');
    el.innerHTML = `<div class="comment-head">${avatar ? `<img src="${escapeAttribute(avatar)}" alt="">` : ''}<span>${escapeHtml(field(comment, 'user') || '')}</span><span>${escapeHtml(drawing.ago(field(comment, 'created_at')))}</span></div>
        <div class="comment-body"></div>`;
    drawing.markdown(el.querySelector('.comment-body') as HTMLElement, field(comment, 'body') || '');
    host.appendChild(el);
  }
}
