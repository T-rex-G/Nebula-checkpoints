/*
 * The file tree: a folder's entries read from the provider and drawn as rows,
 * a folder opened in place beneath its row and read once, a file opened in
 * the editor, and the editor's resting state told whether there is anything
 * to pick.
 *
 * A reading belongs to the repository and branch it was asked for, and a
 * root reading to the latest one: one that answers after another repository
 * or branch was opened, or after the tree was read again from the top, is
 * dropped rather than drawn over the tree now shown. An answer that is not a
 * list of entries is a failure, not an empty repository. A name is drawn as
 * text, never as markup. What the tree says rather than lists -- an empty
 * repository, a failure, no matches -- is a note, not a row to press.
 *
 * Code search draws the paths whose contents match in the tree's place, each
 * opening its file with the words to find. It takes the tree's place as a
 * root reading does, so whichever was asked last is drawn. The provider
 * searches the default branch alone, and on another branch the list says so.
 *
 * The tree is one by keyboard as well as by pointer: it is a tree to a screen
 * reader while it has rows, and a single tab stop -- the row last pressed or
 * moved to, the first until then. The arrows move between the rows shown,
 * open a folder and step into it, and close it or step out to its folder;
 * Home and End reach the ends, a letter the next row named with it, and
 * Enter or Space presses the row. A folder closed over the row that was the
 * tab stop becomes the tab stop, so Tab always finds the tree.
 *
 * The marks are drawn rather than typed, on the same 24 box as every other
 * icon: stroked, no fill. A folder's chevron points right and is turned by
 * CSS when its row opens, so open and closed are one mark in two positions.
 */
import { escapeHtml } from '../../platform/html.ts';
import { field } from '../../platform/values.ts';

export const TREE_ICON = Object.freeze({
  dir: '<svg class="ti-mark ti-mark-dir" viewBox="0 0 24 24" aria-hidden="true"><path d="M9 5l7 7-7 7"/></svg>',
  file: '<svg class="ti-mark" viewBox="0 0 24 24" aria-hidden="true"><path d="M13.5 3.5H7a1.5 1.5 0 0 0-1.5 1.5v14A1.5 1.5 0 0 0 7 20.5h10a1.5 1.5 0 0 0 1.5-1.5V8.5z"/><path d="M13.5 3.5V8.5h5"/></svg>',
  hit: '<svg class="ti-mark" viewBox="0 0 24 24" aria-hidden="true"><circle cx="10.5" cy="10.5" r="6"/><path d="M15 15l5 5"/></svg>'
});

/* A key pressed on a row. */
export interface TreeKey {
  readonly key: string;
  readonly ctrlKey?: boolean;
  readonly metaKey?: boolean;
  readonly altKey?: boolean;
  preventDefault?(): void;
}

/* The parts of an element the tree uses. */
export interface TreeNode {
  id: string;
  className: string;
  innerHTML: string;
  textContent: string | null;
  hidden: boolean;
  tabIndex: number;
  readonly style: { animationDelay: string; display: string };
  readonly classList: { toggle(name: string, on?: boolean): unknown; add(name: string): void; remove(name: string): void };
  querySelector(selector: string): TreeNode | null;
  addEventListener(type: string, listener: (event: TreeKey) => unknown): void;
  setAttribute(name: string, value: string): void;
  removeAttribute(name: string): void;
  appendChild(node: unknown): unknown;
  after(node: unknown): void;
  focus(): void;
  click(): void;
}
export interface TreeDocument {
  createElement(tag: string): TreeNode;
  createDocumentFragment(): { appendChild(node: unknown): unknown };
}

/* One entry of a folder, as the server lists it. */
export interface TreeEntry {
  readonly name?: unknown;
  readonly path?: unknown;
  readonly type?: unknown;
  readonly size?: unknown;
  readonly sha?: unknown;
}

export interface FileTreeDeps {
  readonly doc: TreeDocument;
  readonly $: (selector: string) => TreeNode | null;
  /* Every row of every tree on the page, so one row is marked active. */
  readonly rows: () => Iterable<TreeNode>;
  /* The tree's rows a reader can see, in the order they are drawn: none inside a folder closed. */
  readonly shownRows: () => readonly TreeNode[];
  readonly api: (path: string) => Promise<unknown>;
  /* The open repository: a record whose identity is the repository, its branch changed in place. */
  readonly work: () => unknown;
  readonly visiting: () => boolean;
  readonly size: (bytes: unknown) => string;
  /* The long-press and right-click menu, attached before the row's own press. */
  readonly attachMenu: (row: TreeNode, entry: TreeEntry) => void;
  readonly openFile: (path: unknown) => unknown;
  /* The words a file opened from a search is to find. */
  readonly find: (words: string) => void;
  readonly closeDrawer: () => void;
}

export interface FileTree {
  /* A folder read into a host; the root replaces the tree, a folder beneath a row adds to it. */
  load(dirPath: string, host: TreeNode, isRoot: boolean): Promise<void>;
  /* The tree's place held while it is read: no rows, so not a tree. */
  wait(host: TreeNode): void;
  /* The editor's resting state: something to pick, an empty repository, or somebody else's. */
  markEmpty(bare: boolean): void;
  /* The paths whose contents match the words, in the tree's place; no words reads the tree again. */
  search(words: string, host: TreeNode): Promise<void>;
}

export const UNREADABLE = 'The repository\u2019s files could not be read.';
export const SEARCH_UNREADABLE = 'The search could not be read.';
export const TREE_LABEL = 'Repository files';
export const SEARCH_LABEL = 'Code search matches';
const note = (html: string): string => `<div class="tree-item tree-note">${html}</div>`;

interface Folder {
  isOpen(): boolean;
  set(open: boolean): Promise<void>;
}

export function createFileTree(deps: FileTreeDeps): FileTree {
  let generation = 0;
  let groups = 0;
  /* The row Tab comes to, and the file row chosen. */
  let stop: TreeNode | null = null;
  let chosen: TreeNode | null = null;
  const folders = new WeakMap<TreeNode, Folder>();
  /* A row's folder row, a group's folder row, and a row's depth. */
  const parents = new WeakMap<TreeNode, TreeNode>();
  const owners = new WeakMap<TreeNode, TreeNode>();
  const levels = new WeakMap<TreeNode, number>();

  function markEmpty(bare: boolean): void {
    const pick = deps.$('.editor-empty-pick');
    const empty = deps.$('.editor-empty-bare');
    const visiting = deps.$('.editor-empty-visitor');
    if (!pick || !empty) return;
    pick.hidden = bare;
    /* Somebody else's repository is not the reader's to fill: it is told what there is, not what to add. */
    empty.hidden = !bare || deps.visiting();
    if (visiting) visiting.hidden = !bare || !deps.visiting();
  }

  /* A tree to a screen reader while it holds rows; a note or a placeholder alone is not one. */
  function asTree(host: TreeNode, label: string | null): void {
    if (label) {
      host.setAttribute('role', 'tree');
      host.setAttribute('aria-label', label);
    } else {
      host.removeAttribute('role');
      host.removeAttribute('aria-label');
    }
  }

  function wait(host: TreeNode): void {
    asTree(host, null);
    host.innerHTML = '<div class="skeleton" style="height:160px"></div>';
  }

  function tabStop(row: TreeNode | null): void {
    if (stop) stop.tabIndex = -1;
    stop = row;
    if (row) row.tabIndex = 0;
  }

  /* A row focused is the tab stop (see treeItem). */
  function moveTo(row: TreeNode | undefined): void {
    if (row) row.focus();
  }

  function rowName(row: TreeNode): string {
    const name = row.querySelector('.ti-name');
    return String((name && name.textContent) || '').toLowerCase();
  }

  function press(row: TreeNode, event: TreeKey): void {
    if (event.ctrlKey || event.metaKey || event.altKey) return;
    const shown = deps.shownRows();
    const at = shown.indexOf(row);
    const folder = folders.get(row);
    switch (event.key) {
      case 'ArrowDown': moveTo(shown[at + 1]); break;
      case 'ArrowUp': moveTo(shown[at - 1]); break;
      case 'Home': moveTo(shown[0]); break;
      case 'End': moveTo(shown[shown.length - 1]); break;
      case 'ArrowRight':
        if (folder && !folder.isOpen()) void folder.set(true);
        else if (folder) {
          const next = at >= 0 ? shown[at + 1] : undefined;
          if (next && parents.get(next) === row) moveTo(next);
        }
        break;
      case 'ArrowLeft':
        if (folder && folder.isOpen()) void folder.set(false);
        else moveTo(parents.get(row));
        break;
      case 'Enter':
      case ' ':
        row.click();
        break;
      default: {
        if (event.key.length !== 1) return;
        /* The next row shown whose name begins with the letter, from the one after this round to this one. */
        const letter = event.key.toLowerCase();
        const order = [...shown.slice(at + 1), ...shown.slice(0, at + 1)];
        const next = order.find(other => rowName(other).startsWith(letter));
        if (!next) return;
        moveTo(next);
      }
    }
    event.preventDefault?.();
  }

  function treeItem(node: TreeNode, level: number, index: number, count: number, parent: TreeNode | null): void {
    node.setAttribute('role', 'treeitem');
    node.setAttribute('aria-level', String(level));
    node.setAttribute('aria-setsize', String(count));
    node.setAttribute('aria-posinset', String(index + 1));
    node.tabIndex = -1;
    levels.set(node, level);
    if (parent) parents.set(node, parent);
    node.addEventListener('keydown', event => { press(node, event); });
    /* However a row is reached -- a press, the arrows, a menu giving focus back -- Tab comes back to it. */
    node.addEventListener('focus', () => { tabStop(node); });
  }

  function row(entry: TreeEntry, index: number, count: number, parent: TreeNode | null): TreeNode {
    const node = deps.doc.createElement('div');
    const folder = entry.type === 'dir';
    node.className = 'tree-item' + (folder ? ' dir' : '');
    node.style.animationDelay = Math.min(index * 20, 240) + 'ms';
    node.innerHTML = `<span class="ti-icon">${folder ? TREE_ICON.dir : TREE_ICON.file}</span><span class="ti-name"></span>
        ${entry.type === 'file' ? `<span class="tree-size">${deps.size(entry.size)}</span>` : ''}`;
    const name = node.querySelector('.ti-name');
    if (name) name.textContent = entry.name == null ? '' : String(entry.name);
    deps.attachMenu(node, entry);
    treeItem(node, parent ? (levels.get(parent) || 1) + 1 : 1, index, count, parent);
    if (folder) {
      let open = false;
      let sub: TreeNode | null = null;
      node.setAttribute('aria-expanded', 'false');
      const set = async (on: boolean): Promise<void> => {
        open = on;
        node.classList.toggle('open', open);
        node.setAttribute('aria-expanded', String(open));
        if (open && !sub) {
          sub = deps.doc.createElement('div');
          sub.className = 'tree-indent';
          sub.id = `tree-group-${++groups}`;
          sub.setAttribute('role', 'group');
          node.setAttribute('aria-owns', sub.id);
          owners.set(sub, node);
          node.after(sub);
          await load(String(entry.path), sub, false);
        } else if (sub) {
          sub.style.display = open ? '' : 'none';
          /* Closed over the tab stop, the folder takes its place, so Tab still finds the tree. */
          if (!open && stop && !deps.shownRows().includes(stop)) tabStop(node);
        }
      };
      folders.set(node, { isOpen: () => open, set });
      node.addEventListener('click', () => {
        tabStop(node);
        return set(!open);
      });
    } else {
      node.setAttribute('aria-selected', 'false');
      node.addEventListener('click', () => {
        for (const other of deps.rows()) other.classList.remove('active');
        node.classList.add('active');
        if (chosen) chosen.setAttribute('aria-selected', 'false');
        chosen = node;
        node.setAttribute('aria-selected', 'true');
        tabStop(node);
        deps.openFile(entry.path);
        deps.closeDrawer();
      });
    }
    return node;
  }

  async function load(dirPath: string, host: TreeNode, isRoot: boolean): Promise<void> {
    const work = deps.work();
    const branch = field(work, 'branch');
    const mine = isRoot ? ++generation : generation;
    const current = (): boolean => mine === generation && deps.work() === work && field(work, 'branch') === branch;
    if (isRoot) wait(host);
    try {
      const answer = await deps.api(`/api/repo/${String(field(work, 'owner'))}/${String(field(work, 'repo'))}/tree?ref=${encodeURIComponent(String(branch))}&path=${encodeURIComponent(dirPath)}`);
      if (!current()) return;
      if (!Array.isArray(answer)) throw new Error(UNREADABLE);
      const entries = answer as TreeEntry[];
      const parent = isRoot ? null : owners.get(host) || null;
      const frag = deps.doc.createDocumentFragment();
      const drawn = entries.map((entry, index) => row(entry, index, entries.length, parent));
      for (const node of drawn) frag.appendChild(node);
      if (isRoot) host.innerHTML = '';
      host.appendChild(frag);
      if (isRoot && !entries.length) host.innerHTML = note('Empty repository');
      if (isRoot) {
        asTree(host, entries.length ? TREE_LABEL : null);
        tabStop(drawn[0] || null);
      }
      /*
       * The editor's resting state follows the tree: "Pick a file" is true with
       * files, and an instruction that cannot be carried out without them.
       */
      if (isRoot) markEmpty(!entries.length);
    } catch (error) {
      if (isRoot && current()) host.innerHTML = note(`\u26a0 ${escapeHtml(field(error, 'message'))}`);
    }
  }

  async function search(words: string, host: TreeNode): Promise<void> {
    const query = words.trim();
    if (!query) return load('', host, true);
    const work = deps.work();
    const branch = field(work, 'branch');
    const mine = ++generation;
    const current = (): boolean => mine === generation && deps.work() === work && field(work, 'branch') === branch;
    asTree(host, null);
    host.innerHTML = '<div class="skeleton" style="height:120px"></div>';
    try {
      const answer = await deps.api(`/api/repo/${String(field(work, 'owner'))}/${String(field(work, 'repo'))}/search?q=${encodeURIComponent(query)}`);
      if (!current()) return;
      if (!Array.isArray(answer)) throw new Error(SEARCH_UNREADABLE);
      const paths = answer.map(hit => field(hit, 'path')).filter((path): path is string => typeof path === 'string' && Boolean(path));
      if (!paths.length) { host.innerHTML = note('No matches \u2014 use Refresh to restore the tree'); return; }
      const searched = field(work, 'default_branch');
      const elsewhere = typeof searched === 'string' && searched && searched !== branch ? searched : '';
      host.innerHTML = elsewhere ? note(`Matches on ${escapeHtml(elsewhere)}, the branch the provider searches`) : '';
      const drawn = paths.map((path, index) => {
        const node = deps.doc.createElement('div');
        node.className = 'tree-item';
        node.style.animationDelay = Math.min(index * 20, 240) + 'ms';
        node.innerHTML = `<span class="ti-icon">${TREE_ICON.hit}</span><span class="ti-name"></span>`;
        const name = node.querySelector('.ti-name');
        if (name) name.textContent = path;
        treeItem(node, 1, index, paths.length, null);
        node.addEventListener('click', () => {
          tabStop(node);
          deps.find(query);
          deps.openFile(path);
          deps.closeDrawer();
        });
        host.appendChild(node);
        return node;
      });
      /* The note is drawn, not a row: the tree's name carries it to a screen reader. */
      asTree(host, elsewhere ? `${SEARCH_LABEL} on ${elsewhere}` : SEARCH_LABEL);
      tabStop(drawn[0] || null);
    } catch (error) {
      if (current()) host.innerHTML = note(`\u26a0 ${escapeHtml(field(error, 'message'))}`);
    }
  }

  return { load, wait, markEmpty, search };
}
