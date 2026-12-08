/*
 * Settings: the page's look, the editor, the connections, the data kept on
 * this device, privacy, and where to find help -- each a section of its own,
 * reached from a list beside it.
 *
 * The panel opens at once; the GitHub App's status is drawn into it when it
 * arrives, and only into the panel that asked for it. Every control changes
 * the page as it is moved -- the slider as it slides, the rest when they
 * settle -- and the look is applied once more as the panel closes.
 */
import type { ModalRequest } from '../../components/modal.ts';
import type { EditorSettings } from '../../platform/page-state.ts';
import { escapeHtml } from '../../platform/html.ts';
import { APPEARANCES, APPEARANCE_LABELS, EDITOR_FONTS, EDITOR_THEMES, FONT_SIZES, type AppearanceChoice } from '../shell/appearance.ts';
import type { GithubApp } from './github-app-controller.ts';
import { PRODUCT_NAME } from '../../../../../packages/contracts/src/product.ts';

/* What the panel shows, read from the page as it opens. */
export interface SettingsView {
  readonly settings: Readonly<EditorSettings>;
  /* The appearance chosen: the system's, light or dark. */
  readonly appearance: AppearanceChoice;
  /* Whether the repository in hand is kept for offline use, or null with none in hand. */
  readonly offline: boolean | null;
  /* The alpha's own privacy actions, when its gate is on. */
  readonly alphaActions: string;
  /* The build the server runs, when it said. */
  readonly release: string;
}

const SUPPORT_ICON = '<svg class="ico" width="15" height="15" viewBox="0 0 24 24"><path d="M21.5 3.6L2.9 10.8c-1 .4-1 1.4.1 1.7l4.6 1.5 1.8 5.5c.3.9 1 .9 1.5.3l2.5-2.4 4.7 3.5c.8.5 1.5.2 1.7-.8l3-15.1c.3-1.2-.5-1.8-1.3-1.4z"/></svg>';

/*
 * The sections of Settings, in the order the list shows them.
 *
 * Each is one concern with its own pane, reached on its own. A section that
 * has nothing to show for this reader -- a repository's offline switch with no
 * repository in hand, the alpha's privacy actions with its gate off -- answers
 * nothing and is left out of the list, so the list is only ever what can be
 * changed. What a workspace will bring (its members, its identity provider,
 * its plan) is the second group: sections are added to it as the server comes
 * to offer them, and until then the group has none and is not drawn.
 */
export const SETTINGS_GROUPS = Object.freeze([['you', 'You'], ['workspace', 'Workspace']] as const);
export type SettingsGroup = (typeof SETTINGS_GROUPS)[number][0];
export interface SettingsSection {
  readonly id: string;
  readonly label: string;
  readonly group: SettingsGroup;
  /* The section's mark, as the path data of a 24px outline. */
  readonly icon: string;
  /* The pane's rows, or nothing when the section does not apply. */
  readonly rows: (view: SettingsView) => string;
}
/* One row: what it is and what it does on the left, its control on the right. */
function row(label: string, hint: string, control: string, labelId = ''): string {
  return `<div class="settings-row"><div class="settings-row-text"><span class="settings-row-label"${labelId ? ` id="${labelId}"` : ''}>${label}</span>${hint ? `<span class="settings-row-hint">${hint}</span>` : ''}</div><div class="settings-row-control">${control}</div></div>`;
}
const toggle = (id: string, on: boolean, label: string): string => `<input type="checkbox" role="switch" class="settings-switch" id="${id}" aria-label="${label}" ${on ? 'checked' : ''}>`;

export const SETTINGS_SECTIONS: readonly SettingsSection[] = Object.freeze([
  {
    id: 'appearance', label: 'Appearance', group: 'you',
    icon: 'M12 3.5a8.5 8.5 0 1 0 0 17V3.5zM12 3.5a8.5 8.5 0 0 1 0 17',
    rows: view => {
      const choices = APPEARANCES.map(name => `<button type="button" class="seg-choice" role="radio" data-appearance-choice="${name}" aria-checked="${view.appearance === name}" tabindex="${view.appearance === name ? 0 : -1}">${APPEARANCE_LABELS[name]}</button>`).join('');
      return row('Theme', 'System follows this device, and changes with it.', `<div class="seg-choices" role="radiogroup" aria-labelledby="setAppearanceLabel">${choices}</div>`, 'setAppearanceLabel')
        + row('<label for="setMotion">Interface animations</label>', 'Transitions and moving artwork. Off holds everything still.', toggle('setMotion', view.settings.motion, 'Interface animations'));
    }
  },
  {
    id: 'editor', label: 'Editor', group: 'you',
    icon: 'M8.5 7.5 4 12l4.5 4.5M15.5 7.5 20 12l-4.5 4.5M13.4 5l-2.8 14',
    rows: view => {
      const s = view.settings;
      const themes = EDITOR_THEMES.map(([value, label]) => `<option value="${value}" ${value === s.editorTheme ? 'selected' : ''}>${label}</option>`).join('');
      const fonts = EDITOR_FONTS.map(font => `<option ${font === s.editorFont ? 'selected' : ''}>${font}</option>`).join('');
      return row('<label for="setEdTheme">Syntax theme</label>', 'The colours code is read in.', `<select id="setEdTheme">${themes}</select>`)
        + row('<label for="setEdFont">Font</label>', '', `<select id="setEdFont">${fonts}</select>`)
        + row(`<label for="setFs">Font size</label>`, '', `<span class="settings-range"><input type="range" min="${FONT_SIZES.min}" max="${FONT_SIZES.max}" value="${s.fontSize}" id="setFs"><output id="setFsVal" for="setFs">${s.fontSize}px</output></span>`)
        + row('<label for="setWrap">Wrap long lines</label>', 'A long line continues on the next instead of scrolling sideways.', toggle('setWrap', s.wrap, 'Wrap long lines in editor'));
    }
  },
  {
    id: 'connections', label: 'Connections', group: 'you',
    icon: 'M9.5 14.5 14.5 9.5M10.6 6.4l1-1a4.2 4.2 0 0 1 6 6l-1 1M13.4 17.6l-1 1a4.2 4.2 0 0 1-6-6l1-1',
    rows: () => `<div class="settings-block github-app-panel">
        <div class="settings-block-head"><span class="settings-row-label">GitHub App</span><span class="br-tag">optional</span></div>
        <p class="settings-row-hint">Short-lived installation credentials with repository-scoped access. Existing PAT and OAuth connections continue to work.</p>
        <div id="githubAppSettingsBody"><p class="hint" role="status">Loading connection details…</p></div>
      </div>`
  },
  {
    id: 'data', label: 'Data', group: 'you',
    icon: 'M4.5 6.5c0-1.7 3.4-3 7.5-3s7.5 1.3 7.5 3-3.4 3-7.5 3-7.5-1.3-7.5-3zM4.5 6.5v5.5c0 1.7 3.4 3 7.5 3s7.5-1.3 7.5-3V6.5M4.5 12v5.5c0 1.7 3.4 3 7.5 3s7.5-1.3 7.5-3V12',
    rows: view => (view.offline === null ? '' : row('<label for="setOfflineRepo">Offline access for this repository</label>', 'Opt-in only. Small text and JSON views are kept for 24 hours in a cache that belongs to this account and session; raw files, ZIPs, notifications and security data are always read from the network.', toggle('setOfflineRepo', view.offline, 'Enable offline access for this repository')))
      + row('Offline data', 'Removes the offline caches and the commits queued on this device.', '<button type="button" class="btn btn-ghost small" id="clearLocalBtn">Clear offline data</button>')
  },
  {
    id: 'privacy', label: 'Privacy', group: 'you',
    icon: 'M12 3.2l7.4 3.1v5.4c0 4.4-3.1 8-7.4 9.6-4.3-1.6-7.4-5.2-7.4-9.6V6.3z',
    rows: view => (view.alphaActions ? `<div class="settings-block">${view.alphaActions}</div>` : '')
  },
  {
    id: 'about', label: 'About', group: 'you',
    icon: 'M12 3.5a8.5 8.5 0 1 0 0 17 8.5 8.5 0 0 0 0-17zM12 11v5.5M12 7.8v.2',
    rows: view => row(PRODUCT_NAME, 'GitHub from your pocket.', view.release ? `<span class="settings-build mono" id="setBuild">Build ${escapeHtml(view.release)}</span>` : '')
      + row('Support and feedback', 'Questions, problems and ideas reach the people who build this.', `<a class="btn btn-ghost small" href="https://t.me/MonteCristo_X" target="_blank" rel="noopener noreferrer">${SUPPORT_ICON}Telegram</a>`)
  }
] satisfies SettingsSection[]);

/* The sections this reader has, and what each shows. */
export function settingsSections(view: SettingsView, sections: readonly SettingsSection[] = SETTINGS_SECTIONS): { readonly section: SettingsSection; readonly rows: string }[] {
  return sections.map(section => ({ section, rows: section.rows(view) })).filter(entry => entry.rows !== '');
}

/* The section shown as the panel opens: the one asked for, where the reader has it, and the first otherwise. */
export function sectionShown(ids: readonly string[], asked: string | null | undefined): string {
  return asked && ids.includes(asked) ? asked : ids[0] ?? '';
}

export function settingsBody(view: SettingsView, asked?: string | null, sections: readonly SettingsSection[] = SETTINGS_SECTIONS): string {
  const shown = settingsSections(view, sections);
  const current = sectionShown(shown.map(entry => entry.section.id), asked);
  /* A group is named only where there is more than one to tell apart. */
  const groups = SETTINGS_GROUPS.map(([group, name]) => ({ name, entries: shown.filter(entry => entry.section.group === group) })).filter(g => g.entries.length);
  const tab = ({ section }: { readonly section: SettingsSection }): string => `<button type="button" class="settings-tab" role="tab" id="setTab-${section.id}" data-settings-tab="${section.id}" aria-controls="setPane-${section.id}" aria-selected="${section.id === current}" tabindex="${section.id === current ? 0 : -1}"><svg class="settings-tab-ico" viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d="${section.icon}"/></svg><span>${section.label}</span></button>`;
  const nav = groups.map(g => `${groups.length > 1 ? `<p class="settings-nav-group">${g.name}</p>` : ''}${g.entries.map(tab).join('')}`).join('');
  const panes = shown.map(({ section, rows }) => `<section class="settings-pane" role="tabpanel" id="setPane-${section.id}" data-settings-pane="${section.id}" aria-labelledby="setTab-${section.id}"${section.id === current ? '' : ' hidden'}><h4 class="settings-pane-title">${section.label}</h4>${rows}</section>`).join('');
  return `<div class="settings"><div class="settings-nav" role="tablist" aria-label="Settings sections" aria-orientation="vertical">${nav}</div><div class="settings-panes">${panes}</div></div>`;
}

/* A control of the panel, as an input or change event hands it over. */
export interface SettingControl {
  readonly id: string;
  readonly value: string;
  checked: boolean;
}

/* The setting a control changes, and its new value; null for a control that is not a setting. */
export function settingChange(control: SettingControl): Partial<EditorSettings> | null {
  switch (control.id) {
    case 'setFs': return { fontSize: Number(control.value) };
    case 'setWrap': return { wrap: control.checked };
    case 'setMotion': return { motion: control.checked };
    case 'setEdTheme': return { editorTheme: control.value };
    case 'setEdFont': return { editorFont: control.value };
    default: return null;
  }
}

export interface SettingsPanelDeps {
  readonly modal: (request: ModalRequest) => Promise<unknown>;
  /* Asked as the panel opens: whether the dialog showing is still this one. */
  readonly modalOwner: () => () => boolean;
  readonly view: () => SettingsView;
  readonly mutateSettings: (change: (settings: EditorSettings) => void) => void;
  readonly apply: () => void;
  readonly element: (selector: string) => { textContent: string | null; addEventListener(type: string, listener: () => void): void } | null;
  readonly setOffline: (enabled: boolean) => Promise<void>;
  readonly purgeLocalData: (full: boolean) => Promise<void>;
  readonly toast: (message: string, kind?: string) => void;
  readonly githubApp: GithubApp;
  /* The sections' tabs and panes in the panel open now. */
  readonly sectionTabs: () => SectionTab[];
  readonly sectionPanes: () => SectionPane[];
}

/* A section's tab and its pane, as the page holds them. */
export interface SectionTab {
  readonly dataset: { settingsTab?: string };
  tabIndex: number;
  setAttribute(name: string, value: string): void;
  focus?(): void;
}
export interface SectionPane {
  readonly dataset: { settingsPane?: string };
  hidden: boolean;
}

export interface SettingsPanel {
  /* Opens on the section named, where the reader has it; on the one last shown otherwise. */
  open(section?: string): Promise<void>;
  /* A press inside the page: a section's tab shows its pane. */
  onClick(target: { closest(selector: string): unknown } | null): void;
  /* A key inside the page: the arrows, Home and End move along the sections. Answers whether it was taken. */
  onKey(target: { closest?(selector: string): unknown } | null, key: string): boolean;
  /* An input event inside the page: the slider changes the size as it moves. */
  onInput(target: SettingControl | null): void;
  /* A change event inside the page: the other controls once they settle. */
  onChange(target: SettingControl | null): Promise<void>;
}

export function createSettingsPanel(deps: SettingsPanelDeps): SettingsPanel {
  function change(control: SettingControl, shown?: () => void): void {
    const next = settingChange(control);
    if (!next) return;
    deps.mutateSettings(settings => { Object.assign(settings, next); });
    if (shown) shown();
    deps.apply();
  }

  /* The section last shown, kept while the page is open, so Settings reopens where the reader left it. */
  let last: string | null = null;

  function show(id: string, focus: boolean): void {
    const tabs = deps.sectionTabs();
    if (!tabs.some(tab => tab.dataset.settingsTab === id)) return;
    for (const tab of tabs) {
      const on = tab.dataset.settingsTab === id;
      tab.setAttribute('aria-selected', String(on));
      tab.tabIndex = on ? 0 : -1;
      if (on && focus && tab.focus) tab.focus();
    }
    for (const pane of deps.sectionPanes()) pane.hidden = pane.dataset.settingsPane !== id;
    last = id;
  }

  /* The tab a press or a key landed on, among the panel's own. */
  function tabAt(target: { closest?(selector: string): unknown } | null): SectionTab | null {
    const found = target && typeof target.closest === 'function' ? target.closest('[data-settings-tab]') : null;
    return found ? deps.sectionTabs().find(tab => tab === found) ?? null : null;
  }

  function onClick(target: { closest(selector: string): unknown } | null): void {
    const tab = tabAt(target);
    if (tab && tab.dataset.settingsTab) show(tab.dataset.settingsTab, false);
  }

  function onKey(target: { closest?(selector: string): unknown } | null, key: string): boolean {
    const tab = tabAt(target);
    if (!tab) return false;
    const tabs = deps.sectionTabs();
    const ids = tabs.map(item => item.dataset.settingsTab ?? '');
    const at = tabs.indexOf(tab);
    const to = key === 'ArrowDown' || key === 'ArrowRight' ? (at + 1) % ids.length
      : key === 'ArrowUp' || key === 'ArrowLeft' ? (at - 1 + ids.length) % ids.length
        : key === 'Home' ? 0 : key === 'End' ? ids.length - 1 : -1;
    const next = ids[to];
    if (to < 0 || !next) return false;
    show(next, true);
    return true;
  }

  async function open(section?: string): Promise<void> {
    const view = deps.view();
    const has = section !== undefined && settingsSections(view).some(entry => entry.section.id === section);
    const closed = deps.modal({ title: 'Settings', okText: 'Done', wide: true, cancel: false, autofocus: false, bodyHTML: settingsBody(view, has ? section : last) });
    const stillOpen = deps.modalOwner();
    const clear = deps.element('#clearLocalBtn');
    if (clear) {
      clear.addEventListener('click', () => {
        deps.purgeLocalData(true).then(() => deps.toast('Offline caches and queued commits cleared ✦', 'ok')).catch(() => {});
      });
    }
    /* The panel and its controls open at once: the App's status neither delays the entrance nor replaces a later dialog. */
    deps.githubApp.show(stillOpen).catch(() => {});
    await closed;
    deps.apply();
  }

  function onInput(target: SettingControl | null): void {
    if (!target || target.id !== 'setFs') return;
    change(target, () => {
      const shown = deps.element('#setFsVal');
      if (shown) shown.textContent = `${target.value}px`;
    });
  }

  async function onChange(target: SettingControl | null): Promise<void> {
    if (!target) return;
    if (target.id !== 'setOfflineRepo') {
      if (target.id !== 'setFs') change(target);
      return;
    }
    try {
      await deps.setOffline(target.checked);
      deps.toast(target.checked ? 'Offline access enabled for this repository ✦' : 'Offline repository cache removed ✦', 'ok');
    } catch (error) {
      target.checked = !target.checked;
      deps.toast(error instanceof Error ? error.message : String(error), 'err');
    }
  }

  return { open, onClick, onKey, onInput, onChange };
}
