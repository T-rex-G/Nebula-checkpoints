/*
 * The command palette's own commands: every destination in the workbench and
 * the actions a reader can name, each with the capability that gates it.
 *
 * Every destination is here. Governance had no entry at all while every other
 * destination had one, so the one surface that is also hardest to see in the
 * tab strip was the one a reader could not jump to by name either. A command
 * names its capability wherever it is offered: one gated here and ungated
 * elsewhere is an action with no gate (the floating action's and the phone's
 * sheet name theirs in the page, test/capability-ui-contract.test.js).
 */

import type { PaletteItem } from './command-palette.ts';

export type CommandKind = 'view' | 'action' | 'danger';

export interface PaletteCommand extends PaletteItem {
  readonly kind: CommandKind;
}

/* What the commands do, each in the page's own words. */
export interface PaletteActions {
  /* A control of the page pressed, as the reader would press it. */
  readonly press: (selector: string) => void;
  readonly switchTab: (tab: string) => void;
  readonly openStagePanel: () => void;
  readonly downloadZip: () => void;
  readonly openSettings: () => void;
  readonly openSafeguards: () => void;
  readonly snapshotFlow: () => void;
  readonly securityScanFlow: () => void;
  readonly exportActivityFlow: () => void;
  readonly toggleTheme: () => void;
  readonly openBranchManager: () => void;
  readonly toggleStar: () => void;
  readonly openTimeMachine: () => void;
  readonly deleteRepoFlow: () => void;
}

export function paletteCommands(act: PaletteActions): readonly PaletteCommand[] {
  const command = (label: string, kind: CommandKind, feature: string | undefined, run: () => void): PaletteCommand =>
    Object.freeze(feature === undefined ? { label, kind, run } : { label, kind, feature, run });
  return Object.freeze([
    command('New file', 'action', 'file.write', () => act.press('#newFileBtn')),
    command('New branch', 'action', 'branches.write', () => act.press('#newBranchBtn')),
    command('Push files (upload)', 'view', 'native-push', () => act.switchTab('upload')),
    command('Pull requests', 'view', 'pulls.read', () => act.switchTab('pulls')),
    command('Issues', 'view', 'issues.read', () => act.switchTab('issues')),
    command('Releases', 'view', 'releases.read', () => act.switchTab('releases')),
    command('Compare branches', 'view', 'recovery', () => act.switchTab('compare')),
    command('Commits', 'view', 'repository.read', () => act.switchTab('commits')),
    command('Staged changes', 'view', 'file.batch', () => act.openStagePanel()),
    command('Download repo as zip', 'action', 'repository.read', () => act.downloadZip()),
    command('Settings', 'action', undefined, () => act.openSettings()),
    command('Safeguards (read-only, protection, recovery)', 'action', 'recovery', () => act.openSafeguards()),
    command('Emergency recovery snapshot', 'action', 'recovery', () => act.snapshotFlow()),
    command('Security scan \u2014 vulnerable dependencies', 'action', 'dependency-audit', () => act.securityScanFlow()),
    command('Export recent activity', 'action', 'repository.read', () => act.exportActivityFlow()),
    command('Toggle theme', 'action', undefined, () => act.toggleTheme()),
    command('Actions (CI)', 'view', 'workflows.read', () => act.switchTab('actions')),
    command('Neural', 'view', 'access-surface', () => act.switchTab('neural')),
    command('Governance', 'view', 'governance', () => act.switchTab('governance')),
    command('Exposure', 'view', 'exposure.scan', () => act.switchTab('exposure')),
    command('Audit \u2014 code and site scanner', 'view', 'site-check', () => act.switchTab('audit')),
    command('Manage branches', 'action', 'branches.write', () => act.openBranchManager()),
    command('Star / unstar this repo', 'action', 'stars.write', () => act.toggleStar()),
    command('Open the Time Machine', 'action', 'recovery', () => act.openTimeMachine()),
    command('Delete this repository\u2026', 'danger', 'repository.delete', () => act.deleteRepoFlow()),
    command('Back to repositories', 'view', undefined, () => act.press('#backBtn'))
  ]);
}
