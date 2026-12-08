/*
 * The colours the Neural map is drawn in, and the arithmetic on colours the
 * drawing does.
 *
 * The map is an instrument on the black plate, in either appearance, so it
 * has one palette: platinum on black, where light adds. Nothing of the
 * ground, the panels, the hub or a node's kind carries a hue. A hue on the
 * map is a meaning -- what is a threat, what is exposed, what safeguards --
 * said in the status colours of the design system, as the plate holds them.
 */

export interface HubTone {
  readonly halo: string;
  readonly orb: readonly [string, string, string];
  readonly glow: string;
  readonly rim: string;
  readonly rimOn: string;
  readonly arc: string;
  readonly arcOuter: string;
  readonly light: readonly [string, string];
  readonly deep: readonly [string, string];
  readonly label: string;
}

export interface Palette {
  readonly surface: string;
  readonly grid: string;
  readonly ring: string;
  readonly panel: string;
  readonly panelEdge: number;
  readonly text: string;
  readonly muted: string;
  readonly row: string;
  /* The field's colour as r,g,b, and its dots' and mesh's strengths. */
  readonly field: string;
  readonly fieldBase: number;
  readonly fieldDot: number;
  readonly fieldLine: number;
  readonly hub: HubTone;
  readonly spine: string;
}

/* What a hue means on the map: the solid status colours of styles/tokens.css, as the dark page and the plate hold them. */
export const TONE = Object.freeze({ critical: '#F87171', serious: '#F2B75B', good: '#34D399' });
/* The ink of a kind that is only itself: neither a threat, an exposure nor a safeguard. */
export const INK = '#D4D4D4';

export function hexAlpha(hex: string, alpha: number): string {
  /* Ink can arrive as rgb() -- the light palettes darken a group's colour --
   * and returning it unchanged painted a pager button solid in its own
   * chevron's colour, so the chevron vanished into a filled disc. */
  const rgb = /^rgba?\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)/i.exec(String(hex));
  if (rgb) return `rgba(${rgb[1]},${rgb[2]},${rgb[3]},${alpha})`;
  const h = String(hex).replace('#', '');
  if (!/^[0-9a-f]{3}([0-9a-f]{3})?$/i.test(h)) return hex;
  const v = parseInt(h.length === 3 ? h.split('').map(c => c + c).join('') : h, 16);
  return `rgba(${v >> 16},${(v >> 8) & 255},${v & 255},${alpha})`;
}

/* The map's palette: platinum on the black plate. The hub is a graphite sphere with the mark cut in silver. */
export const PALETTE = Object.freeze<Palette>({
  surface: '#000000', grid: 'rgba(255,255,255,.05)', ring: 'rgba(255,255,255,.15)',
  panel: 'rgba(14,14,14,.9)', panelEdge: .3, text: '#ededed', muted: '#a1a1a1', row: 'rgba(255,255,255,.04)',
  field: '237,237,237', fieldBase: .12, fieldDot: .85, fieldLine: .27,
  hub: {
    halo: 'rgba(237,237,237,.12)', orb: ['#4d4d4d', '#202020', '#0a0a0a'], glow: 'rgba(237,237,237,.18)',
    rim: 'rgba(237,237,237,.2)', rimOn: 'rgba(237,237,237,.55)', arc: 'rgba(237,237,237,.5)', arcOuter: '#d4d4d4',
    light: ['#fafafa', '#b3b3b3'], deep: ['#858585', '#333333'], label: 'rgba(237,237,237,.18)'
  },
  spine: '#d4d4d4'
});
