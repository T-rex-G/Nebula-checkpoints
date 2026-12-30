/* The theme, before the first paint. */
'use strict';

/*
 * This runs from <head>, so that the page is never painted in the wrong theme.
 *
 * The appearance is the reader's choice of light or dark, or the system's
 * own: with nothing chosen the theme is the device's, read here once and
 * followed afterwards by the workspace (account/WorkspaceShell.tsx). The
 * choice of motion is applied here too; without one the system's wish holds.
 *
 * A file rather than an inline block because script-src is 'self' with no
 * 'unsafe-inline' -- an inline script here would be refused and silently do
 * nothing, which is the worst of both.
 */
(function themeBoot() {
  var root = document.documentElement;
  var stored = null;
  try { stored = localStorage.getItem('nv_theme'); } catch (e) { stored = null; }
  var chosen = stored === 'dark' || stored === 'light' ? stored : 'system';
  var systemLight = false;
  try { systemLight = window.matchMedia('(prefers-color-scheme: light)').matches; } catch (e) { systemLight = false; }
  var theme = chosen === 'system' ? (systemLight ? 'light' : 'dark') : chosen;
  root.dataset.appearance = chosen;
  root.dataset.theme = theme;

  try {
    var settings = JSON.parse(localStorage.getItem('nv_settings'));
    if (settings && typeof settings.motion === 'boolean') {
      root.dataset.motion = settings.motion ? 'on' : 'off';
    }
  } catch (e) { /* Missing, malformed or blocked storage keeps the defaults. */ }

  var meta = document.querySelector('meta[name=theme-color]');
  if (meta) meta.content = theme === 'light' ? '#F3F3F3' : '#0A0A0A';
})();
