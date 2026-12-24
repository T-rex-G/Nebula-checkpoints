/*
 * Which halves of the connected assets a deployment serves: its repositories, which need a GitHub App, and its domains
 * and sites, which need no provider. NV_NATIVE_ASSETS_SERVES names them in one of three spellings, read alike by the
 * host, the server and the control plane (nv-control-plane's Serves). Both are served where assets are connected and
 * nothing is named. A missing App never turns repositories off by itself: that would drop half the product over a typing
 * mistake, so only this setting does.
 */
export const ASSET_HALVES_CONTRACT_VERSION = 1;

export interface AssetHalves {
  readonly repositories: boolean;
  readonly sites: boolean;
}

const NEITHER: AssetHalves = Object.freeze({ repositories: false, sites: false });
const BOTH_HALVES ='repositories,sites';
const NAMED: ReadonlyMap<string, AssetHalves> = new Map<string, AssetHalves>([
  [BOTH_HALVES, { repositories: true, sites: true }],
  ['repositories', { repositories: true, sites: false }],
  ['sites', { repositories: false, sites: true }]
]);

/* The halves `named` means where assets are `connected`; any other word, or one where they are not, is refused. */
export function assetHalves(connected: boolean, named: string | undefined): AssetHalves {
  if (!connected && named === undefined) return NEITHER;
  if (!connected) throw new Error('NV_NATIVE_ASSETS_SERVES names what connected assets serve, and none are connected');
  const halves = NAMED.get(named ?? BOTH_HALVES);
  if (!halves) throw new Error('NV_NATIVE_ASSETS_SERVES must be sites, repositories or repositories,sites');
  return halves;
}
