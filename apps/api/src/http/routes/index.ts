/*
 * The platform's own routes, which belong to no module: the probes, the
 * public files and the earlier application's addresses, the build's identity
 * and the bridge to the native control plane's connected assets. Each is
 * registered where the route policy records it among the pipeline's steps, so
 * the order lives in the server, not here.
 */
export { registerProbeRoutes, type ProbeRouteDeps } from './probes.ts';
export { registerPublicFileRoutes, registerShellFallback, registerWebShellRoutes, type PublicFileRouteDeps } from './public-files.ts';
export { registerVersionRoute, type VersionRouteDeps } from './release.ts';
export { NATIVE_ASSET_WEBHOOK_PATH, nativeDeliveryBucket, registerNativeAssetRoutes, registerNativeAssetWebhook, type NativeAssetRouteDeps, type NativeAssetWebhookDeps } from './native-assets.ts';
