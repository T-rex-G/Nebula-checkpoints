/*
 * The platform's own routes, which belong to no module: the probes, the
 * public files and the page, the webhook intake, the deployment's
 * configuration and capabilities, the account's API budget, the build's
 * identity and the bridge to the native control plane's connected assets. The page's libraries and fonts are part of its build (ADR-091);
 * the route that served copies of them, with its CDN fallback, is retired. Each is registered where the route policy records it
 * among the pipeline's steps, so the order lives in the server, not here.
 */
export { registerProbeRoutes, type ProbeRouteDeps } from './probes.ts';
export { registerPublicFileRoutes, registerShellFallback, registerWebShellRoutes, type PublicFileRouteDeps, type WebBuildFiles } from './public-files.ts';
export { registerWebhookIntakeRoute, type WebhookIntakeRouteDeps } from './webhook-intake.ts';
export { registerConfigRoutes, type ConfigRouteDeps, type UploadCeilings } from './config.ts';
export { registerProviderRateRoute, type ProviderRateRouteDeps } from './provider-rate.ts';
export { registerVersionRoute, type VersionRouteDeps } from './release.ts';
export { NATIVE_ASSET_WEBHOOK_PATH, nativeDeliveryBucket, registerNativeAssetRoutes, registerNativeAssetWebhook, type NativeAssetRouteDeps, type NativeAssetWebhookDeps } from './native-assets.ts';
