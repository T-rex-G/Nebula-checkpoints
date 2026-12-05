/*
 * Posture: what the workspace's own records say about it, read together. The
 * credential's reach and the recovery points behind the overview, the security
 * posture and the findings inbox drawn from Uranus's audits and Quasar's scans,
 * the pull-request board's items, the provider's branch rules beside the
 * server's own safeguards, and the standards every finding is filed under. The
 * rest of the server reaches this module through this file, or through
 * domain.ts for its decisions alone.
 */

export * from './domain.ts';
export { readBranchProtection } from './application/branch-protection.ts';
export type { BranchProtectionInput, RepositoryRead } from './application/branch-protection.ts';
export { createPostureReader } from './application/posture-reader.ts';
export type { PostureDependencies, WorkspacePosture } from './application/posture-reader.ts';
export { registerBranchProtectionRoutes, registerWorkspacePostureRoutes } from './http/posture-routes.ts';
export type { BranchProtectionDeps, PostureGuards, WorkspacePostureDeps } from './http/posture-routes.ts';
