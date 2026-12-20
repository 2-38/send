export interface VerifyDeploymentOptions {
  repository?: string;
  githubApiBase?: string;
  trustManifestFile?: string;
  allowCustomAssetHosts?: boolean;
  allowUnverifiedLocal?: boolean;
}

export interface VerifyDeploymentResult {
  verified: boolean;
  skippedLocal?: boolean;
  origin: string;
  repository?: string;
  commit?: string;
  checkedFiles?: number;
  files?: Record<string, string>;
}

export function isLoopbackOrigin(origin: string): boolean;
export function verifyDeployment(
  origin: string,
  options?: VerifyDeploymentOptions,
): Promise<VerifyDeploymentResult>;
export function ensureDeploymentVerified(
  origin: string,
  options?: VerifyDeploymentOptions,
): Promise<VerifyDeploymentResult>;
