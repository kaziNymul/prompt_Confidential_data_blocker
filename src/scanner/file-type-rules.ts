/**
 * File-type awareness: identifies sensitive files that should never be sent to Copilot.
 */

import * as path from 'path';

export interface FileTypeRule {
  name: string;
  patterns: string[];
  description: string;
  severity: 'critical' | 'high';
}

export const SENSITIVE_FILE_RULES: FileTypeRule[] = [
  {
    name: 'env_file',
    patterns: ['.env', '.env.local', '.env.production', '.env.development', '.env.staging', '.env.test'],
    description: 'Environment variable files — typically contain secrets',
    severity: 'critical',
  },
  {
    name: 'private_key_file',
    patterns: ['.pem', '.key', '.p12', '.pfx'],
    description: 'Certificate/private key files',
    severity: 'critical',
  },
  {
    name: 'ssh_key_file',
    patterns: ['id_rsa', 'id_ed25519', 'id_ecdsa', 'id_dsa'],
    description: 'SSH private key files',
    severity: 'critical',
  },
  {
    name: 'package_auth',
    patterns: ['.npmrc', '.pypirc'],
    description: 'Package manager authentication files',
    severity: 'high',
  },
  {
    name: 'credential_file',
    patterns: ['credentials', 'secrets.json', 'vault.json'],
    description: 'Credential/secret storage files',
    severity: 'critical',
  },
  {
    name: 'terraform_vars',
    patterns: ['terraform.tfvars'],
    description: 'Terraform variable files — may contain infrastructure secrets',
    severity: 'high',
  },
];

/** Extension patterns to match with glob-like behavior */
const SENSITIVE_EXTENSIONS = new Set(['.pem', '.key', '.p12', '.pfx']);
const SENSITIVE_BASENAMES = new Set([
  'id_rsa', 'id_ed25519', 'id_ecdsa', 'id_dsa',
  '.npmrc', '.pypirc',
  'credentials', 'secrets.json', 'vault.json',
  'terraform.tfvars',
]);

/**
 * Check if a file path is considered a sensitive file type.
 */
export function isSensitiveFile(filePath: string): { sensitive: boolean; rule?: FileTypeRule } {
  const basename = path.basename(filePath);
  const ext = path.extname(filePath);

  // Check for .env files (any .env variant)
  if (basename === '.env' || basename.startsWith('.env.')) {
    return { sensitive: true, rule: SENSITIVE_FILE_RULES[0] };
  }

  // Check extensions
  if (SENSITIVE_EXTENSIONS.has(ext)) {
    const rule = SENSITIVE_FILE_RULES.find(r => r.patterns.some(p => ext === p));
    return { sensitive: true, rule };
  }

  // Check basenames
  if (SENSITIVE_BASENAMES.has(basename)) {
    const rule = SENSITIVE_FILE_RULES.find(r => r.patterns.some(p => basename === p || basename.endsWith(p)));
    return { sensitive: true, rule };
  }

  // Check for .auto.tfvars
  if (basename.endsWith('.auto.tfvars')) {
    return { sensitive: true, rule: SENSITIVE_FILE_RULES[5] };
  }

  // Check if basename starts with id_rsa or id_ed25519 (covers id_rsa.pub etc.)
  for (const sshKey of ['id_rsa', 'id_ed25519', 'id_ecdsa', 'id_dsa']) {
    if (basename.startsWith(sshKey)) {
      return { sensitive: true, rule: SENSITIVE_FILE_RULES[2] };
    }
  }

  return { sensitive: false };
}
