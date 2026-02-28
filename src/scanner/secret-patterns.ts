/**
 * Secret and credential detection regex patterns.
 */

import { PatternDefinition } from './pii-patterns';

export const SECRET_PATTERNS: PatternDefinition[] = [
  // AWS Access Key
  {
    name: 'aws_access_key',
    pattern: /\bAKIA[0-9A-Z]{16}\b/g,
    category: 'secret',
    severity: 'critical',
    description: 'AWS Access Key ID',
  },
  // AWS Secret Key (with context check)
  {
    name: 'aws_secret_key',
    pattern: /\b[A-Za-z0-9/+=]{40}\b/g,
    category: 'secret',
    severity: 'critical',
    description: 'AWS Secret Access Key',
    contextPattern: /aws|amazon|secret[_\s-]?(?:access)?[_\s-]?key/i,
  },
  // GitHub PAT
  {
    name: 'github_pat',
    pattern: /\bghp_[A-Za-z0-9]{36}\b/g,
    category: 'secret',
    severity: 'critical',
    description: 'GitHub Personal Access Token',
  },
  // GitHub Fine-grained PAT
  {
    name: 'github_fine_grained',
    pattern: /\bgithub_pat_[A-Za-z0-9_]{82}\b/g,
    category: 'secret',
    severity: 'critical',
    description: 'GitHub Fine-grained Personal Access Token',
  },
  // GitHub OAuth Token
  {
    name: 'github_oauth',
    pattern: /\bgho_[A-Za-z0-9]{36}\b/g,
    category: 'secret',
    severity: 'critical',
    description: 'GitHub OAuth Token',
  },
  // GitHub App Token
  {
    name: 'github_app_token',
    pattern: /\b(?:ghu|ghs)_[A-Za-z0-9]{36}\b/g,
    category: 'secret',
    severity: 'critical',
    description: 'GitHub App Token',
  },
  // Google API Key
  {
    name: 'google_api_key',
    pattern: /\bAIza[0-9A-Za-z_-]{35}\b/g,
    category: 'secret',
    severity: 'critical',
    description: 'Google API Key',
  },
  // Google OAuth Client ID
  {
    name: 'google_oauth',
    pattern: /\b[0-9]+-[A-Za-z0-9_]{32}\.apps\.googleusercontent\.com\b/g,
    category: 'secret',
    severity: 'high',
    description: 'Google OAuth Client ID',
  },
  // Azure Subscription ID / GUID
  {
    name: 'azure_subscription',
    pattern: /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/g,
    category: 'secret',
    severity: 'medium',
    description: 'Azure Subscription / GUID',
    contextPattern: /azure|subscription|tenant|client[_\s-]?id/i,
  },
  // Azure Storage Key
  {
    name: 'azure_storage_key',
    pattern: /\b[A-Za-z0-9+/]{86}==\b/g,
    category: 'secret',
    severity: 'critical',
    description: 'Azure Storage Account Key',
  },
  // Stripe Secret Key
  {
    name: 'stripe_secret',
    pattern: /\bsk_(?:live|test)_[A-Za-z0-9]{24,}\b/g,
    category: 'secret',
    severity: 'critical',
    description: 'Stripe Secret Key',
  },
  // Stripe Publishable Key
  {
    name: 'stripe_publishable',
    pattern: /\bpk_(?:live|test)_[A-Za-z0-9]{24,}\b/g,
    category: 'secret',
    severity: 'medium',
    description: 'Stripe Publishable Key',
  },
  // JWT
  {
    name: 'jwt',
    pattern: /\beyJ[A-Za-z0-9\-_]+\.eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\b/g,
    category: 'secret',
    severity: 'high',
    description: 'JSON Web Token',
  },
  // Private Keys
  {
    name: 'private_key',
    pattern: /-----BEGIN\s+(?:RSA|EC|DSA|OPENSSH|PGP)?\s*PRIVATE\s+KEY-----/g,
    category: 'secret',
    severity: 'critical',
    description: 'Private Key',
  },
  // Generic password/secret assignment
  {
    name: 'password_field',
    pattern: /(?:password|passwd|pwd|secret|token|api[_-]?key|auth[_-]?token|access[_-]?token)\s*[:=]\s*["']?[^\s"']{8,}["']?/gi,
    category: 'secret',
    severity: 'high',
    description: 'Password or secret in assignment',
  },
  // Connection strings
  {
    name: 'connection_string',
    pattern: /(?:mongodb|postgres|mysql|redis|amqp|mssql):\/\/[^\s"']+/gi,
    category: 'secret',
    severity: 'critical',
    description: 'Database connection string',
  },
  // Slack Token
  {
    name: 'slack_token',
    pattern: /\bxox[baprs]-[A-Za-z0-9-]+\b/g,
    category: 'secret',
    severity: 'critical',
    description: 'Slack Token',
  },
  // Slack Webhook
  {
    name: 'slack_webhook',
    pattern: /\bhttps:\/\/hooks\.slack\.com\/services\/[A-Za-z0-9/]+\b/g,
    category: 'secret',
    severity: 'high',
    description: 'Slack Webhook URL',
  },
  // SendGrid Key
  {
    name: 'sendgrid_key',
    pattern: /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/g,
    category: 'secret',
    severity: 'critical',
    description: 'SendGrid API Key',
  },
  // Twilio SID
  {
    name: 'twilio_sid',
    pattern: /\bAC[0-9a-f]{32}\b/g,
    category: 'secret',
    severity: 'high',
    description: 'Twilio Account SID',
  },
  // OpenAI Key
  {
    name: 'openai_key',
    pattern: /\bsk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}\b/g,
    category: 'secret',
    severity: 'critical',
    description: 'OpenAI API Key',
  },
];
