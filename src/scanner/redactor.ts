/**
 * Redaction logic: replaces detected PII/secrets with safe placeholders.
 */

import { Violation } from './confidential-scanner';

const REDACTION_MAP: Record<string, string> = {
  ssn: '[REDACTED-SSN]',
  credit_card_visa: '[REDACTED-CREDIT-CARD]',
  credit_card_mc: '[REDACTED-CREDIT-CARD]',
  credit_card_amex: '[REDACTED-CREDIT-CARD]',
  credit_card_discover: '[REDACTED-CREDIT-CARD]',
  email: '[REDACTED-EMAIL]',
  phone_us: '[REDACTED-PHONE]',
  phone_intl: '[REDACTED-PHONE]',
  dob: '[REDACTED-DOB]',
  passport: '[REDACTED-PASSPORT]',
  drivers_license: '[REDACTED-DL]',
  ipv4: '[REDACTED-IP]',
  iban: '[REDACTED-IBAN]',
  aws_access_key: '[REDACTED-AWS-KEY]',
  aws_secret_key: '[REDACTED-AWS-SECRET]',
  github_pat: '[REDACTED-GITHUB-TOKEN]',
  github_fine_grained: '[REDACTED-GITHUB-TOKEN]',
  github_oauth: '[REDACTED-GITHUB-TOKEN]',
  github_app_token: '[REDACTED-GITHUB-TOKEN]',
  google_api_key: '[REDACTED-GOOGLE-KEY]',
  google_oauth: '[REDACTED-GOOGLE-OAUTH]',
  azure_subscription: '[REDACTED-AZURE-ID]',
  azure_storage_key: '[REDACTED-AZURE-KEY]',
  stripe_secret: '[REDACTED-STRIPE-KEY]',
  stripe_publishable: '[REDACTED-STRIPE-KEY]',
  jwt: '[REDACTED-JWT]',
  private_key: '[REDACTED-PRIVATE-KEY]',
  password_field: '[REDACTED-SECRET]',
  connection_string: '[REDACTED-CONNECTION-STRING]',
  slack_token: '[REDACTED-SLACK-TOKEN]',
  slack_webhook: '[REDACTED-SLACK-WEBHOOK]',
  sendgrid_key: '[REDACTED-SENDGRID-KEY]',
  twilio_sid: '[REDACTED-TWILIO-SID]',
  openai_key: '[REDACTED-OPENAI-KEY]',
  high_entropy: '[REDACTED-SECRET]',
  gdpr: '[REDACTED-GDPR-DATA]',
};

/**
 * Get the redaction placeholder for a pattern name.
 */
export function getRedactionPlaceholder(patternName: string): string {
  return REDACTION_MAP[patternName] || '[REDACTED]';
}

/**
 * Mask a matched string for safe logging (shows partial info only).
 * e.g., "123-45-6789" → "***-**-6789"
 */
export function maskForLogging(match: string, patternName: string): string {
  if (match.length <= 4) {
    return '****';
  }

  // For SSN-like patterns, mask most digits
  if (patternName === 'ssn') {
    return `***-**-${match.slice(-4)}`;
  }

  // For credit cards, show last 4
  if (patternName.startsWith('credit_card')) {
    return `****-****-****-${match.slice(-4)}`;
  }

  // For emails, mask local part
  if (patternName === 'email') {
    const [local, domain] = match.split('@');
    if (local && domain) {
      return `${local[0]}***@${domain}`;
    }
  }

  // For keys/tokens, show first 4 and last 4
  if (match.length > 8) {
    return `${match.slice(0, 4)}...${match.slice(-4)}`;
  }

  return `${match.slice(0, 2)}${'*'.repeat(match.length - 2)}`;
}

/**
 * Redact all violations from a text string.
 */
export function redactText(text: string, violations: Violation[]): string {
  // Sort violations by index in reverse order to avoid offset issues
  const sorted = [...violations]
    .filter(v => v.index !== undefined)
    .sort((a, b) => (b.index ?? 0) - (a.index ?? 0));

  let result = text;
  for (const violation of sorted) {
    if (violation.index !== undefined && violation.matchedText) {
      const placeholder = getRedactionPlaceholder(violation.patternName);
      const start = violation.index;
      const end = start + violation.matchedText.length;
      result = result.slice(0, start) + placeholder + result.slice(end);
    }
  }

  return result;
}

/**
 * Redact violations from a parsed JSON payload (Copilot request).
 */
export function redactPayload(payload: any, allViolations: Violation[]): any {
  const copy = JSON.parse(JSON.stringify(payload));

  // Redact in messages (Chat/Agent mode)
  if (copy.messages && Array.isArray(copy.messages)) {
    for (const msg of copy.messages) {
      if (msg.content && typeof msg.content === 'string') {
        const msgViolations = allViolations.filter(v => v.source === 'message');
        msg.content = redactTextSimple(msg.content, msgViolations);
      }
    }
  }

  // Redact in prompt (Inline completion)
  if (copy.prompt && typeof copy.prompt === 'string') {
    const promptViolations = allViolations.filter(v => v.source === 'prompt');
    copy.prompt = redactTextSimple(copy.prompt, promptViolations);
  }

  // Redact in documents
  if (copy.documents && Array.isArray(copy.documents)) {
    for (const doc of copy.documents) {
      if (doc.content && typeof doc.content === 'string') {
        const docViolations = allViolations.filter(v => v.source === 'document');
        doc.content = redactTextSimple(doc.content, docViolations);
      }
    }
  }

  return copy;
}

/**
 * Simple text redaction that replaces matched text with placeholders using string replacement.
 */
function redactTextSimple(text: string, violations: Violation[]): string {
  let result = text;
  for (const violation of violations) {
    if (violation.matchedText) {
      const placeholder = getRedactionPlaceholder(violation.patternName);
      result = result.replace(violation.matchedText, placeholder);
    }
  }
  return result;
}
