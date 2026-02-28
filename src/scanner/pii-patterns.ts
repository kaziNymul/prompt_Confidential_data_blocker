/**
 * PII detection regex patterns for personal identifiable information.
 */

export interface PatternDefinition {
  name: string;
  pattern: RegExp;
  category: 'pii' | 'secret' | 'gdpr';
  severity: 'critical' | 'high' | 'medium' | 'low';
  description: string;
  /** Optional context pattern that must appear nearby for low-specificity patterns */
  contextPattern?: RegExp;
}

export const PII_PATTERNS: PatternDefinition[] = [
  // US Social Security Number
  {
    name: 'ssn',
    pattern: /\b\d{3}-\d{2}-\d{4}\b/g,
    category: 'pii',
    severity: 'critical',
    description: 'US Social Security Number',
  },
  // Credit Card - Visa
  {
    name: 'credit_card_visa',
    pattern: /\b4[0-9]{12}(?:[0-9]{3})?\b/g,
    category: 'pii',
    severity: 'critical',
    description: 'Visa credit card number',
  },
  // Credit Card - Mastercard
  {
    name: 'credit_card_mc',
    pattern: /\b5[1-5][0-9]{14}\b/g,
    category: 'pii',
    severity: 'critical',
    description: 'Mastercard credit card number',
  },
  // Credit Card - Amex
  {
    name: 'credit_card_amex',
    pattern: /\b3[47][0-9]{13}\b/g,
    category: 'pii',
    severity: 'critical',
    description: 'American Express credit card number',
  },
  // Credit Card - Discover
  {
    name: 'credit_card_discover',
    pattern: /\b6(?:011|5[0-9]{2})[0-9]{12}\b/g,
    category: 'pii',
    severity: 'critical',
    description: 'Discover credit card number',
  },
  // Email addresses
  {
    name: 'email',
    pattern: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z]{2,}\b/gi,
    category: 'pii',
    severity: 'medium',
    description: 'Email address',
  },
  // US Phone numbers
  {
    name: 'phone_us',
    pattern: /\b(?:\+?1[-.\s]?)?\(?[0-9]{3}\)?[-.\s]?[0-9]{3}[-.\s]?[0-9]{4}\b/g,
    category: 'pii',
    severity: 'medium',
    description: 'US phone number',
  },
  // International phone numbers
  {
    name: 'phone_intl',
    pattern: /\b\+[1-9]\d{7,14}\b/g,
    category: 'pii',
    severity: 'medium',
    description: 'International phone number',
  },
  // Date of birth
  {
    name: 'dob',
    pattern: /\b(?:DOB|date\s*of\s*birth|born\s*on|birthday)\s*[:\-]?\s*\d{1,2}[\/\-]\d{1,2}[\/\-]\d{2,4}\b/gi,
    category: 'pii',
    severity: 'high',
    description: 'Date of birth',
  },
  // Passport numbers
  {
    name: 'passport',
    pattern: /\b[A-Z]{1,2}[0-9]{6,9}\b/g,
    category: 'pii',
    severity: 'high',
    description: 'Passport number',
    contextPattern: /passport/i,
  },
  // Driver's License
  {
    name: 'drivers_license',
    pattern: /\b[A-Z]\d{7,12}\b/g,
    category: 'pii',
    severity: 'high',
    description: "Driver's license number",
    contextPattern: /driver|license|DL/i,
  },
  // IPv4 Address
  {
    name: 'ipv4',
    pattern: /\b(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b/g,
    category: 'pii',
    severity: 'low',
    description: 'IPv4 address',
  },
  // IBAN
  {
    name: 'iban',
    pattern: /\b[A-Z]{2}\d{2}[A-Z0-9]{4,30}\b/g,
    category: 'pii',
    severity: 'high',
    description: 'IBAN bank account number',
    contextPattern: /iban|bank|account/i,
  },
];
