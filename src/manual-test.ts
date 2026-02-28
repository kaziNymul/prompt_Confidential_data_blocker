/**
 * Quick manual test — run with: node dist/manual-test.js
 * Tests the scanner engine against fake confidential data.
 */

const { ConfidentialDataScanner } = require('./scanner/confidential-scanner');
const { redactPayload } = require('./scanner/redactor');

// Create scanner with all detection enabled (same as extension default)
const scanner = new ConfidentialDataScanner({
  piiPatterns: true,
  secretPatterns: true,
  gdprKeywords: true,
  entropyDetection: true,
  fileTypeRules: true,
  mode: 'block',
  excludePatterns: [],
  customPatterns: [],
});

console.log('='.repeat(70));
console.log('  🛡️  Copilot PII Guard — Scanner Engine Test');
console.log('='.repeat(70));

// ── Test cases ──
const testCases = [
  {
    name: '1. Social Security Number',
    input: 'Please help me process user with SSN 123-45-6789 in the database',
  },
  {
    name: '2. Credit Card (Visa)',
    input: 'The payment card is 4111111111111111 exp 12/26',
  },
  {
    name: '3. Email Address',
    input: 'Contact john.doe@company.com for the API key',
  },
  {
    name: '4. AWS Access Key',
    input: 'aws_access_key_id = AKIAIOSFODNN7EXAMPLE',
  },
  {
    name: '5. GitHub PAT',
    input: 'Use token ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef12 for auth',
  },
  {
    name: '6. Private Key',
    input: '-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA...',
  },
  {
    name: '7. Connection String',
    input: 'DATABASE_URL=postgres://admin:s3cr3t@db.company.com:5432/production',
  },
  {
    name: '8. Password in Code',
    input: 'const password = "MyS3cur3P@ssw0rd!"',
  },
  {
    name: '9. GDPR Article 9 — Health Data',
    input: 'Patient diagnosis shows stage 2 diabetes with prescription for insulin',
  },
  {
    name: '10. Multiple PII in one prompt',
    input: 'User John Doe, SSN 987-65-4321, email jane@corp.com, card 5500000000000004',
  },
  {
    name: '11. Clean code (should PASS)',
    input: 'function fibonacci(n) { return n <= 1 ? n : fibonacci(n-1) + fibonacci(n-2); }',
  },
  {
    name: '12. JWT Token',
    input: 'Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U',
  },
  {
    name: '13. Slack Token',
    input: 'SLACK_BOT_TOKEN=FAKE_SLACK_xoxb_TOKEN_HERE',
  },
  {
    name: '14. OpenAI API Key',
    input: 'openai_key = "sk-FAKE_OPENAI_KEY_FOR_PII_GUARD_TESTING_ONLY"',
  },
  {
    name: '15. Sensitive file path',
    input: '',
    filePath: '/app/config/.env.production',
  },
];

let passed = 0;
let failed = 0;

for (const tc of testCases) {
  console.log(`\n── ${tc.name} ──`);

  if (tc.filePath) {
    // Test file path scanning
    const fileResult = scanner.scanFilePath(tc.filePath);
    if (fileResult) {
      console.log(`  📁 Input path:  ${tc.filePath}`);
      console.log(`  🚫 BLOCKED:     ${fileResult.patternName} (${fileResult.severity})`);
      console.log(`  ✅ CORRECT — sensitive file detected`);
      passed++;
    } else {
      console.log(`  ❌ MISSED — should have been blocked`);
      failed++;
    }
    continue;
  }

  const violations = scanner.scanText(tc.input);

  if (tc.name.includes('should PASS')) {
    if (violations.length === 0) {
      console.log(`  📝 Input:       "${tc.input.slice(0, 60)}..."`);
      console.log(`  ✅ CORRECT — clean code passed through`);
      passed++;
    } else {
      console.log(`  ❌ FALSE POSITIVE — flagged clean code as: ${violations.map((v: any) => v.patternName).join(', ')}`);
      failed++;
    }
  } else {
    if (violations.length > 0) {
      console.log(`  📝 Input:       "${tc.input.slice(0, 70)}${tc.input.length > 70 ? '...' : ''}"`);
      console.log(`  🚫 Detected:    ${violations.map((v: any) => `${v.patternName} (${v.severity})`).join(', ')}`);
      console.log(`  📍 Matches:     ${violations.map((v: any) => `"${v.matchedText.slice(0, 30)}${v.matchedText.length > 30 ? '...' : ''}"`).join(', ')}`);
      console.log(`  ✅ CORRECT — PII/secret detected`);
      passed++;
    } else {
      console.log(`  📝 Input:       "${tc.input.slice(0, 70)}..."`);
      console.log(`  ❌ MISSED — should have been detected`);
      failed++;
    }
  }
}

// ── Redaction test ──
console.log(`\n${'='.repeat(70)}`);
console.log('  ✏️  Redaction Mode Test');
console.log('='.repeat(70));

const redactScanner = new ConfidentialDataScanner({
  piiPatterns: true,
  secretPatterns: true,
  gdprKeywords: false,
  entropyDetection: false,
  fileTypeRules: true,
  mode: 'redact',
  excludePatterns: [],
  customPatterns: [],
});

const sampleText = 'My SSN is 123-45-6789 and email is admin@company.com. Here is the key: AKIAIOSFODNN7EXAMPLE';
const violations = redactScanner.scanText(sampleText);

console.log(`\n  Original text:`);
console.log(`  "${sampleText}"`);
console.log(`\n  Detected ${violations.length} items: ${violations.map((v: any) => v.patternName).join(', ')}`);

const { redactText } = require('./scanner/redactor');
const redactedText = redactText(sampleText, violations);
console.log(`\n  Redacted text:`);
console.log(`  "${redactedText}"`);

// ── Summary ──
console.log(`\n${'='.repeat(70)}`);
console.log(`  📊 Results: ${passed} passed, ${failed} failed out of ${testCases.length} tests`);
console.log('='.repeat(70));

if (failed > 0) {
  process.exit(1);
}
