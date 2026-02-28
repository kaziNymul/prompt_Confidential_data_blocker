/**
 * Integration tests for the proxy request interceptor.
 */

import * as assert from 'assert';
import { ConfidentialDataScanner } from '../../scanner/confidential-scanner';
import { interceptRequest, extractTextFromPayload } from '../../proxy/request-interceptor';
import { isCopilotEndpoint } from '../../proxy/copilot-endpoints';

suite('Copilot Endpoint Detection', () => {
  test('recognizes api.github.com copilot path', () => {
    assert.ok(isCopilotEndpoint('https://api.github.com/copilot_internal/v2/completions'));
  });

  test('recognizes copilot-proxy.githubusercontent.com', () => {
    assert.ok(isCopilotEndpoint('https://copilot-proxy.githubusercontent.com/v1/completions'));
  });

  test('recognizes api.githubcopilot.com', () => {
    assert.ok(isCopilotEndpoint('https://api.githubcopilot.com/chat/completions'));
  });

  test('recognizes telemetry endpoint', () => {
    assert.ok(isCopilotEndpoint('https://default.exp-tas.com/vscode/ab'));
  });

  test('does not flag non-Copilot URLs', () => {
    assert.ok(!isCopilotEndpoint('https://api.github.com/repos/owner/repo'));
    assert.ok(!isCopilotEndpoint('https://www.google.com'));
    assert.ok(!isCopilotEndpoint('https://npmjs.org/package/foo'));
  });
});

suite('Payload Text Extraction', () => {
  test('extracts from chat messages', () => {
    const payload = {
      messages: [
        { role: 'user', content: 'Help me with this code' },
        { role: 'system', content: 'You are a helpful assistant' },
      ],
    };
    const texts = extractTextFromPayload(payload);
    assert.strictEqual(texts.length, 2);
    assert.ok(texts.some(t => t.text === 'Help me with this code'));
  });

  test('extracts from prompt field', () => {
    const payload = {
      prompt: 'function fibonacci(n) {',
    };
    const texts = extractTextFromPayload(payload);
    assert.strictEqual(texts.length, 1);
    assert.strictEqual(texts[0].source, 'prompt');
  });

  test('extracts from documents array', () => {
    const payload = {
      documents: [
        { uri: 'file:///app.ts', content: 'const x = 1;' },
        { uri: 'file:///utils.ts', content: 'export function add() {}' },
      ],
    };
    const texts = extractTextFromPayload(payload);
    assert.strictEqual(texts.length, 2);
  });

  test('extracts from context files in messages', () => {
    const payload = {
      messages: [
        {
          role: 'user',
          content: 'Fix this',
          context: {
            files: [{ path: 'app.ts', content: 'let secret = "abc123";' }],
          },
        },
      ],
    };
    const texts = extractTextFromPayload(payload);
    assert.ok(texts.length >= 2); // message content + file content
  });

  test('handles empty payload', () => {
    const texts = extractTextFromPayload({});
    assert.strictEqual(texts.length, 0);
  });
});

suite('Request Interception', () => {
  let scanner: ConfidentialDataScanner;

  setup(() => {
    scanner = new ConfidentialDataScanner({
      piiPatterns: true,
      secretPatterns: true,
      gdprKeywords: false,
      entropyDetection: false,
      mode: 'block',
    });
  });

  test('blocks request with SSN in chat message', () => {
    const payload = {
      messages: [{ role: 'user', content: 'My SSN is 123-45-6789' }],
    };
    const result = interceptRequest(
      'https://api.githubcopilot.com/chat/completions',
      Buffer.from(JSON.stringify(payload)),
      scanner
    );
    assert.strictEqual(result.action, 'block');
    assert.ok(result.violations && result.violations.length > 0);
  });

  test('blocks request with AWS key in prompt', () => {
    const payload = {
      prompt: 'const key = "AKIAIOSFODNN7EXAMPLE";',
    };
    const result = interceptRequest(
      'https://copilot-proxy.githubusercontent.com/v1/completions',
      Buffer.from(JSON.stringify(payload)),
      scanner
    );
    assert.strictEqual(result.action, 'block');
  });

  test('passes through clean request', () => {
    const payload = {
      messages: [{ role: 'user', content: 'Write a fibonacci function' }],
    };
    const result = interceptRequest(
      'https://api.githubcopilot.com/chat/completions',
      Buffer.from(JSON.stringify(payload)),
      scanner
    );
    assert.strictEqual(result.action, 'passthrough');
    assert.ok(!result.violations || result.violations.length === 0);
  });

  test('passes through non-Copilot URL', () => {
    const payload = {
      messages: [{ role: 'user', content: 'SSN: 123-45-6789' }],
    };
    const result = interceptRequest(
      'https://api.github.com/repos/owner/repo',
      Buffer.from(JSON.stringify(payload)),
      scanner
    );
    assert.strictEqual(result.action, 'passthrough');
  });

  test('redact mode modifies payload', () => {
    const redactScanner = new ConfidentialDataScanner({
      piiPatterns: true,
      secretPatterns: false,
      gdprKeywords: false,
      entropyDetection: false,
      mode: 'redact',
    });

    const payload = {
      messages: [{ role: 'user', content: 'My SSN is 123-45-6789' }],
    };
    const result = interceptRequest(
      'https://api.githubcopilot.com/chat/completions',
      Buffer.from(JSON.stringify(payload)),
      redactScanner
    );
    assert.strictEqual(result.action, 'forward');
    assert.ok(result.body);
    assert.ok(!result.body!.includes('123-45-6789'));
    assert.ok(result.body!.includes('REDACTED'));
  });

  test('warn mode passes through with violations', () => {
    const warnScanner = new ConfidentialDataScanner({
      piiPatterns: true,
      secretPatterns: false,
      gdprKeywords: false,
      entropyDetection: false,
      mode: 'warn',
    });

    const payload = {
      messages: [{ role: 'user', content: 'My SSN is 123-45-6789' }],
    };
    const result = interceptRequest(
      'https://api.githubcopilot.com/chat/completions',
      Buffer.from(JSON.stringify(payload)),
      warnScanner
    );
    assert.strictEqual(result.action, 'passthrough');
    assert.ok(result.violations && result.violations.length > 0);
  });

  test('handles non-JSON body gracefully', () => {
    const result = interceptRequest(
      'https://api.githubcopilot.com/chat/completions',
      Buffer.from('not json'),
      scanner
    );
    assert.strictEqual(result.action, 'passthrough');
  });
});
