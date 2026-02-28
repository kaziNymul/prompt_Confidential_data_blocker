/**
 * Shannon entropy-based detection for unknown secret formats.
 */

/**
 * Calculate Shannon entropy of a string.
 * Higher values indicate more randomness (likely a secret).
 */
export function shannonEntropy(str: string): number {
  if (str.length === 0) {
    return 0;
  }

  const freq: Map<string, number> = new Map();
  for (const ch of str) {
    freq.set(ch, (freq.get(ch) || 0) + 1);
  }

  let entropy = 0;
  for (const count of freq.values()) {
    const p = count / str.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

/**
 * Detect high-entropy strings that may be secrets.
 * Strings with entropy > 4.5 and length > 20 are flagged.
 */
export function isHighEntropySecret(str: string): boolean {
  return str.length > 20 && shannonEntropy(str) > 4.5;
}

/**
 * Find all high-entropy substrings in text that look like secrets.
 * Looks for quoted strings and unbroken token-like strings.
 */
export function findHighEntropyStrings(text: string): Array<{ match: string; index: number; entropy: number }> {
  const results: Array<{ match: string; index: number; entropy: number }> = [];

  // Match quoted strings and long unbroken tokens
  const tokenPattern = /["']([^"'\s]{20,})["']|\b([A-Za-z0-9+/=_\-]{20,})\b/g;
  let match: RegExpExecArray | null;

  while ((match = tokenPattern.exec(text)) !== null) {
    const candidate = match[1] || match[2];
    if (!candidate) { continue; }

    const entropy = shannonEntropy(candidate);
    if (entropy > 4.5) {
      results.push({
        match: candidate,
        index: match.index,
        entropy,
      });
    }
  }

  return results;
}
