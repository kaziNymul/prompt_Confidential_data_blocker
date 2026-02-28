/**
 * Main confidential data scanner. Combines PII, secret, GDPR, and entropy detection.
 */

import { PII_PATTERNS, PatternDefinition } from './pii-patterns';
import { SECRET_PATTERNS } from './secret-patterns';
import { GDPR_CATEGORIES, GdprCategory } from './gdpr-keywords';
import { findHighEntropyStrings } from './entropy-detector';
import { isSensitiveFile } from './file-type-rules';
import { maskForLogging } from './redactor';

export interface Violation {
  patternName: string;
  category: 'pii' | 'secret' | 'gdpr' | 'entropy' | 'file';
  severity: 'critical' | 'high' | 'medium' | 'low';
  description: string;
  matchedText: string;
  maskedPreview: string;
  index?: number;
  line?: number;
  source?: string; // 'prompt' | 'message' | 'document' | 'file' | 'terminal'
  file?: string;
}

export interface ScannerOptions {
  piiPatterns: boolean;
  secretPatterns: boolean;
  gdprKeywords: boolean;
  entropyDetection: boolean;
  fileTypeRules: boolean;
  mode: 'block' | 'redact' | 'warn';
  excludePatterns: string[];
  customPatterns: Array<{ name: string; pattern: string; severity: string }>;
}

export class ConfidentialDataScanner {
  private patterns: PatternDefinition[] = [];
  private gdprCategories: GdprCategory[] = [];
  private options: ScannerOptions;

  constructor(options: Partial<ScannerOptions> = {}) {
    this.options = {
      piiPatterns: true,
      secretPatterns: true,
      gdprKeywords: true,
      entropyDetection: true,
      fileTypeRules: true,
      mode: 'block',
      excludePatterns: [],
      customPatterns: [],
      ...options,
    };

    this.loadPatterns();
  }

  /**
   * Update scanner options dynamically.
   */
  updateOptions(options: Partial<ScannerOptions>): void {
    this.options = { ...this.options, ...options };
    this.loadPatterns();
  }

  /**
   * Load patterns based on current options.
   */
  private loadPatterns(): void {
    this.patterns = [];
    this.gdprCategories = [];

    if (this.options.piiPatterns) {
      this.patterns.push(...PII_PATTERNS);
    }
    if (this.options.secretPatterns) {
      this.patterns.push(...SECRET_PATTERNS);
    }
    if (this.options.gdprKeywords) {
      this.gdprCategories = [...GDPR_CATEGORIES];
    }

    // Add custom patterns
    for (const custom of this.options.customPatterns) {
      try {
        this.patterns.push({
          name: custom.name,
          pattern: new RegExp(custom.pattern, 'g'),
          category: 'secret',
          severity: (custom.severity as PatternDefinition['severity']) || 'high',
          description: `Custom pattern: ${custom.name}`,
        });
      } catch {
        // Invalid regex — skip
      }
    }

    // Filter out excluded patterns
    if (this.options.excludePatterns.length > 0) {
      const excluded = new Set(this.options.excludePatterns);
      this.patterns = this.patterns.filter(p => !excluded.has(p.name));
      this.gdprCategories = this.gdprCategories.filter(c => !excluded.has(c.name));
    }
  }

  /**
   * Scan a single text string for violations.
   */
  scanText(text: string, source?: string): Violation[] {
    if (!text || text.length === 0) {
      return [];
    }

    const violations: Violation[] = [];

    // Regex-based pattern matching
    for (const patternDef of this.patterns) {
      // Reset lastIndex for global regexes
      const regex = new RegExp(patternDef.pattern.source, patternDef.pattern.flags);

      let match: RegExpExecArray | null;
      while ((match = regex.exec(text)) !== null) {
        // If pattern has a context requirement, check if context matches nearby text
        if (patternDef.contextPattern) {
          const contextWindow = text.slice(
            Math.max(0, match.index - 200),
            Math.min(text.length, match.index + match[0].length + 200)
          );
          if (!patternDef.contextPattern.test(contextWindow)) {
            continue;
          }
        }

        violations.push({
          patternName: patternDef.name,
          category: patternDef.category,
          severity: patternDef.severity,
          description: patternDef.description,
          matchedText: match[0],
          maskedPreview: maskForLogging(match[0], patternDef.name),
          index: match.index,
          line: this.getLineNumber(text, match.index),
          source,
        });
      }
    }

    // GDPR keyword detection
    if (this.options.gdprKeywords) {
      for (const category of this.gdprCategories) {
        for (const keyword of category.keywords) {
          const keywordRegex = new RegExp(`\\b${this.escapeRegex(keyword)}\\b`, 'gi');
          let match: RegExpExecArray | null;
          while ((match = keywordRegex.exec(text)) !== null) {
            violations.push({
              patternName: `gdpr_${category.name}`,
              category: 'gdpr',
              severity: category.severity,
              description: category.description,
              matchedText: match[0],
              maskedPreview: `[${category.name}:${keyword}]`,
              index: match.index,
              line: this.getLineNumber(text, match.index),
              source,
            });
          }
        }
      }
    }

    // High-entropy string detection
    if (this.options.entropyDetection) {
      const entropyHits = findHighEntropyStrings(text);
      for (const hit of entropyHits) {
        // Avoid duplicating already-detected patterns
        const alreadyDetected = violations.some(
          v => v.index !== undefined &&
               Math.abs((v.index ?? 0) - hit.index) < 5
        );
        if (!alreadyDetected) {
          violations.push({
            patternName: 'high_entropy',
            category: 'entropy',
            severity: 'medium',
            description: `High entropy string (${hit.entropy.toFixed(2)} bits)`,
            matchedText: hit.match,
            maskedPreview: maskForLogging(hit.match, 'high_entropy'),
            index: hit.index,
            line: this.getLineNumber(text, hit.index),
            source,
          });
        }
      }
    }

    return violations;
  }

  /**
   * Scan multiple text strings at once.
   */
  scanAll(texts: string[], source?: string): Violation[] {
    const violations: Violation[] = [];
    for (const text of texts) {
      violations.push(...this.scanText(text, source));
    }
    return violations;
  }

  /**
   * Check if a file path points to a sensitive file type.
   */
  scanFilePath(filePath: string): Violation | null {
    if (!this.options.fileTypeRules) {
      return null;
    }

    const result = isSensitiveFile(filePath);
    if (result.sensitive && result.rule) {
      return {
        patternName: `file_${result.rule.name}`,
        category: 'file',
        severity: result.rule.severity,
        description: result.rule.description,
        matchedText: filePath,
        maskedPreview: filePath,
        source: 'file',
        file: filePath,
      };
    }

    return null;
  }

  /**
   * Get line number from character index.
   */
  private getLineNumber(text: string, index: number): number {
    let line = 1;
    for (let i = 0; i < index && i < text.length; i++) {
      if (text[i] === '\n') { line++; }
    }
    return line;
  }

  /**
   * Escape special regex characters in a string.
   */
  private escapeRegex(str: string): string {
    return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  }

  /**
   * Get the current mode.
   */
  get mode(): 'block' | 'redact' | 'warn' {
    return this.options.mode;
  }
}
