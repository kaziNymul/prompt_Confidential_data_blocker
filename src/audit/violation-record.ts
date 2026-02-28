/**
 * Violation data model for audit logging.
 */

export interface ViolationRecord {
  id: string;
  timestamp: string;
  action: 'blocked' | 'redacted' | 'warned';
  violationCount: number;
  violations: Array<{
    patternName: string;
    category: string;
    severity: string;
    description: string;
    maskedPreview: string;
    file?: string;
    line?: number;
  }>;
  source: string; // 'proxy' | 'chat' | 'inline' | 'terminal' | 'document'
  mode: string;
}

let recordCounter = 0;

/**
 * Create a new violation record.
 */
export function createViolationRecord(
  action: string,
  violations: Array<{
    patternName: string;
    category: string;
    severity: string;
    description: string;
    maskedPreview: string;
    file?: string;
    line?: number;
  }>,
  source: string,
  mode: string
): ViolationRecord {
  return {
    id: `vr-${Date.now()}-${++recordCounter}`,
    timestamp: new Date().toISOString(),
    action: action as ViolationRecord['action'],
    violationCount: violations.length,
    violations: violations.map(v => ({
      patternName: v.patternName,
      category: v.category,
      severity: v.severity,
      description: v.description,
      maskedPreview: v.maskedPreview,
      file: v.file,
      line: v.line,
    })),
    source,
    mode,
  };
}
