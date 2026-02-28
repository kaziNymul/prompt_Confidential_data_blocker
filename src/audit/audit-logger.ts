/**
 * Local file-based audit logger for compliance and reporting.
 */

import * as fs from 'fs';
import * as path from 'path';
import { ViolationRecord, createViolationRecord } from './violation-record';
import { Violation } from '../scanner/confidential-scanner';

export interface AuditStats {
  blocked: number;
  redacted: number;
  warned: number;
  scans: number;
  todayBlocked: number;
  todayRedacted: number;
  todayWarned: number;
  todayScans: number;
  violationsByType: Record<string, number>;
  recentViolations: ViolationRecord[];
}

export class AuditLogger {
  private records: ViolationRecord[] = [];
  private logFilePath: string;
  private outputCallback: ((message: string) => void) | null = null;
  private stats = {
    blocked: 0,
    redacted: 0,
    warned: 0,
    scans: 0,
  };
  private todayKey: string = '';
  private todayStats = {
    blocked: 0,
    redacted: 0,
    warned: 0,
    scans: 0,
  };
  private violationsByType: Record<string, number> = {};
  private maxRecords = 10000;
  private enabled: boolean;

  constructor(storagePath: string, customPath?: string, enabled: boolean = true) {
    this.enabled = enabled;

    if (customPath && customPath.length > 0) {
      this.logFilePath = customPath;
    } else {
      // Default to extension storage
      const logDir = path.join(storagePath, 'audit');
      if (!fs.existsSync(logDir)) {
        fs.mkdirSync(logDir, { recursive: true });
      }
      this.logFilePath = path.join(logDir, 'pii-guard-audit.jsonl');
    }

    this.todayKey = new Date().toISOString().split('T')[0];
    this.loadExistingRecords();
  }

  /**
   * Set output channel callback for writing to VS Code output.
   */
  setOutputCallback(cb: (message: string) => void): void {
    this.outputCallback = cb;
  }

  /**
   * Log a violation event.
   */
  logViolation(violations: Violation[], action: string, source: string, mode: string): void {
    this.stats.scans++;
    this.checkDayRollover();
    this.todayStats.scans++;

    const record = createViolationRecord(action, violations, source, mode);
    this.records.push(record);

    // Update stats
    switch (action) {
      case 'blocked':
        this.stats.blocked++;
        this.todayStats.blocked++;
        break;
      case 'redacted':
        this.stats.redacted++;
        this.todayStats.redacted++;
        break;
      case 'warned':
        this.stats.warned++;
        this.todayStats.warned++;
        break;
    }

    // Count by type
    for (const v of violations) {
      this.violationsByType[v.patternName] = (this.violationsByType[v.patternName] || 0) + 1;
    }

    // Write to log file
    if (this.enabled) {
      this.appendToLogFile(record);
    }

    // Write to output channel
    if (this.outputCallback) {
      const timestamp = new Date().toISOString().replace('T', ' ').slice(0, 19);
      let msg = `[${timestamp}] SCAN: ${source}\n`;
      msg += `  → ${violations.length} violation(s) found:\n`;
      for (let i = 0; i < violations.length; i++) {
        msg += `    ${i + 1}. ${violations[i].description} (${violations[i].maskedPreview})`;
        if (violations[i].file) {
          msg += ` in ${violations[i].file}`;
          if (violations[i].line) {
            msg += `:${violations[i].line}`;
          }
        }
        msg += '\n';
      }
      msg += `  → Action: ${action.toUpperCase()}\n`;
      this.outputCallback(msg);
    }

    // Trim if too many records
    if (this.records.length > this.maxRecords) {
      this.records = this.records.slice(-this.maxRecords);
    }
  }

  /**
   * Get current stats.
   */
  getStats(): AuditStats {
    this.checkDayRollover();
    return {
      blocked: this.stats.blocked,
      redacted: this.stats.redacted,
      warned: this.stats.warned,
      scans: this.stats.scans,
      todayBlocked: this.todayStats.blocked,
      todayRedacted: this.todayStats.redacted,
      todayWarned: this.todayStats.warned,
      todayScans: this.todayStats.scans,
      violationsByType: { ...this.violationsByType },
      recentViolations: this.records.slice(-20).reverse(),
    };
  }

  /**
   * Export records as JSON.
   */
  exportAsJson(): string {
    return JSON.stringify(this.records, null, 2);
  }

  /**
   * Export records as CSV.
   */
  exportAsCsv(): string {
    const headers = ['id', 'timestamp', 'action', 'violationCount', 'source', 'mode', 'violations'];
    const rows = this.records.map(r => [
      r.id,
      r.timestamp,
      r.action,
      String(r.violationCount),
      r.source,
      r.mode,
      r.violations.map(v => `${v.patternName}:${v.maskedPreview}`).join('; '),
    ]);

    return [
      headers.join(','),
      ...rows.map(r => r.map(cell => `"${cell.replace(/"/g, '""')}"`).join(',')),
    ].join('\n');
  }

  /**
   * Clear all records and stats.
   */
  clear(): void {
    this.records = [];
    this.stats = { blocked: 0, redacted: 0, warned: 0, scans: 0 };
    this.todayStats = { blocked: 0, redacted: 0, warned: 0, scans: 0 };
    this.violationsByType = {};

    // Clear log file
    try {
      fs.writeFileSync(this.logFilePath, '', 'utf-8');
    } catch {
      // Ignore
    }
  }

  /**
   * Append a record to the JSONL log file.
   */
  private appendToLogFile(record: ViolationRecord): void {
    try {
      fs.appendFileSync(this.logFilePath, JSON.stringify(record) + '\n', 'utf-8');
    } catch {
      // Silently fail — audit logging shouldn't break the extension
    }
  }

  /**
   * Load existing records from the log file on startup.
   */
  private loadExistingRecords(): void {
    try {
      if (fs.existsSync(this.logFilePath)) {
        const content = fs.readFileSync(this.logFilePath, 'utf-8');
        const lines = content.trim().split('\n').filter(l => l.length > 0);
        for (const line of lines) {
          try {
            const record: ViolationRecord = JSON.parse(line);
            this.records.push(record);

            // Rebuild stats
            switch (record.action) {
              case 'blocked': this.stats.blocked++; break;
              case 'redacted': this.stats.redacted++; break;
              case 'warned': this.stats.warned++; break;
            }
            this.stats.scans++;

            // Rebuild type counts
            for (const v of record.violations) {
              this.violationsByType[v.patternName] = (this.violationsByType[v.patternName] || 0) + 1;
            }

            // Rebuild today stats
            if (record.timestamp.startsWith(this.todayKey)) {
              switch (record.action) {
                case 'blocked': this.todayStats.blocked++; break;
                case 'redacted': this.todayStats.redacted++; break;
                case 'warned': this.todayStats.warned++; break;
              }
              this.todayStats.scans++;
            }
          } catch {
            // Skip malformed lines
          }
        }
      }
    } catch {
      // If we can't load, start fresh
    }
  }

  /**
   * Check if we've crossed into a new day and reset today's stats.
   */
  private checkDayRollover(): void {
    const today = new Date().toISOString().split('T')[0];
    if (today !== this.todayKey) {
      this.todayKey = today;
      this.todayStats = { blocked: 0, redacted: 0, warned: 0, scans: 0 };
    }
  }
}
