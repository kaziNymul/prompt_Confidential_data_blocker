/**
 * VS Code commands registration.
 */

import * as vscode from 'vscode';
import { ConfidentialDataScanner } from '../scanner/confidential-scanner';
import { DocumentScanner } from './document-scanner';
import { AuditLogger } from '../audit/audit-logger';

export interface CommandDependencies {
  scanner: ConfidentialDataScanner;
  documentScanner: DocumentScanner;
  auditLogger: AuditLogger;
  getStats: () => { blocked: number; redacted: number; warned: number; scans: number };
  toggleEnabled: () => void;
  showDashboard: () => void;
}

/**
 * Register all extension commands.
 */
export function registerCommands(
  context: vscode.ExtensionContext,
  deps: CommandDependencies
): void {
  // Toggle PII Guard
  const toggleCmd = vscode.commands.registerCommand('copilotPiiGuard.toggle', () => {
    deps.toggleEnabled();
  });

  // Show Dashboard
  const dashboardCmd = vscode.commands.registerCommand('copilotPiiGuard.showDashboard', () => {
    deps.showDashboard();
  });

  // Scan Current File
  const scanFileCmd = vscode.commands.registerCommand('copilotPiiGuard.scanCurrentFile', () => {
    const editor = vscode.window.activeTextEditor;
    if (!editor) {
      vscode.window.showWarningMessage('No active file to scan.');
      return;
    }

    const violations = deps.documentScanner.scanDocument(editor.document);
    if (violations.length === 0) {
      vscode.window.showInformationMessage('🛡️ No PII or secrets detected in this file.');
    } else {
      const summary = violations
        .slice(0, 5)
        .map(v => `• ${v.description}: ${v.maskedPreview}`)
        .join('\n');
      const extra = violations.length > 5 ? `\n...and ${violations.length - 5} more` : '';
      vscode.window.showWarningMessage(
        `⚠️ Found ${violations.length} violation(s):\n${summary}${extra}`,
        'View in Output'
      ).then(choice => {
        if (choice === 'View in Output') {
          const channel = vscode.window.createOutputChannel('Copilot PII Guard');
          channel.clear();
          channel.appendLine(`PII Scan Results for: ${editor.document.uri.fsPath}`);
          channel.appendLine(`Found ${violations.length} violation(s):\n`);
          for (const v of violations) {
            channel.appendLine(`  [${v.severity.toUpperCase()}] ${v.description}`);
            channel.appendLine(`    Pattern: ${v.patternName}`);
            channel.appendLine(`    Preview: ${v.maskedPreview}`);
            if (v.line) {
              channel.appendLine(`    Line: ${v.line}`);
            }
            channel.appendLine('');
          }
          channel.show();
        }
      });
    }
  });

  // Export Audit Log
  const exportCmd = vscode.commands.registerCommand('copilotPiiGuard.exportAuditLog', async () => {
    const format = await vscode.window.showQuickPick(['JSON', 'CSV'], {
      placeHolder: 'Export format',
    });

    if (!format) { return; }

    const uri = await vscode.window.showSaveDialog({
      defaultUri: vscode.Uri.file(`pii-guard-audit.${format.toLowerCase()}`),
      filters: format === 'JSON'
        ? { 'JSON Files': ['json'] }
        : { 'CSV Files': ['csv'] },
    });

    if (!uri) { return; }

    try {
      const data = format === 'JSON'
        ? deps.auditLogger.exportAsJson()
        : deps.auditLogger.exportAsCsv();
      await vscode.workspace.fs.writeFile(uri, Buffer.from(data, 'utf-8'));
      vscode.window.showInformationMessage(`Audit log exported to ${uri.fsPath}`);
    } catch (err: any) {
      vscode.window.showErrorMessage(`Failed to export audit log: ${err.message}`);
    }
  });

  // Clear Stats
  const clearCmd = vscode.commands.registerCommand('copilotPiiGuard.clearStats', async () => {
    const confirm = await vscode.window.showWarningMessage(
      'Clear all PII Guard statistics and audit log?',
      { modal: true },
      'Clear'
    );
    if (confirm === 'Clear') {
      deps.auditLogger.clear();
      vscode.window.showInformationMessage('PII Guard statistics cleared.');
    }
  });

  context.subscriptions.push(toggleCmd, dashboardCmd, scanFileCmd, exportCmd, clearCmd);
}
