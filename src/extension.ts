/**
 * Copilot PII Guard — Extension Entry Point
 *
 * Activates on VS Code startup and scans all Copilot prompts for PII.
 * ZERO-CONFIG: install → activate → protect. No user action required.
 */

import * as vscode from 'vscode';
import { ConfidentialDataScanner } from './scanner/confidential-scanner';
import { AuditLogger } from './audit/audit-logger';
import { SplunkForwarder } from './audit/splunk-forwarder';
import { StatusBarManager } from './vscode/status-bar';
import { NotificationManager } from './vscode/notifications';
import { DocumentScanner } from './vscode/document-scanner';
import { CodeDecorationManager } from './vscode/code-decorations';
import { DashboardWebviewProvider } from './vscode/dashboard-webview';
import { registerChatParticipantGuard } from './vscode/chat-participant';
import { registerInlineCompletionGuard } from './vscode/inline-completion-guard';
import { registerTerminalMonitor } from './vscode/terminal-monitor';
import { registerCommands } from './vscode/commands';
import { WorkspaceScanner } from './vscode/workspace-scanner';
import { CopilotIgnoreManager } from './vscode/copilotignore-manager';
import { PiiBannerManager } from './vscode/pii-banner';
import { Violation } from './scanner/confidential-scanner';
import { createViolationRecord } from './audit/violation-record';

let outputChannel: vscode.OutputChannel;

export async function activate(context: vscode.ExtensionContext) {
  // ── Create output channel ──
  outputChannel = vscode.window.createOutputChannel('Copilot PII Guard');
  context.subscriptions.push(outputChannel);

  const log = (msg: string) => {
    outputChannel.appendLine(`[${new Date().toISOString().replace('T', ' ').slice(0, 19)}] ${msg}`);
  };

  log('Copilot PII Guard activating...');

  // ── STEP 1: Read configuration ──
  const config = vscode.workspace.getConfiguration('copilotPiiGuard');
  const isEnabled = config.get<boolean>('enabled', true);

  if (!isEnabled) {
    log('Extension is disabled via settings.');
    const statusBar = new StatusBarManager();
    statusBar.setEnabled(false);
    context.subscriptions.push(statusBar.getDisposable());
    return;
  }

  // ── STEP 2: Initialize scanner with ALL patterns enabled by default ──
  const scanner = new ConfidentialDataScanner({
    piiPatterns: true,
    secretPatterns: true,
    gdprKeywords: config.get<boolean>('gdprDetection', true),
    entropyDetection: config.get<boolean>('entropyDetection', true),
    fileTypeRules: true,
    mode: config.get<'block' | 'redact' | 'warn'>('mode', 'block'),
    excludePatterns: config.get<string[]>('excludePatterns', []),
    customPatterns: config.get<Array<{ name: string; pattern: string; severity: string }>>('customPatterns', []),
  });

  // ── STEP 3: Initialize audit logger ──
  const storagePath = context.globalStorageUri.fsPath;
  const auditLogger = new AuditLogger(
    storagePath,
    config.get<string>('auditLog.path', ''),
    config.get<boolean>('auditLog.enabled', true)
  );
  auditLogger.setOutputCallback((msg) => outputChannel.appendLine(msg));

  // ── STEP 4: Initialize Splunk forwarder ──
  const splunkForwarder = new SplunkForwarder({
    enabled: config.get<boolean>('splunk.enabled', false),
    url: config.get<string>('splunk.url', ''),
    token: config.get<string>('splunk.token', ''),
  });

  // ── STEP 5: Initialize UI components ──
  const statusBar = new StatusBarManager();
  context.subscriptions.push(statusBar.getDisposable());

  const notificationManager = new NotificationManager();
  const documentScanner = new DocumentScanner(scanner);
  const codeDecorations = new CodeDecorationManager(documentScanner);
  const piiBanner = new PiiBannerManager(documentScanner);

  // ── STEP 6: Central violation handler ──
  const handleViolation = (violations: Violation[], action: string, source: string) => {
    // Log
    auditLogger.logViolation(violations, action, source, scanner.mode);

    // Update status bar
    switch (action) {
      case 'blocked':
        statusBar.addBlocked(violations.length);
        notificationManager.notifyBlocked(violations);
        break;
      case 'redacted':
        statusBar.addRedacted(violations.length);
        notificationManager.notifyRedacted(violations);
        break;
      case 'warned':
        statusBar.addWarned(violations.length);
        notificationManager.notifyWarned(violations);
        break;
    }

    // Forward to Splunk
    const record = createViolationRecord(action, violations, source, scanner.mode);
    splunkForwarder.forward(record).catch(() => {/* ignore */});
  };

  // ── STEP 7: Register Chat Participant guard ──
  registerChatParticipantGuard(scanner, context, (violations, action) => {
    handleViolation(violations, action, 'chat');
  });

  // ── STEP 8: Register Inline Completion guard ──
  registerInlineCompletionGuard(scanner, context, (violations, action) => {
    handleViolation(violations, action, 'inline');
  });

  // ── STEP 9: Register Document Scanner ──
  documentScanner.setViolationCallback((uri, violations) => {
    // Document scanner is informational — just update decorations
    codeDecorations.refresh();
  });
  documentScanner.register(context);

  // ── STEP 10: Register Terminal Monitor ──
  registerTerminalMonitor(scanner, context, (violations, terminalName) => {
    handleViolation(violations, scanner.mode === 'block' ? 'blocked' : 'warned', 'terminal');
  });

  // ── STEP 11: Register Code Decorations + PII Banner ──
  codeDecorations.register(context);
  piiBanner.register(context);

  // ── STEP 12: Workspace-wide PII scan + .copilotignore auto-management ──
  // This is the KEY layer that prevents @workspace / @copilot from reading
  // files containing PII. GitHub Copilot officially respects .copilotignore.
  const workspaceScanner = new WorkspaceScanner(scanner);
  const copilotIgnoreManager = new CopilotIgnoreManager(log);

  // When the workspace scanner finds/loses PII files, update .copilotignore
  workspaceScanner.onDidUpdate(async (fileViolations) => {
    await copilotIgnoreManager.update(fileViolations);
    codeDecorations.refresh();
    piiBanner.refresh();
  });

  // Start watching file changes
  workspaceScanner.startWatching();
  workspaceScanner.register(context);
  copilotIgnoreManager.register(context);

  // Run initial workspace scan in background (non-blocking)
  setTimeout(async () => {
    log('Starting workspace-wide PII scan...');
    await workspaceScanner.scanWorkspace(log);
    const piiFiles = workspaceScanner.getFilesWithPII();
    if (piiFiles.length > 0) {
      log(`Found ${piiFiles.length} file(s) with PII — .copilotignore updated.`);

      // Show modal warning dialog listing all PII files
      await PiiBannerManager.showRepoWarning(piiFiles, outputChannel);

      // Refresh banner for any currently open editor
      piiBanner.refresh();
    } else {
      log('Workspace scan complete — no PII detected.');
    }
  }, 2000); // Delay 2s to let VS Code finish loading

  // ── STEP 13: Register Dashboard Webview ──
  const dashboardProvider = new DashboardWebviewProvider(context.extensionUri, auditLogger);
  context.subscriptions.push(
    vscode.window.registerWebviewViewProvider(DashboardWebviewProvider.viewType, dashboardProvider)
  );

  // ── STEP 14: Register Commands ──
  let guardEnabled = true;

  registerCommands(context, {
    scanner,
    documentScanner,
    auditLogger,
    getStats: () => {
      const stats = auditLogger.getStats();
      return {
        blocked: stats.blocked,
        redacted: stats.redacted,
        warned: stats.warned,
        scans: stats.scans,
      };
    },
    toggleEnabled: () => {
      guardEnabled = !guardEnabled;
      statusBar.setEnabled(guardEnabled);
      if (guardEnabled) {
        vscode.window.showInformationMessage('🛡️ Copilot PII Guard: Protection ENABLED');
      } else {
        vscode.window.showWarningMessage('⚠️ Copilot PII Guard: Protection DISABLED');
      }
    },
    showDashboard: () => {
      // Focus the PII Guard sidebar
      vscode.commands.executeCommand('copilotPiiGuard.dashboard.focus');
    },
  });

  // ── STEP 15: Listen for configuration changes ──
  context.subscriptions.push(
    vscode.workspace.onDidChangeConfiguration((e) => {
      if (e.affectsConfiguration('copilotPiiGuard')) {
        const newConfig = vscode.workspace.getConfiguration('copilotPiiGuard');
        scanner.updateOptions({
          gdprKeywords: newConfig.get<boolean>('gdprDetection', true),
          entropyDetection: newConfig.get<boolean>('entropyDetection', true),
          mode: newConfig.get<'block' | 'redact' | 'warn'>('mode', 'block'),
          excludePatterns: newConfig.get<string[]>('excludePatterns', []),
          customPatterns: newConfig.get<Array<{ name: string; pattern: string; severity: string }>>('customPatterns', []),
        });
        notificationManager.loadConfig();
        splunkForwarder.updateConfig({
          enabled: newConfig.get<boolean>('splunk.enabled', false),
          url: newConfig.get<string>('splunk.url', ''),
          token: newConfig.get<string>('splunk.token', ''),
        });
        log('Configuration updated.');
      }
    })
  );

  // ── STEP 16: First-run notification (shown ONCE, never again) ──
  if (!context.globalState.get('welcomed')) {
    await context.globalState.update('welcomed', true);
    vscode.window.showInformationMessage(
      '🛡️ Copilot PII Guard is active. All prompts are being scanned for confidential data.',
      'OK'
    );
  }

  log('Copilot PII Guard fully activated — all guards are live.');
}

export async function deactivate() {
  // Cleanup handled by context.subscriptions
}
