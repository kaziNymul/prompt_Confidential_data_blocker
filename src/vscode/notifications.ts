/**
 * Notification manager: shows block/redact/warn notifications.
 */

import * as vscode from 'vscode';
import { Violation } from '../scanner/confidential-scanner';

export class NotificationManager {
  private showBlocked: boolean = true;
  private showRedacted: boolean = true;

  constructor() {
    this.loadConfig();
  }

  /**
   * Reload notification settings.
   */
  loadConfig(): void {
    const config = vscode.workspace.getConfiguration('copilotPiiGuard');
    this.showBlocked = config.get<boolean>('notifications.showBlocked', true);
    this.showRedacted = config.get<boolean>('notifications.showRedacted', true);
  }

  /**
   * Show a block notification.
   */
  notifyBlocked(violations: Violation[]): void {
    if (!this.showBlocked) { return; }

    const primary = violations[0];
    const count = violations.length;
    const message = count === 1
      ? `⛔ PII Guard: Blocked ${primary.description} (${primary.maskedPreview})`
      : `⛔ PII Guard: Blocked ${count} confidential items (${primary.description} and ${count - 1} more)`;

    vscode.window.showErrorMessage(message, 'View Details', 'Configure', 'Dismiss')
      .then(choice => {
        if (choice === 'View Details') {
          vscode.commands.executeCommand('copilotPiiGuard.showDashboard');
        } else if (choice === 'Configure') {
          vscode.commands.executeCommand('workbench.action.openSettings', 'copilotPiiGuard');
        }
      });
  }

  /**
   * Show a redaction notification.
   */
  notifyRedacted(violations: Violation[]): void {
    if (!this.showRedacted) { return; }

    const count = violations.length;
    const types = [...new Set(violations.map(v => v.description))];
    const typeStr = types.slice(0, 3).join(', ');
    const message = `⚠️ PII Guard: Redacted ${count} item(s) from Copilot context (${typeStr})`;

    vscode.window.showWarningMessage(message, 'View Log', 'Dismiss')
      .then(choice => {
        if (choice === 'View Log') {
          vscode.commands.executeCommand('copilotPiiGuard.showDashboard');
        }
      });
  }

  /**
   * Show a warning notification (warn mode).
   */
  notifyWarned(violations: Violation[]): void {
    const count = violations.length;
    const primary = violations[0];
    const message = `⚠️ PII Guard: ${count} potential confidential item(s) detected (${primary.description}). Request was allowed through.`;

    vscode.window.showWarningMessage(message, 'View Details', 'Dismiss')
      .then(choice => {
        if (choice === 'View Details') {
          vscode.commands.executeCommand('copilotPiiGuard.showDashboard');
        }
      });
  }
}
