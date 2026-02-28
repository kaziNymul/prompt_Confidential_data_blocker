/**
 * Status bar item: shows PII Guard status and block count.
 */

import * as vscode from 'vscode';

export class StatusBarManager {
  private item: vscode.StatusBarItem;
  private blockedCount: number = 0;
  private redactedCount: number = 0;
  private warnedCount: number = 0;
  private enabled: boolean = true;

  constructor() {
    this.item = vscode.window.createStatusBarItem(
      vscode.StatusBarAlignment.Right,
      100
    );
    this.item.command = 'copilotPiiGuard.showDashboard';
    this.updateDisplay();
    this.item.show();
  }

  /**
   * Update the display text and tooltip.
   */
  private updateDisplay(): void {
    if (!this.enabled) {
      this.item.text = '$(shield) PII Guard: OFF';
      this.item.tooltip = 'Copilot PII Guard is disabled. Click to open dashboard.';
      this.item.backgroundColor = undefined;
      return;
    }

    const total = this.blockedCount + this.redactedCount;
    if (total > 0) {
      this.item.text = `$(shield) PII Guard: ${total}`;
      this.item.backgroundColor = new vscode.ThemeColor('statusBarItem.warningBackground');
    } else {
      this.item.text = '$(shield) PII Guard';
      this.item.backgroundColor = undefined;
    }

    const parts = [
      'Copilot PII Guard: Active',
      `${this.blockedCount} blocked`,
      `${this.redactedCount} redacted`,
      `${this.warnedCount} warned`,
      'Click to open dashboard',
    ];
    this.item.tooltip = parts.join(' | ');
  }

  /**
   * Increment block count.
   */
  addBlocked(count: number = 1): void {
    this.blockedCount += count;
    this.updateDisplay();
  }

  /**
   * Increment redacted count.
   */
  addRedacted(count: number = 1): void {
    this.redactedCount += count;
    this.updateDisplay();
  }

  /**
   * Increment warned count.
   */
  addWarned(count: number = 1): void {
    this.warnedCount += count;
    this.updateDisplay();
  }

  /**
   * Set enabled state.
   */
  setEnabled(enabled: boolean): void {
    this.enabled = enabled;
    this.updateDisplay();
  }

  /**
   * Reset all counters.
   */
  reset(): void {
    this.blockedCount = 0;
    this.redactedCount = 0;
    this.warnedCount = 0;
    this.updateDisplay();
  }

  /**
   * Get the disposable status bar item.
   */
  getDisposable(): vscode.Disposable {
    return this.item;
  }

  /**
   * Dispose.
   */
  dispose(): void {
    this.item.dispose();
  }
}
