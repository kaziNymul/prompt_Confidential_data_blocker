/**
 * Dashboard webview: audit stats, violation types, recent events, export.
 */

import * as vscode from 'vscode';
import { AuditLogger, AuditStats } from '../audit/audit-logger';

export class DashboardWebviewProvider implements vscode.WebviewViewProvider {
  public static readonly viewType = 'copilotPiiGuard.dashboard';

  private view?: vscode.WebviewView;
  private auditLogger: AuditLogger;

  constructor(
    private readonly extensionUri: vscode.Uri,
    auditLogger: AuditLogger
  ) {
    this.auditLogger = auditLogger;
  }

  resolveWebviewView(
    webviewView: vscode.WebviewView,
    context: vscode.WebviewViewResolveContext,
    token: vscode.CancellationToken
  ): void {
    this.view = webviewView;

    webviewView.webview.options = {
      enableScripts: true,
      localResourceRoots: [this.extensionUri],
    };

    webviewView.webview.html = this.getHtml(webviewView.webview);

    // Handle messages from webview
    webviewView.webview.onDidReceiveMessage((message) => {
      switch (message.command) {
        case 'refresh':
          this.refresh();
          break;
        case 'exportJson':
          vscode.commands.executeCommand('copilotPiiGuard.exportAuditLog');
          break;
        case 'clearStats':
          vscode.commands.executeCommand('copilotPiiGuard.clearStats');
          break;
      }
    });

    // Refresh periodically
    const interval = setInterval(() => {
      if (this.view?.visible) {
        this.refresh();
      }
    }, 5000);

    webviewView.onDidDispose(() => {
      clearInterval(interval);
    });
  }

  /**
   * Refresh the dashboard with latest stats.
   */
  refresh(): void {
    if (this.view) {
      const stats = this.auditLogger.getStats();
      this.view.webview.postMessage({ command: 'updateStats', stats });
    }
  }

  /**
   * Generate the dashboard HTML.
   */
  private getHtml(webview: vscode.Webview): string {
    const stats = this.auditLogger.getStats();

    return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>PII Guard Dashboard</title>
  <style>
    body {
      font-family: var(--vscode-font-family);
      font-size: var(--vscode-font-size);
      color: var(--vscode-foreground);
      background: var(--vscode-editor-background);
      padding: 12px;
      margin: 0;
    }
    h2 {
      font-size: 14px;
      margin: 16px 0 8px;
      color: var(--vscode-foreground);
      border-bottom: 1px solid var(--vscode-panel-border);
      padding-bottom: 4px;
    }
    .stats-grid {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 8px;
      margin-bottom: 16px;
    }
    .stat-card {
      background: var(--vscode-editor-inactiveSelectionBackground);
      border-radius: 4px;
      padding: 8px 12px;
      text-align: center;
    }
    .stat-value {
      font-size: 24px;
      font-weight: bold;
      display: block;
    }
    .stat-label {
      font-size: 11px;
      opacity: 0.8;
    }
    .stat-blocked .stat-value { color: var(--vscode-errorForeground); }
    .stat-redacted .stat-value { color: var(--vscode-editorWarning-foreground); }
    .stat-warned .stat-value { color: var(--vscode-editorInfo-foreground); }
    .stat-scans .stat-value { color: var(--vscode-foreground); }
    
    .violation-list {
      list-style: none;
      padding: 0;
      margin: 0;
    }
    .violation-item {
      padding: 6px 8px;
      border-bottom: 1px solid var(--vscode-panel-border);
      font-size: 12px;
    }
    .violation-item .action {
      font-weight: bold;
      text-transform: uppercase;
      font-size: 10px;
      padding: 1px 4px;
      border-radius: 2px;
    }
    .action-blocked { background: var(--vscode-inputValidation-errorBackground); color: var(--vscode-errorForeground); }
    .action-redacted { background: var(--vscode-inputValidation-warningBackground); color: var(--vscode-editorWarning-foreground); }
    .action-warned { background: var(--vscode-inputValidation-infoBackground); color: var(--vscode-editorInfo-foreground); }
    
    .violation-type {
      display: flex;
      justify-content: space-between;
      padding: 4px 0;
      font-size: 12px;
      border-bottom: 1px solid var(--vscode-panel-border);
    }
    .violation-type .count { font-weight: bold; }
    
    .btn-row {
      display: flex;
      gap: 8px;
      margin-top: 12px;
    }
    button {
      background: var(--vscode-button-background);
      color: var(--vscode-button-foreground);
      border: none;
      padding: 4px 12px;
      border-radius: 2px;
      cursor: pointer;
      font-size: 12px;
    }
    button:hover {
      background: var(--vscode-button-hoverBackground);
    }
    button.secondary {
      background: var(--vscode-button-secondaryBackground);
      color: var(--vscode-button-secondaryForeground);
    }
    .empty-state {
      text-align: center;
      padding: 20px;
      opacity: 0.6;
      font-size: 12px;
    }
  </style>
</head>
<body>
  <h2>🛡️ Today's Summary</h2>
  <div class="stats-grid" id="todayStats">
    <div class="stat-card stat-blocked">
      <span class="stat-value" id="todayBlocked">${stats.todayBlocked}</span>
      <span class="stat-label">Blocked</span>
    </div>
    <div class="stat-card stat-redacted">
      <span class="stat-value" id="todayRedacted">${stats.todayRedacted}</span>
      <span class="stat-label">Redacted</span>
    </div>
    <div class="stat-card stat-warned">
      <span class="stat-value" id="todayWarned">${stats.todayWarned}</span>
      <span class="stat-label">Warned</span>
    </div>
    <div class="stat-card stat-scans">
      <span class="stat-value" id="todayScans">${stats.todayScans}</span>
      <span class="stat-label">Scans</span>
    </div>
  </div>

  <h2>All Time</h2>
  <div class="stats-grid" id="allTimeStats">
    <div class="stat-card stat-blocked">
      <span class="stat-value" id="totalBlocked">${stats.blocked}</span>
      <span class="stat-label">Blocked</span>
    </div>
    <div class="stat-card stat-redacted">
      <span class="stat-value" id="totalRedacted">${stats.redacted}</span>
      <span class="stat-label">Redacted</span>
    </div>
    <div class="stat-card stat-warned">
      <span class="stat-value" id="totalWarned">${stats.warned}</span>
      <span class="stat-label">Warned</span>
    </div>
    <div class="stat-card stat-scans">
      <span class="stat-value" id="totalScans">${stats.scans}</span>
      <span class="stat-label">Total Scans</span>
    </div>
  </div>

  <h2>Violation Types</h2>
  <div id="violationTypes">
    ${Object.keys(stats.violationsByType).length === 0
      ? '<div class="empty-state">No violations detected yet</div>'
      : Object.entries(stats.violationsByType)
          .sort(([, a], [, b]) => b - a)
          .slice(0, 10)
          .map(([type, count]) =>
            `<div class="violation-type"><span>${type}</span><span class="count">${count}</span></div>`
          ).join('')
    }
  </div>

  <h2>Recent Events</h2>
  <ul class="violation-list" id="recentEvents">
    ${stats.recentViolations.length === 0
      ? '<div class="empty-state">No events yet — you\'re clean! 🎉</div>'
      : stats.recentViolations.slice(0, 10).map(r =>
          `<li class="violation-item">
            <span class="action action-${r.action}">${r.action}</span>
            <span>${r.violationCount} violation(s) — ${r.source}</span>
            <br><small>${new Date(r.timestamp).toLocaleTimeString()}</small>
          </li>`
        ).join('')
    }
  </ul>

  <div class="btn-row">
    <button onclick="vscode.postMessage({command:'refresh'})">Refresh</button>
    <button class="secondary" onclick="vscode.postMessage({command:'exportJson'})">Export</button>
    <button class="secondary" onclick="vscode.postMessage({command:'clearStats'})">Clear</button>
  </div>

  <script>
    const vscode = acquireVsCodeApi();
    
    window.addEventListener('message', event => {
      const message = event.data;
      if (message.command === 'updateStats') {
        const stats = message.stats;
        document.getElementById('todayBlocked').textContent = stats.todayBlocked;
        document.getElementById('todayRedacted').textContent = stats.todayRedacted;
        document.getElementById('todayWarned').textContent = stats.todayWarned;
        document.getElementById('todayScans').textContent = stats.todayScans;
        document.getElementById('totalBlocked').textContent = stats.blocked;
        document.getElementById('totalRedacted').textContent = stats.redacted;
        document.getElementById('totalWarned').textContent = stats.warned;
        document.getElementById('totalScans').textContent = stats.scans;
        
        // Update violation types
        const typesDiv = document.getElementById('violationTypes');
        const entries = Object.entries(stats.violationsByType).sort((a, b) => b[1] - a[1]).slice(0, 10);
        if (entries.length === 0) {
          typesDiv.innerHTML = '<div class="empty-state">No violations detected yet</div>';
        } else {
          typesDiv.innerHTML = entries.map(([type, count]) => 
            '<div class="violation-type"><span>' + type + '</span><span class="count">' + count + '</span></div>'
          ).join('');
        }
        
        // Update recent events
        const eventsList = document.getElementById('recentEvents');
        if (stats.recentViolations.length === 0) {
          eventsList.innerHTML = '<div class="empty-state">No events yet — you\\'re clean! 🎉</div>';
        } else {
          eventsList.innerHTML = stats.recentViolations.slice(0, 10).map(r =>
            '<li class="violation-item">' +
            '<span class="action action-' + r.action + '">' + r.action + '</span> ' +
            '<span>' + r.violationCount + ' violation(s) — ' + r.source + '</span>' +
            '<br><small>' + new Date(r.timestamp).toLocaleTimeString() + '</small>' +
            '</li>'
          ).join('');
        }
      }
    });
  </script>
</body>
</html>`;
  }
}
