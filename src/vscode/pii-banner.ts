/**
 * PII File Banner — shows a prominent red warning bar at the top of files containing PII.
 *
 * Uses a TextEditorDecorationType on line 0 with a full-width background
 * plus a ContentWidgetProvider-like "before" pseudo-element that displays
 * the warning text. Also shows a modal warning dialog when a repo is first
 * opened and PII files are found.
 */

import * as vscode from 'vscode';
import { DocumentScanner } from './document-scanner';
import { WorkspaceScanner } from './workspace-scanner';

export class PiiBannerManager {
  private bannerDecorationType: vscode.TextEditorDecorationType;
  private documentScanner: DocumentScanner;
  private disposables: vscode.Disposable[] = [];
  private banneredEditors: Set<string> = new Set();

  constructor(documentScanner: DocumentScanner) {
    this.documentScanner = documentScanner;

    // Full-width red banner decoration applied to line 0
    this.bannerDecorationType = vscode.window.createTextEditorDecorationType({
      isWholeLine: true,
      backgroundColor: '#d32f2f',
      overviewRulerColor: '#d32f2f',
      overviewRulerLane: vscode.OverviewRulerLane.Full,
      before: {
        contentText: '  ⛔ WARNING: This file contains confidential data (PII/Secrets). Do NOT share with Copilot via #file or copy-paste.  ',
        color: '#ffffff',
        fontWeight: 'bold',
        backgroundColor: '#d32f2f',
        margin: '0',
        textDecoration: 'none; padding: 6px 12px; display: block; width: 100%; font-size: 13px; letter-spacing: 0.3px',
      },
      after: {
        contentText: '  🛡️ Protected by PII Guard',
        color: '#ffcdd2',
        fontStyle: 'italic',
        backgroundColor: '#d32f2f',
        margin: '0 0 0 1em',
        textDecoration: 'none; font-size: 12px',
      },
    });
  }

  /**
   * Register event handlers — update banner when editors open/change.
   */
  register(context: vscode.ExtensionContext): void {
    // Check banner when active editor changes
    const onEditorChange = vscode.window.onDidChangeActiveTextEditor((editor) => {
      if (editor) {
        this.updateBanner(editor);
      }
    });

    // Re-check after document changes (debounced via document scanner)
    const onDocChange = vscode.workspace.onDidChangeTextDocument((event) => {
      const editor = vscode.window.activeTextEditor;
      if (editor && editor.document === event.document) {
        setTimeout(() => this.updateBanner(editor), 600);
      }
    });

    this.disposables.push(onEditorChange, onDocChange);
    context.subscriptions.push(onEditorChange, onDocChange);
    context.subscriptions.push(this.bannerDecorationType);

    // Update for current editor immediately
    if (vscode.window.activeTextEditor) {
      this.updateBanner(vscode.window.activeTextEditor);
    }
  }

  /**
   * Update banner for a given editor — show red bar if PII found, remove if clean.
   */
  updateBanner(editor: vscode.TextEditor): void {
    const uri = editor.document.uri.toString();
    const violations = this.documentScanner.getViolations(uri);

    if (violations.length > 0) {
      // Show red banner on line 0
      const line0 = editor.document.lineAt(0);
      const bannerDecoration: vscode.DecorationOptions = {
        range: line0.range,
        hoverMessage: new vscode.MarkdownString(
          `## ⛔ Confidential Data Detected\n\n` +
          `**${violations.length} issue(s) found** in this file:\n\n` +
          violations.slice(0, 10).map(v =>
            `- **${v.patternName}** (${v.severity}): \`${v.maskedPreview}\``
          ).join('\n') +
          (violations.length > 10 ? `\n- ... and ${violations.length - 10} more` : '') +
          `\n\n---\n` +
          `⚠️ **Do not** share this file with GitHub Copilot via \`#file:\` or copy-paste.\n\n` +
          `This file is already blocked from \`@workspace\` indexing via \`.copilotignore\`.`
        ),
      };

      editor.setDecorations(this.bannerDecorationType, [bannerDecoration]);
      this.banneredEditors.add(uri);
    } else {
      // Clear banner
      editor.setDecorations(this.bannerDecorationType, []);
      this.banneredEditors.delete(uri);
    }
  }

  /**
   * Force refresh on active editor.
   */
  refresh(): void {
    if (vscode.window.activeTextEditor) {
      this.updateBanner(vscode.window.activeTextEditor);
    }
  }

  /**
   * Show a modal warning dialog when repository is opened and PII files exist.
   * Called once after the initial workspace scan completes.
   */
  static async showRepoWarning(
    piiFiles: string[],
    outputChannel: vscode.OutputChannel
  ): Promise<void> {
    if (piiFiles.length === 0) { return; }

    // Build a list of relative file names for display
    const workspaceFolders = vscode.workspace.workspaceFolders;
    const rootPath = workspaceFolders?.[0]?.uri.fsPath || '';

    const relativeFiles = piiFiles.map(f => {
      if (rootPath && f.startsWith(rootPath)) {
        return f.substring(rootPath.length + 1);
      }
      return f;
    });

    // Show as a MODAL warning — user must acknowledge
    const fileList = relativeFiles.slice(0, 15).map(f => `  • ${f}`).join('\n');
    const moreText = piiFiles.length > 15
      ? `\n  ... and ${piiFiles.length - 15} more file(s)`
      : '';

    const choice = await vscode.window.showWarningMessage(
      `⛔ PII Guard: ${piiFiles.length} file(s) in this repository contain confidential data!\n\n` +
      `These files have been blocked from @workspace indexing via .copilotignore, ` +
      `but you must NOT share them with Copilot via #file: or copy-paste.\n\n` +
      `Files with PII:\n${fileList}${moreText}`,
      { modal: true },
      'View in Output',
      'Understood'
    );

    if (choice === 'View in Output') {
      outputChannel.appendLine('');
      outputChannel.appendLine('═'.repeat(70));
      outputChannel.appendLine('  ⛔ FILES CONTAINING CONFIDENTIAL DATA');
      outputChannel.appendLine('═'.repeat(70));
      for (const f of relativeFiles) {
        outputChannel.appendLine(`  • ${f}`);
      }
      outputChannel.appendLine('═'.repeat(70));
      outputChannel.appendLine('');
      outputChannel.show();
    }
  }

  dispose(): void {
    for (const d of this.disposables) {
      d.dispose();
    }
    this.bannerDecorationType.dispose();
  }
}
