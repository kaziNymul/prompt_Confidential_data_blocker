/**
 * Editor code decorations: highlights lines containing PII with gutter icons and inline warnings.
 */

import * as vscode from 'vscode';
import { Violation } from '../scanner/confidential-scanner';
import { DocumentScanner } from './document-scanner';

export class CodeDecorationManager {
  private warningDecorationType: vscode.TextEditorDecorationType;
  private criticalDecorationType: vscode.TextEditorDecorationType;
  private documentScanner: DocumentScanner;
  private disposables: vscode.Disposable[] = [];

  constructor(documentScanner: DocumentScanner) {
    this.documentScanner = documentScanner;

    // Warning decoration (medium/low severity)
    this.warningDecorationType = vscode.window.createTextEditorDecorationType({
      gutterIconPath: undefined, // Will use color
      gutterIconSize: 'contain',
      backgroundColor: new vscode.ThemeColor('editorWarning.background'),
      overviewRulerColor: new vscode.ThemeColor('editorWarning.foreground'),
      overviewRulerLane: vscode.OverviewRulerLane.Right,
      after: {
        contentText: ' ⚠️ PII detected — will be redacted from Copilot context',
        color: new vscode.ThemeColor('editorWarning.foreground'),
        fontStyle: 'italic',
        margin: '0 0 0 2em',
      },
    });

    // Critical decoration (critical/high severity)
    this.criticalDecorationType = vscode.window.createTextEditorDecorationType({
      gutterIconSize: 'contain',
      backgroundColor: new vscode.ThemeColor('editorError.background'),
      overviewRulerColor: new vscode.ThemeColor('editorError.foreground'),
      overviewRulerLane: vscode.OverviewRulerLane.Right,
      border: '1px solid',
      borderColor: new vscode.ThemeColor('editorError.foreground'),
      after: {
        contentText: ' ⛔ Secret/PII — BLOCKED from Copilot',
        color: new vscode.ThemeColor('editorError.foreground'),
        fontStyle: 'italic',
        margin: '0 0 0 2em',
      },
    });
  }

  /**
   * Register event handlers for decoration updates.
   */
  register(context: vscode.ExtensionContext): void {
    // Update decorations when active editor changes
    const onEditorChange = vscode.window.onDidChangeActiveTextEditor((editor) => {
      if (editor) {
        this.updateDecorations(editor);
      }
    });

    // Update decorations when document changes
    const onDocChange = vscode.workspace.onDidChangeTextDocument((event) => {
      const editor = vscode.window.activeTextEditor;
      if (editor && editor.document === event.document) {
        // Use a small delay to avoid excessive updates during typing
        setTimeout(() => this.updateDecorations(editor), 500);
      }
    });

    this.disposables.push(onEditorChange, onDocChange);
    context.subscriptions.push(onEditorChange, onDocChange);
    context.subscriptions.push(this.warningDecorationType);
    context.subscriptions.push(this.criticalDecorationType);

    // Update for current editor
    if (vscode.window.activeTextEditor) {
      this.updateDecorations(vscode.window.activeTextEditor);
    }
  }

  /**
   * Update decorations for an editor based on document scan results.
   */
  updateDecorations(editor: vscode.TextEditor): void {
    const violations = this.documentScanner.getViolations(editor.document.uri.toString());

    const warningRanges: vscode.DecorationOptions[] = [];
    const criticalRanges: vscode.DecorationOptions[] = [];

    for (const violation of violations) {
      if (violation.line === undefined) { continue; }

      const line = violation.line - 1; // Convert to 0-based
      if (line < 0 || line >= editor.document.lineCount) { continue; }

      const lineText = editor.document.lineAt(line);
      const range = lineText.range;

      const decoration: vscode.DecorationOptions = {
        range,
        hoverMessage: new vscode.MarkdownString(
          `**🛡️ PII Guard**\n\n` +
          `**Type:** ${violation.description}\n\n` +
          `**Severity:** ${violation.severity}\n\n` +
          `**Preview:** \`${violation.maskedPreview}\`\n\n` +
          `This content will be ${violation.severity === 'critical' || violation.severity === 'high' ? 'blocked' : 'redacted'} from Copilot context.`
        ),
      };

      if (violation.severity === 'critical' || violation.severity === 'high') {
        criticalRanges.push(decoration);
      } else {
        warningRanges.push(decoration);
      }
    }

    editor.setDecorations(this.warningDecorationType, warningRanges);
    editor.setDecorations(this.criticalDecorationType, criticalRanges);
  }

  /**
   * Force a refresh of current editor decorations.
   */
  refresh(): void {
    if (vscode.window.activeTextEditor) {
      this.updateDecorations(vscode.window.activeTextEditor);
    }
  }

  /**
   * Dispose all decorations.
   */
  dispose(): void {
    for (const d of this.disposables) {
      d.dispose();
    }
    this.warningDecorationType.dispose();
    this.criticalDecorationType.dispose();
  }
}
