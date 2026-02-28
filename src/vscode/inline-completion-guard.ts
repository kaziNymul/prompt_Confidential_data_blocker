/**
 * Inline Completion guard: scans document context before Copilot sees it.
 */

import * as vscode from 'vscode';
import { ConfidentialDataScanner, Violation } from '../scanner/confidential-scanner';

export type InlineViolationCallback = (violations: Violation[], action: string) => void;

/**
 * Register an inline completion provider that pre-scans document context.
 * If PII is detected, returns empty completions to prevent Copilot from seeing the data.
 */
export function registerInlineCompletionGuard(
  scanner: ConfidentialDataScanner,
  context: vscode.ExtensionContext,
  onViolation: InlineViolationCallback
): void {
  const config = vscode.workspace.getConfiguration('copilotPiiGuard');
  if (!config.get<boolean>('scanInlineCompletions', true)) {
    return;
  }

  const provider = vscode.languages.registerInlineCompletionItemProvider(
    { pattern: '**' },
    {
      provideInlineCompletionItems(
        document: vscode.TextDocument,
        position: vscode.Position,
        inlineContext: vscode.InlineCompletionContext,
        token: vscode.CancellationToken
      ): vscode.ProviderResult<vscode.InlineCompletionList> {
        // Get the context window (~50 lines before, ~10 lines after cursor)
        const startLine = Math.max(0, position.line - 50);
        const endLine = Math.min(document.lineCount - 1, position.line + 10);
        const contextRange = new vscode.Range(startLine, 0, endLine, document.lineAt(endLine).text.length);
        const contextText = document.getText(contextRange);

        // Scan for PII/secrets
        const violations = scanner.scanText(contextText, 'prompt');

        if (violations.length > 0) {
          // Notify
          onViolation(violations, scanner.mode === 'block' ? 'blocked' : 'warned');

          if (scanner.mode === 'block') {
            // Return empty completions to prevent Copilot from processing this context
            return { items: [] };
          }
        }

        // Return undefined to let Copilot's provider handle it normally
        return undefined;
      },
    }
  );

  context.subscriptions.push(provider);
}
