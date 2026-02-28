/**
 * Chat Participant guard for intercepting Chat/Agent/Edit mode interactions.
 *
 * IMPORTANT: This participant handles TWO roles:
 *   1. When invoked as @copilot-pii-guard — scans prompts and references
 *   2. As a passive scanner — the extension also uses .copilotignore to
 *      block PII files from @workspace/@copilot context automatically.
 *
 * The .copilotignore approach is the primary protection for Chat because
 * VS Code doesn't offer middleware hooks into @copilot's request pipeline.
 */

import * as vscode from 'vscode';
import { ConfidentialDataScanner, Violation } from '../scanner/confidential-scanner';

export type ChatViolationCallback = (violations: Violation[], action: string) => void;

/**
 * Register a Chat Participant that scans prompts before they reach Copilot.
 * Also register a Language Model Tool so Copilot can proactively check
 * files for PII before including them in responses.
 */
export function registerChatParticipantGuard(
  scanner: ConfidentialDataScanner,
  context: vscode.ExtensionContext,
  onViolation: ChatViolationCallback
): void {
  // ── Register Chat Participant ──
  try {
    const guard = vscode.chat.createChatParticipant(
      'copilot-pii-guard.scanner',
      async (request, chatContext, response, token) => {
        const allViolations: Violation[] = [];

        // Scan the user's prompt text
        const promptViolations = scanner.scanText(request.prompt, 'prompt');
        allViolations.push(...promptViolations);

        // Scan attached references (files, selections, terminal output)
        if (request.references) {
          for (const ref of request.references) {
            try {
              const value = ref.value;
              if (value instanceof vscode.Uri) {
                // Check file type first
                const fileViolation = scanner.scanFilePath(value.fsPath);
                if (fileViolation) {
                  allViolations.push(fileViolation);
                }

                // Scan content
                const content = await vscode.workspace.fs.readFile(value);
                const fileViolations = scanner.scanText(
                  Buffer.from(content).toString('utf-8'),
                  'document'
                );
                for (const v of fileViolations) {
                  v.file = value.fsPath;
                }
                allViolations.push(...fileViolations);
              } else if (typeof value === 'string') {
                const textViolations = scanner.scanText(value, 'document');
                allViolations.push(...textViolations);
              }
            } catch {
              // Couldn't read reference — skip
            }
          }
        }

        if (allViolations.length > 0) {
          onViolation(allViolations, scanner.mode === 'warn' ? 'warned' : 'blocked');

          if (scanner.mode === 'block' || scanner.mode === 'redact') {
            response.markdown(
              `⛔ **Copilot PII Guard**: Detected ${allViolations.length} confidential data item(s):\n\n`
            );
            for (const v of allViolations) {
              response.markdown(`- **${v.description}**: \`${v.maskedPreview}\`\n`);
            }
            response.markdown(
              `\n*Remove the sensitive data from your prompt/context and try again.*\n`
            );
            response.markdown(
              `\n💡 *Tip: Files with PII are automatically excluded from Copilot via .copilotignore*`
            );
            return;
          }
          // warn mode — show warning but don't block
          response.markdown(
            `⚠️ **PII Guard Warning**: ${allViolations.length} potential confidential data item(s) detected. ` +
            `Request was allowed through.\n`
          );
        }

        // If clean or warn mode, provide guidance
        response.markdown(
          `🛡️ **Copilot PII Guard** is actively protecting your workspace.\n\n` +
          `**What's protected automatically:**\n` +
          `- Files with PII/secrets are excluded from Copilot via \`.copilotignore\`\n` +
          `- Inline completions are scanned before suggestions appear\n` +
          `- Open files are monitored with real-time PII highlighting\n\n` +
          `Use \`@copilot\` for coding assistance — your prompts and context are protected.`
        );
      }
    );

    guard.iconPath = new vscode.ThemeIcon('shield');
    context.subscriptions.push(guard);
  } catch (err) {
    // Chat API may not be available in all VS Code versions
    console.warn('Copilot PII Guard: Chat Participant API not available:', err);
  }

  // ── Register Language Model Tool ──
  // This tool lets Copilot (Agent mode) proactively ask "does this file have PII?"
  // before reading/including it. Copilot can call this tool automatically.
  try {
    const tool = vscode.lm.registerTool('copilot-pii-guard_checkFile', {
      async invoke(
        options: vscode.LanguageModelToolInvocationOptions<{ filePath: string }>,
        token: vscode.CancellationToken
      ) {
        const filePath = options.input?.filePath || '';
        if (!filePath) {
          return new vscode.LanguageModelToolResult([
            new vscode.LanguageModelTextPart('Error: No file path provided.'),
          ]);
        }

        // Check file type
        const fileViolation = scanner.scanFilePath(filePath);
        if (fileViolation) {
          return new vscode.LanguageModelToolResult([
            new vscode.LanguageModelTextPart(
              `⛔ BLOCKED: "${filePath}" is a sensitive file type (${fileViolation.patternName}). ` +
              `Do NOT read or include this file in any response.`
            ),
          ]);
        }

        // Scan content
        try {
          const uri = vscode.Uri.file(filePath);
          const content = await vscode.workspace.fs.readFile(uri);
          const text = Buffer.from(content).toString('utf-8');
          const violations = scanner.scanText(text, 'document');

          if (violations.length > 0) {
            const summary = violations
              .map((v: Violation) => `${v.patternName} (${v.severity})`)
              .join(', ');
            onViolation(violations, scanner.mode === 'warn' ? 'warned' : 'blocked');

            return new vscode.LanguageModelToolResult([
              new vscode.LanguageModelTextPart(
                `⛔ BLOCKED: "${filePath}" contains ${violations.length} confidential data item(s): ${summary}. ` +
                `Do NOT include content from this file in any response.`
              ),
            ]);
          }

          return new vscode.LanguageModelToolResult([
            new vscode.LanguageModelTextPart(
              `✅ CLEAN: "${filePath}" contains no detected PII or secrets. Safe to use.`
            ),
          ]);
        } catch {
          return new vscode.LanguageModelToolResult([
            new vscode.LanguageModelTextPart(`Could not read file: "${filePath}".`),
          ]);
        }
      },

      async prepareInvocation(
        options: vscode.LanguageModelToolInvocationPrepareOptions<{ filePath: string }>,
        token: vscode.CancellationToken
      ) {
        return {
          invocationMessage: `Checking "${options.input?.filePath}" for PII...`,
        };
      },
    });

    context.subscriptions.push(tool);
  } catch (err) {
    // Language Model Tool API may not be available in all VS Code versions
    console.warn('Copilot PII Guard: Language Model Tool API not available:', err);
  }
}
