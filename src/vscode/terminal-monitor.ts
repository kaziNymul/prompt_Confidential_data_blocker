/**
 * Terminal output monitoring: scans terminal data for PII before Copilot reads it.
 */

import * as vscode from 'vscode';
import { ConfidentialDataScanner, Violation } from '../scanner/confidential-scanner';

export type TerminalViolationCallback = (violations: Violation[], terminalName: string) => void;

/**
 * Register terminal monitoring to scan terminal output.
 * Terminal output is sent as context in Agent mode.
 */
export function registerTerminalMonitor(
  scanner: ConfidentialDataScanner,
  context: vscode.ExtensionContext,
  onViolation: TerminalViolationCallback
): void {
  const config = vscode.workspace.getConfiguration('copilotPiiGuard');
  if (!config.get<boolean>('scanTerminalOutput', true)) {
    return;
  }

  // Buffer terminal output for batch scanning
  const terminalBuffers: Map<number, string> = new Map();
  const BUFFER_MAX_SIZE = 10000; // characters

  try {
    // Clean up buffer when terminal closes
    const onTerminalClose = vscode.window.onDidCloseTerminal((terminal: vscode.Terminal) => {
      terminalBuffers.delete(getTerminalId(terminal));
    });

    // Monitor terminal data via onDidWriteTerminalData (proposed API)
    // This may not be available in all VS Code versions
    const windowAny = vscode.window as any;
    if (typeof windowAny.onDidWriteTerminalData === 'function') {
      const onTerminalData = windowAny.onDidWriteTerminalData((event: any) => {
        const terminalId = getTerminalId(event.terminal);
        const existingBuffer = terminalBuffers.get(terminalId) || '';

        // Append new data (with size limit)
        let newBuffer = existingBuffer + event.data;
        if (newBuffer.length > BUFFER_MAX_SIZE) {
          newBuffer = newBuffer.slice(-BUFFER_MAX_SIZE);
        }
        terminalBuffers.set(terminalId, newBuffer);

        // Scan the new data
        const violations = scanner.scanText(event.data, 'terminal');
        if (violations.length > 0) {
          onViolation(violations, event.terminal.name);
        }
      });
      context.subscriptions.push(onTerminalData);
    }

    context.subscriptions.push(onTerminalClose);
  } catch (err) {
    // onDidWriteTerminalData may not be available in all versions
    console.warn('Copilot PII Guard: Terminal monitoring not available:', err);
  }
}

let terminalIdCounter = 0;
const terminalIdMap = new WeakMap<vscode.Terminal, number>();

function getTerminalId(terminal: vscode.Terminal): number {
  let id = terminalIdMap.get(terminal);
  if (id === undefined) {
    id = terminalIdCounter++;
    terminalIdMap.set(terminal, id);
  }
  return id;
}
