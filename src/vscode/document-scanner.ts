/**
 * Real-time document scanner: maintains a map of documents containing PII.
 */

import * as vscode from 'vscode';
import { ConfidentialDataScanner, Violation } from '../scanner/confidential-scanner';

export interface DocumentScanResult {
  uri: string;
  violations: Violation[];
  lastScanned: number;
}

export type DocumentViolationCallback = (uri: string, violations: Violation[]) => void;

export class DocumentScanner {
  private scanResults: Map<string, DocumentScanResult> = new Map();
  private scanner: ConfidentialDataScanner;
  private onViolation: DocumentViolationCallback | null = null;
  private debounceTimers: Map<string, NodeJS.Timeout> = new Map();
  private disposables: vscode.Disposable[] = [];

  constructor(scanner: ConfidentialDataScanner) {
    this.scanner = scanner;
  }

  /**
   * Set violation callback.
   */
  setViolationCallback(cb: DocumentViolationCallback): void {
    this.onViolation = cb;
  }

  /**
   * Register document watchers.
   */
  register(context: vscode.ExtensionContext): void {
    // Scan documents on open
    const onOpen = vscode.workspace.onDidOpenTextDocument((doc) => {
      this.scanDocument(doc);
    });

    // Re-scan on change (debounced)
    const onChange = vscode.workspace.onDidChangeTextDocument((event) => {
      this.debounceScan(event.document);
    });

    // Clean up on close
    const onClose = vscode.workspace.onDidCloseTextDocument((doc) => {
      this.scanResults.delete(doc.uri.toString());
      const timer = this.debounceTimers.get(doc.uri.toString());
      if (timer) {
        clearTimeout(timer);
        this.debounceTimers.delete(doc.uri.toString());
      }
    });

    this.disposables.push(onOpen, onChange, onClose);
    context.subscriptions.push(onOpen, onChange, onClose);

    // Scan all currently open documents
    for (const doc of vscode.workspace.textDocuments) {
      this.scanDocument(doc);
    }
  }

  /**
   * Scan a document for PII/secrets.
   */
  scanDocument(doc: vscode.TextDocument): Violation[] {
    const text = doc.getText();
    const violations: Violation[] = [];

    // Check file type first
    const fileViolation = this.scanner.scanFilePath(doc.uri.fsPath);
    if (fileViolation) {
      violations.push(fileViolation);
    }

    // Scan content
    const contentViolations = this.scanner.scanText(text, 'document');
    for (const v of contentViolations) {
      v.file = doc.uri.fsPath;
    }
    violations.push(...contentViolations);

    // Store results
    this.scanResults.set(doc.uri.toString(), {
      uri: doc.uri.toString(),
      violations,
      lastScanned: Date.now(),
    });

    // Notify
    if (violations.length > 0 && this.onViolation) {
      this.onViolation(doc.uri.toString(), violations);
    }

    return violations;
  }

  /**
   * Debounced scan (300ms delay for typing).
   */
  private debounceScan(doc: vscode.TextDocument): void {
    const key = doc.uri.toString();
    const existing = this.debounceTimers.get(key);
    if (existing) {
      clearTimeout(existing);
    }

    this.debounceTimers.set(
      key,
      setTimeout(() => {
        this.scanDocument(doc);
        this.debounceTimers.delete(key);
      }, 300)
    );
  }

  /**
   * Get violations for a specific document.
   */
  getViolations(uri: string): Violation[] {
    return this.scanResults.get(uri)?.violations || [];
  }

  /**
   * Get all documents with violations.
   */
  getAllViolations(): Map<string, Violation[]> {
    const result = new Map<string, Violation[]>();
    for (const [uri, scanResult] of this.scanResults) {
      if (scanResult.violations.length > 0) {
        result.set(uri, scanResult.violations);
      }
    }
    return result;
  }

  /**
   * Check if a document has violations.
   */
  hasViolations(uri: string): boolean {
    const result = this.scanResults.get(uri);
    return result ? result.violations.length > 0 : false;
  }

  /**
   * Dispose all watchers.
   */
  dispose(): void {
    for (const d of this.disposables) {
      d.dispose();
    }
    for (const timer of this.debounceTimers.values()) {
      clearTimeout(timer);
    }
    this.debounceTimers.clear();
    this.scanResults.clear();
  }
}
