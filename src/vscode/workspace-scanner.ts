/**
 * Workspace-wide PII scanner.
 *
 * Scans all files in the workspace on activation and watches for changes.
 * Maintains a live map of which files contain confidential data.
 */

import * as vscode from 'vscode';
import * as path from 'path';
import { ConfidentialDataScanner, Violation } from '../scanner/confidential-scanner';

/** Max file size to scan (skip huge binaries / data files). */
const MAX_FILE_SIZE_BYTES = 512 * 1024; // 512 KB

/** Glob for files to scan. */
const INCLUDE_PATTERN = '**/*.{ts,js,tsx,jsx,py,java,cs,rb,go,rs,php,swift,kt,scala,json,yaml,yml,xml,toml,ini,cfg,conf,env,sh,bash,zsh,ps1,psm1,sql,md,txt,csv,html,htm,css,scss,less,vue,svelte,tf,hcl,dockerfile,properties,gradle,pom}';

/** Glob for files to skip. */
const EXCLUDE_PATTERN = '{**/node_modules/**,**/.git/**,**/dist/**,**/build/**,**/.next/**,**/vendor/**,**/__pycache__/**,**/*.min.js,**/*.min.css,**/*.map,**/*.vsix,**/*.lock}';

export interface FileViolationMap {
  /** file path → array of violations found in that file */
  [filePath: string]: Violation[];
}

export class WorkspaceScanner {
  private scanner: ConfidentialDataScanner;
  private fileViolations: FileViolationMap = {};
  private isScanning = false;
  private watcher: vscode.FileSystemWatcher | null = null;
  private disposables: vscode.Disposable[] = [];
  private onDidUpdateEmitter = new vscode.EventEmitter<FileViolationMap>();

  /** Fires whenever the violation map changes. */
  public readonly onDidUpdate = this.onDidUpdateEmitter.event;

  constructor(scanner: ConfidentialDataScanner) {
    this.scanner = scanner;
  }

  /**
   * Get the current map of file → violations.
   */
  getFileViolations(): FileViolationMap {
    return { ...this.fileViolations };
  }

  /**
   * Get list of files that contain PII/secrets.
   */
  getFilesWithPII(): string[] {
    return Object.keys(this.fileViolations);
  }

  /**
   * Scan the entire workspace (runs once on activation).
   */
  async scanWorkspace(progress?: (msg: string) => void): Promise<void> {
    if (this.isScanning) { return; }
    this.isScanning = true;

    try {
      const files = await vscode.workspace.findFiles(INCLUDE_PATTERN, EXCLUDE_PATTERN, 5000);
      progress?.(`Scanning ${files.length} files for PII...`);

      let scanned = 0;
      for (const uri of files) {
        try {
          await this.scanFile(uri);
        } catch {
          // Skip files we can't read
        }
        scanned++;
        if (scanned % 100 === 0) {
          progress?.(`Scanned ${scanned}/${files.length} files...`);
        }
      }

      progress?.(`Scan complete: ${Object.keys(this.fileViolations).length} files with PII out of ${files.length} scanned.`);
      this.onDidUpdateEmitter.fire(this.fileViolations);
    } finally {
      this.isScanning = false;
    }
  }

  /**
   * Scan a single file.
   */
  async scanFile(uri: vscode.Uri): Promise<Violation[]> {
    // Check file path first (e.g. .env, .pem, etc.)
    const filePathViolation = this.scanner.scanFilePath(uri.fsPath);
    if (filePathViolation) {
      this.fileViolations[uri.fsPath] = [filePathViolation];
      return [filePathViolation];
    }

    // Read and scan content
    try {
      const stat = await vscode.workspace.fs.stat(uri);
      if (stat.size > MAX_FILE_SIZE_BYTES) {
        return []; // Skip large files
      }

      const content = await vscode.workspace.fs.readFile(uri);
      const text = Buffer.from(content).toString('utf-8');

      // Skip binary-looking files
      if (text.includes('\0')) {
        return [];
      }

      const violations = this.scanner.scanText(text, 'document');
      for (const v of violations) {
        v.file = uri.fsPath;
      }

      if (violations.length > 0) {
        this.fileViolations[uri.fsPath] = violations;
      } else {
        delete this.fileViolations[uri.fsPath];
      }

      return violations;
    } catch {
      return [];
    }
  }

  /**
   * Start watching for file changes.
   */
  startWatching(): void {
    this.watcher = vscode.workspace.createFileSystemWatcher('**/*');

    this.watcher.onDidChange(async (uri) => {
      await this.scanFile(uri);
      this.onDidUpdateEmitter.fire(this.fileViolations);
    });

    this.watcher.onDidCreate(async (uri) => {
      await this.scanFile(uri);
      this.onDidUpdateEmitter.fire(this.fileViolations);
    });

    this.watcher.onDidDelete((uri) => {
      delete this.fileViolations[uri.fsPath];
      this.onDidUpdateEmitter.fire(this.fileViolations);
    });

    this.disposables.push(this.watcher);

    // Also watch open document edits for real-time updates
    this.disposables.push(
      vscode.workspace.onDidSaveTextDocument(async (doc) => {
        await this.scanFile(doc.uri);
        this.onDidUpdateEmitter.fire(this.fileViolations);
      })
    );
  }

  /**
   * Register all disposables.
   */
  register(context: vscode.ExtensionContext): void {
    context.subscriptions.push(...this.disposables);
    context.subscriptions.push(this.onDidUpdateEmitter);
  }

  dispose(): void {
    for (const d of this.disposables) {
      d.dispose();
    }
    this.disposables = [];
  }
}
