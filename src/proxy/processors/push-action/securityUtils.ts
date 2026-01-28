import { spawn } from 'node:child_process';
import path from 'node:path';
import fs from 'node:fs';

export type CommandResult = {
  exitCode: number | null;
  stdout: string;
  stderr: string;
};

const ALLOWED_COMMANDS = new Set(['git', 'detect-secrets', 'git-secrets', 'gitleaks', 'rg']);

const DANGEROUS_ARG_PATTERNS = [/[;&|`$]/, /\$\(/, />\s*\//, /<\s*\//];

function validateArgs(args: readonly string[]): boolean {
  for (const arg of args) {
    for (const pattern of DANGEROUS_ARG_PATTERNS) {
      if (pattern.test(arg)) {
        return false;
      }
    }
  }
  return true;
}

export function runCommand(
  cwd: string,
  command: string,
  args: readonly string[] = [],
): Promise<CommandResult> {
  const baseCommand = path.basename(command);
  if (!ALLOWED_COMMANDS.has(baseCommand)) {
    return Promise.reject(new Error(`Command not allowed: ${baseCommand}`));
  }

  if (!validateArgs(args)) {
    return Promise.reject(new Error('Invalid argument detected'));
  }

  return new Promise((resolve, reject) => {
    const child = spawn(command, args, { cwd });

    let stdout = '';
    let stderr = '';

    child.stdout.on('data', (data) => {
      stdout += data?.toString() ?? '';
    });

    child.stderr.on('data', (data) => {
      stderr += data?.toString() ?? '';
    });

    child.on('close', (exitCode) => {
      resolve({ exitCode, stdout, stderr });
    });

    child.on('error', (err) => {
      reject(err);
    });
  });
}

const COMMIT_HASH_REGEX = /^[a-f0-9]{4,40}$/i;

export function validateCommitHash(hash: string | undefined): hash is string {
  return hash !== undefined && COMMIT_HASH_REGEX.test(hash);
}

const VALID_REPO_NAME = /^[a-zA-Z0-9][a-zA-Z0-9._-]*$/;

export function sanitizeRepoPath(
  proxyGitPath: string | undefined,
  repoName: string | undefined,
): string | null {
  if (proxyGitPath === undefined || repoName === undefined) {
    return null;
  }

  const sanitizedRepoName = path.basename(repoName);

  if (
    sanitizedRepoName.includes('..') ||
    sanitizedRepoName.startsWith('.') ||
    !VALID_REPO_NAME.test(sanitizedRepoName)
  ) {
    return null;
  }

  const resolvedPath = path.resolve(proxyGitPath, sanitizedRepoName);
  const resolvedBase = path.resolve(proxyGitPath);

  if (!resolvedPath.startsWith(resolvedBase + path.sep) && resolvedPath !== resolvedBase) {
    return null;
  }

  return resolvedPath;
}

const SAFE_REGEX_CHARS = /^[a-zA-Z0-9._/*()^+?{}[\] \\-]+$/;

export function sanitizeRegexParam(param: string | undefined): string | undefined {
  if (param === undefined) {
    return undefined;
  }

  if (param.length > 1000) {
    return undefined;
  }

  if (!SAFE_REGEX_CHARS.test(param)) {
    return undefined;
  }

  return param;
}

export async function filterExistingFiles(workingDir: string, files: string[]): Promise<string[]> {
  const existing: string[] = [];

  for (const file of files) {
    const filePath = path.join(workingDir, file);
    try {
      await fs.promises.access(filePath, fs.constants.R_OK);
      existing.push(file);
    } catch {
      continue;
    }
  }

  return existing;
}

export function sanitizeFilename(filename: string): string | null {
  if (filename.includes('\0')) {
    return null;
  }

  const normalized = path.normalize(filename);
  if (normalized.startsWith('..') || path.isAbsolute(normalized)) {
    return null;
  }

  return normalized;
}

export function sanitizeFilenames(filenames: string[]): string[] {
  return filenames.map(sanitizeFilename).filter((f): f is string => f !== null);
}
