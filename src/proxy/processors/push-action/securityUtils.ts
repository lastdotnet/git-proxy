import { spawn } from 'node:child_process';
import path from 'node:path';
import fs from 'node:fs';

export type CommandResult = {
  exitCode: number | null;
  stdout: string;
  stderr: string;
};

export function runCommand(
  cwd: string,
  command: string,
  args: readonly string[] = [],
): Promise<CommandResult> {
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

export function validateCommitHash(hash: string): boolean {
  return COMMIT_HASH_REGEX.test(hash);
}

export function sanitizeRepoPath(proxyGitPath: string, repoName: string): string | null {
  const sanitizedRepoName = path.basename(repoName);
  const resolvedPath = path.resolve(proxyGitPath, sanitizedRepoName);
  const resolvedBase = path.resolve(proxyGitPath);

  if (!resolvedPath.startsWith(resolvedBase + path.sep) && resolvedPath !== resolvedBase) {
    return null;
  }

  return resolvedPath;
}

const SAFE_REGEX_CHARS = /^[a-zA-Z0-9._\-\/\*\[\]\(\)\|\^\$\+\?\{\}\s\\]+$/;

export function sanitizeRegexParam(param: string | undefined): string | undefined {
  if (param === undefined) {
    return undefined;
  }

  if (!SAFE_REGEX_CHARS.test(param)) {
    return undefined;
  }

  const dangerous = [';', '&', '|', '`', '$', '>', '<', '\n', '\r'];
  for (const char of dangerous) {
    if (param.includes(char)) {
      return undefined;
    }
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
  return filenames
    .map(sanitizeFilename)
    .filter((f): f is string => f !== null);
}
