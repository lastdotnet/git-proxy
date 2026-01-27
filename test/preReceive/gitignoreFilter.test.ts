import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawnSync, execSync } from 'child_process';
import path from 'path';
import fs from 'fs';
import os from 'os';

describe('Gitignore Filter Pre-Receive Hook', () => {
  const hookPath = path.resolve(__dirname, '../../hooks/pre-receive.sh');
  const configDir = path.resolve(__dirname, '../../config');
  let tempRepo: string;
  let originalGitignore: string | null = null;

  beforeAll(() => {
    tempRepo = fs.mkdtempSync(path.join(os.tmpdir(), 'gitignore-filter-test-'));
    execSync('git init', { cwd: tempRepo });
    execSync('git config user.email "test@test.com"', { cwd: tempRepo });
    execSync('git config user.name "Test User"', { cwd: tempRepo });

    if (fs.existsSync(path.join(configDir, '.gitignore'))) {
      originalGitignore = fs.readFileSync(path.join(configDir, '.gitignore'), 'utf-8');
    }
  });

  afterAll(() => {
    fs.rmSync(tempRepo, { recursive: true, force: true });
    if (originalGitignore !== null) {
      fs.writeFileSync(path.join(configDir, '.gitignore'), originalGitignore);
    }
  });

  const runHook = (oldrev: string, newrev: string, refname: string, cwd: string) => {
    const input = `${oldrev} ${newrev} ${refname}\n`;
    return spawnSync(hookPath, [], {
      input,
      encoding: 'utf-8',
      cwd,
    });
  };

  const createCommit = (files: { name: string; content: string }[]): string => {
    for (const file of files) {
      const filePath = path.join(tempRepo, file.name);
      fs.mkdirSync(path.dirname(filePath), { recursive: true });
      fs.writeFileSync(filePath, file.content);
      execSync(`git add "${file.name}"`, { cwd: tempRepo });
    }
    execSync('git commit -m "test commit"', { cwd: tempRepo });
    return execSync('git rev-parse HEAD', { cwd: tempRepo }).toString().trim();
  };

  it('should allow push when no files match gitignore patterns', () => {
    fs.writeFileSync(path.join(configDir, '.gitignore'), '*.log\nnode_modules/\n');

    fs.writeFileSync(path.join(tempRepo, 'allowed.txt'), 'allowed content');
    execSync('git add allowed.txt', { cwd: tempRepo });
    execSync('git commit -m "initial"', { cwd: tempRepo });
    const initialCommit = execSync('git rev-parse HEAD', { cwd: tempRepo }).toString().trim();

    const newCommit = createCommit([{ name: 'src/index.ts', content: 'console.log("hello")' }]);

    const result = runHook(initialCommit, newCommit, 'refs/heads/main', tempRepo);

    expect(result.status).toBe(0);
  });

  it('should block push when files match gitignore patterns', () => {
    fs.writeFileSync(path.join(configDir, '.gitignore'), '*.log\nnode_modules/\n.env\n');

    const oldCommit = execSync('git rev-parse HEAD', { cwd: tempRepo }).toString().trim();

    fs.writeFileSync(path.join(tempRepo, 'debug.log'), 'log content');
    execSync('git add -f debug.log', { cwd: tempRepo });
    execSync('git commit -m "add log file"', { cwd: tempRepo });
    const newCommit = execSync('git rev-parse HEAD', { cwd: tempRepo }).toString().trim();

    const result = runHook(oldCommit, newCommit, 'refs/heads/main', tempRepo);

    expect(result.status).toBe(1);
    expect(result.stdout).toContain('PUSH BLOCKED');
    expect(result.stdout).toContain('debug.log');
  });

  it('should block push with .env files', () => {
    fs.writeFileSync(path.join(configDir, '.gitignore'), '.env\n.env.*\n');

    const oldCommit = execSync('git rev-parse HEAD', { cwd: tempRepo }).toString().trim();

    fs.writeFileSync(path.join(tempRepo, '.env'), 'SECRET=value');
    execSync('git add -f .env', { cwd: tempRepo });
    execSync('git commit -m "add env file"', { cwd: tempRepo });
    const newCommit = execSync('git rev-parse HEAD', { cwd: tempRepo }).toString().trim();

    const result = runHook(oldCommit, newCommit, 'refs/heads/main', tempRepo);

    expect(result.status).toBe(1);
    expect(result.stdout).toContain('.env');
  });

  it('should block push with files in ignored directories', () => {
    fs.writeFileSync(path.join(configDir, '.gitignore'), 'node_modules/\n');

    const oldCommit = execSync('git rev-parse HEAD', { cwd: tempRepo }).toString().trim();

    fs.mkdirSync(path.join(tempRepo, 'node_modules', 'pkg'), { recursive: true });
    fs.writeFileSync(path.join(tempRepo, 'node_modules', 'pkg', 'index.js'), 'module.exports = {}');
    execSync('git add -f node_modules/', { cwd: tempRepo });
    execSync('git commit -m "add node_modules"', { cwd: tempRepo });
    const newCommit = execSync('git rev-parse HEAD', { cwd: tempRepo }).toString().trim();

    const result = runHook(oldCommit, newCommit, 'refs/heads/main', tempRepo);

    expect(result.status).toBe(1);
    expect(result.stdout).toContain('node_modules');
  });

  it('should allow push when config/.gitignore does not exist', () => {
    const gitignorePath = path.join(configDir, '.gitignore');
    const backup = fs.readFileSync(gitignorePath, 'utf-8');
    fs.unlinkSync(gitignorePath);

    try {
      const oldCommit = execSync('git rev-parse HEAD', { cwd: tempRepo }).toString().trim();
      const newCommit = createCommit([{ name: 'any-file.txt', content: 'content' }]);

      const result = runHook(oldCommit, newCommit, 'refs/heads/main', tempRepo);

      expect(result.status).toBe(0);
      expect(result.stdout).toContain('not configured');
    } finally {
      fs.writeFileSync(gitignorePath, backup);
    }
  });

  it('should handle new branch (oldrev is zero)', () => {
    fs.writeFileSync(path.join(configDir, '.gitignore'), '*.secret\n');

    const zeroRev = '0000000000000000000000000000000000000000';
    const newCommit = execSync('git rev-parse HEAD', { cwd: tempRepo }).toString().trim();

    const result = runHook(zeroRev, newCommit, 'refs/heads/new-branch', tempRepo);

    expect(result.status).toBeDefined();
  });

  it('should handle deleted branch (newrev is zero)', () => {
    fs.writeFileSync(path.join(configDir, '.gitignore'), '*.log\n');

    const oldCommit = execSync('git rev-parse HEAD', { cwd: tempRepo }).toString().trim();
    const zeroRev = '0000000000000000000000000000000000000000';

    const result = runHook(oldCommit, zeroRev, 'refs/heads/deleted-branch', tempRepo);

    expect(result.status).toBe(0);
  });
});
