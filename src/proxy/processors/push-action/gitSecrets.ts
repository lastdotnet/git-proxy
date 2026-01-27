import { Action, Step } from '../../actions';
import { getAPIs } from '../../../config';
import { spawn } from 'node:child_process';

function runCommand(
  cwd: string,
  command: string,
  args: readonly string[] = [],
): Promise<{
  exitCode: number | null;
  stdout: string;
  stderr: string;
}> {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, { cwd, shell: true });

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

type ConfigOptions = {
  enabled: boolean;
  registerAws: boolean;
  customPatterns: string[];
  allowedPatterns: string[];
};

const DEFAULT_CONFIG: ConfigOptions = {
  enabled: false,
  registerAws: true,
  customPatterns: [],
  allowedPatterns: [],
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null;
}

const getPluginConfig = (): ConfigOptions => {
  const userConfig = getAPIs();
  if (typeof userConfig !== 'object') {
    return DEFAULT_CONFIG;
  }
  if (!Object.hasOwn(userConfig, 'gitSecrets')) {
    return DEFAULT_CONFIG;
  }
  const gitSecretsConfig = userConfig.gitSecrets;
  if (!isRecord(gitSecretsConfig)) {
    return DEFAULT_CONFIG;
  }

  return {
    enabled:
      typeof gitSecretsConfig.enabled === 'boolean'
        ? gitSecretsConfig.enabled
        : DEFAULT_CONFIG.enabled,
    registerAws:
      typeof gitSecretsConfig.registerAws === 'boolean'
        ? gitSecretsConfig.registerAws
        : DEFAULT_CONFIG.registerAws,
    customPatterns: Array.isArray(gitSecretsConfig.customPatterns)
      ? gitSecretsConfig.customPatterns.filter((p): p is string => typeof p === 'string')
      : DEFAULT_CONFIG.customPatterns,
    allowedPatterns: Array.isArray(gitSecretsConfig.allowedPatterns)
      ? gitSecretsConfig.allowedPatterns.filter((p): p is string => typeof p === 'string')
      : DEFAULT_CONFIG.allowedPatterns,
  };
};

const exec = async (req: any, action: Action): Promise<Action> => {
  const step = new Step('gitSecrets');

  let config: ConfigOptions;
  try {
    config = getPluginConfig();
  } catch (e) {
    console.error('failed to get git-secrets config:', e);
    action.error = true;
    step.setError('failed to setup git-secrets, please contact an administrator\n');
    action.addStep(step);
    return action;
  }

  if (!config.enabled) {
    console.log('git-secrets is disabled, skipping');
    action.addStep(step);
    return action;
  }

  const { commitFrom, commitTo } = action;
  const workingDir = `${action.proxyGitPath}/${action.repoName}`;
  console.log(`Scanning range with git-secrets: ${commitFrom}:${commitTo}`, workingDir);

  try {
    await runCommand(workingDir, 'git', ['secrets', '--install', '-f']);

    if (config.registerAws) {
      await runCommand(workingDir, 'git', ['secrets', '--register-aws']);
    }

    for (const pattern of config.customPatterns) {
      await runCommand(workingDir, 'git', ['secrets', '--add', pattern]);
    }

    for (const pattern of config.allowedPatterns) {
      await runCommand(workingDir, 'git', ['secrets', '--add', '--allowed', pattern]);
    }

    const gitDiff = await runCommand(workingDir, 'git', [
      'diff',
      '--name-only',
      `${commitFrom}..${commitTo}`,
    ]);

    if (gitDiff.exitCode !== 0) {
      throw new Error('failed to get changed files');
    }

    const changedFiles = gitDiff.stdout.trim().split('\n').filter((f) => f.length > 0);
    if (changedFiles.length === 0) {
      console.log('no files changed, skipping git-secrets scan');
      action.addStep(step);
      return action;
    }

    const result = await runCommand(workingDir, 'git', ['secrets', '--scan', ...changedFiles]);

    if (result.exitCode !== 0) {
      step.error = true;
      step.setError('\ngit-secrets found potential secrets:\n' + result.stdout + result.stderr);
    } else {
      console.log('git-secrets scan succeeded');
    }
  } catch (e) {
    action.error = true;
    step.setError('failed to spawn git-secrets, please contact an administrator\n');
    action.addStep(step);
    return action;
  }

  action.addStep(step);
  return action;
};

exec.displayName = 'gitSecrets.exec';

export { exec };
