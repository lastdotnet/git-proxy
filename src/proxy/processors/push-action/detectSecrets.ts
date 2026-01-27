import { Action, Step } from '../../actions';
import { getAPIs } from '../../../config';
import { spawn } from 'node:child_process';

const EXIT_CODE_SECRETS_FOUND = 1;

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
  excludeLines: string | undefined;
  excludeFiles: string | undefined;
  excludeSecrets: string | undefined;
};

const DEFAULT_CONFIG: ConfigOptions = {
  enabled: false,
  excludeLines: undefined,
  excludeFiles: undefined,
  excludeSecrets: undefined,
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null;
}

const getPluginConfig = (): ConfigOptions => {
  const userConfig = getAPIs();
  if (typeof userConfig !== 'object') {
    return DEFAULT_CONFIG;
  }
  if (!Object.hasOwn(userConfig, 'detectSecrets')) {
    return DEFAULT_CONFIG;
  }
  const detectSecretsConfig = userConfig.detectSecrets;
  if (!isRecord(detectSecretsConfig)) {
    return DEFAULT_CONFIG;
  }

  return {
    enabled:
      typeof detectSecretsConfig.enabled === 'boolean'
        ? detectSecretsConfig.enabled
        : DEFAULT_CONFIG.enabled,
    excludeLines:
      typeof detectSecretsConfig.excludeLines === 'string'
        ? detectSecretsConfig.excludeLines
        : DEFAULT_CONFIG.excludeLines,
    excludeFiles:
      typeof detectSecretsConfig.excludeFiles === 'string'
        ? detectSecretsConfig.excludeFiles
        : DEFAULT_CONFIG.excludeFiles,
    excludeSecrets:
      typeof detectSecretsConfig.excludeSecrets === 'string' // pragma: allowlist secret
        ? detectSecretsConfig.excludeSecrets
        : DEFAULT_CONFIG.excludeSecrets,
  };
};

const exec = async (req: any, action: Action): Promise<Action> => {
  const step = new Step('detectSecrets');

  let config: ConfigOptions;
  try {
    config = getPluginConfig();
  } catch (e) {
    console.error('failed to get detect-secrets config:', e);
    action.error = true;
    step.setError('failed to setup detect-secrets, please contact an administrator\n');
    action.addStep(step);
    return action;
  }

  if (!config.enabled) {
    console.log('detect-secrets is disabled, skipping');
    action.addStep(step);
    return action;
  }

  const { commitFrom, commitTo } = action;
  const workingDir = `${action.proxyGitPath}/${action.repoName}`;
  console.log(`Scanning range with detect-secrets: ${commitFrom}:${commitTo}`, workingDir);

  try {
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
      console.log('no files changed, skipping detect-secrets scan');
      action.addStep(step);
      return action;
    }

    const detectSecretsArgs = [
      config.excludeLines ? `--exclude-lines '${config.excludeLines}'` : undefined,
      config.excludeFiles ? `--exclude-files '${config.excludeFiles}'` : undefined,
      config.excludeSecrets ? `--exclude-secrets '${config.excludeSecrets}'` : undefined,
      ...changedFiles,
    ].filter((v): v is string => typeof v === 'string');

    const result = await runCommand(workingDir, 'detect-secrets-hook', detectSecretsArgs);

    if (result.exitCode !== 0) {
      step.error = true;
      if (result.exitCode === EXIT_CODE_SECRETS_FOUND) {
        step.setError('\ndetect-secrets found potential secrets:\n' + result.stdout + result.stderr);
      } else {
        step.setError('failed to run detect-secrets, please contact an administrator\n');
      }
    } else {
      console.log('detect-secrets scan succeeded');
    }
  } catch (e) {
    action.error = true;
    step.setError('failed to spawn detect-secrets, please contact an administrator\n');
    action.addStep(step);
    return action;
  }

  action.addStep(step);
  return action;
};

exec.displayName = 'detectSecrets.exec';

export { exec };
