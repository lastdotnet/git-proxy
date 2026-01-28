import { Action, Step } from '../../actions';
import { getAPIs } from '../../../config';
import {
  runCommand,
  validateCommitHash,
  sanitizeRepoPath,
  sanitizeRegexParam,
  filterExistingFiles,
  sanitizeFilenames,
} from './securityUtils';

const EXIT_CODE_SECRETS_FOUND = 1;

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
        ? sanitizeRegexParam(detectSecretsConfig.excludeLines)
        : DEFAULT_CONFIG.excludeLines,
    excludeFiles:
      typeof detectSecretsConfig.excludeFiles === 'string'
        ? sanitizeRegexParam(detectSecretsConfig.excludeFiles)
        : DEFAULT_CONFIG.excludeFiles,
    excludeSecrets:
      typeof detectSecretsConfig.excludeSecrets === 'string' // pragma: allowlist secret
        ? sanitizeRegexParam(detectSecretsConfig.excludeSecrets)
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

  if (!validateCommitHash(commitFrom) || !validateCommitHash(commitTo)) {
    step.setError('Invalid commit hashes detected');
    action.error = true;
    action.addStep(step);
    return action;
  }

  const workingDir = sanitizeRepoPath(action.proxyGitPath, action.repoName);
  if (!workingDir) {
    step.setError('Invalid repository path detected');
    action.error = true;
    action.addStep(step);
    return action;
  }

  console.log(`Scanning range with detect-secrets: ${commitFrom}:${commitTo}`, workingDir);

  try {
    const gitDiff = await runCommand(workingDir, 'git', [
      'diff',
      '--name-only',
      '--diff-filter=ACMRT',
      `${commitFrom}..${commitTo}`,
    ]);

    if (gitDiff.exitCode !== 0) {
      throw new Error('failed to get changed files');
    }

    const rawFiles = gitDiff.stdout.trim().split('\n').filter((f) => f.length > 0);
    const sanitizedFiles = sanitizeFilenames(rawFiles);
    const changedFiles = await filterExistingFiles(workingDir, sanitizedFiles);

    if (changedFiles.length === 0) {
      console.log('no files changed, skipping detect-secrets scan');
      action.addStep(step);
      return action;
    }

    const detectSecretsArgs: string[] = [];
    if (config.excludeLines) {
      detectSecretsArgs.push('--exclude-lines', config.excludeLines);
    }
    if (config.excludeFiles) {
      detectSecretsArgs.push('--exclude-files', config.excludeFiles);
    }
    if (config.excludeSecrets) {
      detectSecretsArgs.push('--exclude-secrets', config.excludeSecrets);
    }
    detectSecretsArgs.push(...changedFiles);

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
