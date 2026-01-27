import { Action, Step } from '../../actions';
import { getAPIs } from '../../../config';
import {
  runCommand,
  validateCommitHash,
  sanitizeRepoPath,
  filterExistingFiles,
  sanitizeFilenames,
  sanitizeRegexParam,
} from './securityUtils';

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

  const sanitizePatterns = (patterns: unknown[]): string[] => {
    return patterns
      .filter((p): p is string => typeof p === 'string')
      .map((p) => sanitizeRegexParam(p))
      .filter((p): p is string => p !== undefined);
  };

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
      ? sanitizePatterns(gitSecretsConfig.customPatterns)
      : DEFAULT_CONFIG.customPatterns,
    allowedPatterns: Array.isArray(gitSecretsConfig.allowedPatterns)
      ? sanitizePatterns(gitSecretsConfig.allowedPatterns)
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

  console.log(`Scanning range with git-secrets: ${commitFrom}:${commitTo}`, workingDir);

  try {
    const installResult = await runCommand(workingDir, 'git', ['secrets', '--install', '-f']);
    if (installResult.exitCode !== 0) {
      throw new Error('failed to install git-secrets hooks');
    }

    if (config.registerAws) {
      const awsResult = await runCommand(workingDir, 'git', ['secrets', '--register-aws']);
      if (awsResult.exitCode !== 0) {
        console.warn('failed to register AWS patterns, continuing...');
      }
    }

    for (const pattern of config.customPatterns) {
      const addResult = await runCommand(workingDir, 'git', ['secrets', '--add', pattern]);
      if (addResult.exitCode !== 0) {
        console.warn(`failed to add custom pattern: ${pattern}`);
      }
    }

    for (const pattern of config.allowedPatterns) {
      const addResult = await runCommand(workingDir, 'git', ['secrets', '--add', '--allowed', pattern]);
      if (addResult.exitCode !== 0) {
        console.warn(`failed to add allowed pattern: ${pattern}`);
      }
    }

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
