import { Action, Step } from '../../actions';
import { getAPIs } from '../../../config';
import fs from 'node:fs/promises';
import { PathLike } from 'node:fs';
import {
  runCommand,
  validateCommitHash,
  sanitizeRepoPath,
} from './securityUtils';

const EXIT_CODE = 99;

type ConfigOptions = {
  enabled: boolean;
  ignoreGitleaksAllow: boolean;
  noColor: boolean;
  configPath: string | undefined;
};

const DEFAULT_CONFIG: ConfigOptions = {
  enabled: false,
  ignoreGitleaksAllow: true,
  noColor: false,
  configPath: undefined,
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null;
}

async function fileIsReadable(path: PathLike): Promise<boolean> {
  try {
    if (!(await fs.stat(path)).isFile()) {
      return false;
    }
    await fs.access(path, fs.constants.R_OK);
    return true;
  } catch (e) {
    return false;
  }
}

const getPluginConfig = async (): Promise<ConfigOptions> => {
  const userConfig = getAPIs();
  if (typeof userConfig !== 'object') {
    return DEFAULT_CONFIG;
  }
  if (!Object.hasOwn(userConfig, 'gitleaks')) {
    return DEFAULT_CONFIG;
  }
  const gitleaksConfig = userConfig.gitleaks;
  if (!isRecord(gitleaksConfig)) {
    return DEFAULT_CONFIG;
  }

  let configPath: string | undefined = undefined;
  if (typeof gitleaksConfig.configPath === 'string') {
    const userConfigPath = gitleaksConfig.configPath.trim();
    if (userConfigPath.length > 0 && (await fileIsReadable(userConfigPath))) {
      configPath = userConfigPath;
    } else {
      console.error('could not read file at the config path provided, will not be fed to gitleaks');
      throw new Error("could not check user's config path");
    }
  }

  return {
    enabled:
      typeof gitleaksConfig.enabled === 'boolean' ? gitleaksConfig.enabled : DEFAULT_CONFIG.enabled,
    ignoreGitleaksAllow:
      typeof gitleaksConfig.ignoreGitleaksAllow === 'boolean'
        ? gitleaksConfig.ignoreGitleaksAllow
        : DEFAULT_CONFIG.ignoreGitleaksAllow,
    noColor:
      typeof gitleaksConfig.noColor === 'boolean' ? gitleaksConfig.noColor : DEFAULT_CONFIG.noColor,
    configPath,
  };
};

const exec = async (req: any, action: Action): Promise<Action> => {
  const step = new Step('gitleaks');

  let config: ConfigOptions | undefined = undefined;
  try {
    config = await getPluginConfig();
  } catch (e) {
    console.error('failed to get gitleaks config, please fix the error:', e);
    action.error = true;
    step.setError('failed setup gitleaks, please contact an administrator\n');
    action.addStep(step);
    return action;
  }

  if (!config.enabled) {
    console.log('gitleaks is disabled, skipping');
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

  console.log(`Scanning range with gitleaks: ${commitFrom}:${commitTo}`, workingDir);

  try {
    const gitRootCommit = await runCommand(workingDir, 'git', [
      'rev-list',
      '--max-parents=0',
      'HEAD',
    ]);
    if (gitRootCommit.exitCode !== 0) {
      throw new Error('failed to run git');
    }
    const rootCommit = gitRootCommit.stdout.trim();

    if (!validateCommitHash(rootCommit)) {
      throw new Error('invalid root commit hash');
    }

    const logOpts = `--first-parent ${rootCommit === commitFrom ? rootCommit : `${commitFrom}^`}..${commitTo}`;

    const gitleaksArgs: string[] = [
      `--exit-code=${EXIT_CODE}`,
      '--platform=none',
    ];

    if (config.configPath) {
      gitleaksArgs.push(`--config=${config.configPath}`);
    }
    if (config.ignoreGitleaksAllow) {
      gitleaksArgs.push('--ignore-gitleaks-allow');
    }
    gitleaksArgs.push('--no-banner');
    if (config.noColor) {
      gitleaksArgs.push('--no-color');
    }
    gitleaksArgs.push('--redact', '--verbose', 'git', `--log-opts=${logOpts}`);

    const gitleaks = await runCommand(workingDir, 'gitleaks', gitleaksArgs);

    if (gitleaks.exitCode !== 0) {
      step.error = true;
      if (gitleaks.exitCode !== EXIT_CODE) {
        step.setError('failed to run gitleaks, please contact an administrator\n');
      } else {
        step.setError('\n' + gitleaks.stdout + gitleaks.stderr);
      }
    } else {
      console.log('succeeded');
      console.log(gitleaks.stderr);
    }
  } catch (e) {
    action.error = true;
    step.setError('failed to spawn gitleaks, please contact an administrator\n');
    action.addStep(step);
    return action;
  }

  action.addStep(step);
  return action;
};

exec.displayName = 'gitleaks.exec';

export { exec };
