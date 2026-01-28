import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { Action, Step } from '../../src/proxy/actions';

vi.mock('../../src/config', async (importOriginal) => {
  const actual: any = await importOriginal();
  return {
    ...actual,
    getAPIs: vi.fn(),
  };
});

vi.mock('../../src/proxy/processors/push-action/securityUtils', async (importOriginal) => {
  const actual: any = await importOriginal();
  return {
    ...actual,
    runCommand: vi.fn(),
    filterExistingFiles: vi.fn(),
    sanitizeRepoPath: vi.fn(),
  };
});

describe('gitSecrets', () => {
  describe('exec', () => {
    let exec: any;
    let action: Action;
    let req: any;
    let stepSpy: any;
    let logStub: any;
    let errorStub: any;
    let warnStub: any;
    let getAPIs: any;
    let runCommand: any;
    let filterExistingFiles: any;

    beforeEach(async () => {
      vi.clearAllMocks();

      const configModule = await import('../../src/config');
      getAPIs = configModule.getAPIs;

      const securityUtils = await import('../../src/proxy/processors/push-action/securityUtils');
      runCommand = securityUtils.runCommand;
      filterExistingFiles = securityUtils.filterExistingFiles;
      const sanitizeRepoPath = securityUtils.sanitizeRepoPath;
      vi.mocked(sanitizeRepoPath).mockReturnValue('/tmp/test-repo');

      logStub = vi.spyOn(console, 'log').mockImplementation(() => {});
      errorStub = vi.spyOn(console, 'error').mockImplementation(() => {});
      warnStub = vi.spyOn(console, 'warn').mockImplementation(() => {});

      const gitSecretsModule = await import('../../src/proxy/processors/push-action/gitSecrets');
      exec = gitSecretsModule.exec;

      req = {};
      action = new Action('1234567890', 'push', 'POST', 1234567890, 'test/repo.git');
      action.proxyGitPath = '/tmp';
      action.repoName = 'test-repo';
      action.commitFrom = 'abc1234';
      action.commitTo = 'def5678';

      stepSpy = vi.spyOn(Step.prototype, 'setError');
    });

    afterEach(() => {
      vi.restoreAllMocks();
    });

    it('should handle config loading failure', async () => {
      vi.mocked(getAPIs).mockImplementation(() => {
        throw new Error('Config error');
      });

      const result = await exec(req, action);

      expect(result.error).toBe(true);
      expect(result.steps).toHaveLength(1);
      expect(result.steps[0].error).toBe(true);
      expect(stepSpy).toHaveBeenCalledWith(
        'failed to setup git-secrets, please contact an administrator\n',
      );
      expect(errorStub).toHaveBeenCalledWith('failed to get git-secrets config:', expect.any(Error));
    });

    it('should skip scanning when plugin is disabled', async () => {
      vi.mocked(getAPIs).mockReturnValue({ gitSecrets: { enabled: false } });

      const result = await exec(req, action);

      expect(result.error).toBe(false);
      expect(result.steps).toHaveLength(1);
      expect(result.steps[0].error).toBe(false);
      expect(logStub).toHaveBeenCalledWith('git-secrets is disabled, skipping');
    });

    it('should skip scanning when gitSecrets config is missing', async () => {
      vi.mocked(getAPIs).mockReturnValue({});

      const result = await exec(req, action);

      expect(result.error).toBe(false);
      expect(result.steps).toHaveLength(1);
      expect(result.steps[0].error).toBe(false);
      expect(logStub).toHaveBeenCalledWith('git-secrets is disabled, skipping');
    });

    it('should handle invalid commit hashes', async () => {
      vi.mocked(getAPIs).mockReturnValue({ gitSecrets: { enabled: true } });
      action.commitFrom = 'invalid!hash';

      const result = await exec(req, action);

      expect(result.error).toBe(true);
      expect(result.steps).toHaveLength(1);
      expect(stepSpy).toHaveBeenCalledWith('Invalid commit hashes detected');
    });

    it('should handle invalid repository path', async () => {
      vi.mocked(getAPIs).mockReturnValue({ gitSecrets: { enabled: true } });
      const securityUtils = await import('../../src/proxy/processors/push-action/securityUtils');
      vi.mocked(securityUtils.sanitizeRepoPath).mockReturnValue(null);

      const result = await exec(req, action);

      expect(result.error).toBe(true);
      expect(result.steps).toHaveLength(1);
      expect(stepSpy).toHaveBeenCalledWith('Invalid repository path detected');
    });

    it('should handle successful scan with no findings', async () => {
      vi.mocked(getAPIs).mockReturnValue({ gitSecrets: { enabled: true } });
      vi.mocked(runCommand)
        .mockResolvedValueOnce({ exitCode: 0, stdout: '', stderr: '' }) // git secrets --install
        .mockResolvedValueOnce({ exitCode: 0, stdout: '', stderr: '' }) // git secrets --register-aws
        .mockResolvedValueOnce({ exitCode: 0, stdout: 'file1.ts\nfile2.ts\n', stderr: '' }) // git diff
        .mockResolvedValueOnce({ exitCode: 0, stdout: '', stderr: '' }); // git secrets --scan
      vi.mocked(filterExistingFiles).mockResolvedValue(['file1.ts', 'file2.ts']);

      const result = await exec(req, action);

      expect(result.error).toBe(false);
      expect(result.steps).toHaveLength(1);
      expect(result.steps[0].error).toBe(false);
      expect(logStub).toHaveBeenCalledWith('git-secrets scan succeeded');
    });

    it('should handle scan with findings (secrets detected)', async () => {
      vi.mocked(getAPIs).mockReturnValue({ gitSecrets: { enabled: true } });
      vi.mocked(runCommand)
        .mockResolvedValueOnce({ exitCode: 0, stdout: '', stderr: '' }) // git secrets --install
        .mockResolvedValueOnce({ exitCode: 0, stdout: '', stderr: '' }) // git secrets --register-aws
        .mockResolvedValueOnce({ exitCode: 0, stdout: 'file1.ts\n', stderr: '' }) // git diff
        .mockResolvedValueOnce({
          exitCode: 1,
          stdout: 'file1.ts:10:AWS_SECRET_KEY=xxx',
          stderr: '',
        }); // git secrets --scan
      vi.mocked(filterExistingFiles).mockResolvedValue(['file1.ts']);

      const result = await exec(req, action);

      expect(result.steps).toHaveLength(1);
      expect(result.steps[0].error).toBe(true);
      expect(result.error).toBe(true);
      expect(stepSpy).toHaveBeenCalledWith(
        '\ngit-secrets found potential secrets:\nfile1.ts:10:AWS_SECRET_KEY=xxx',
      );
    });

    it('should handle git secrets install failure', async () => {
      vi.mocked(getAPIs).mockReturnValue({ gitSecrets: { enabled: true } });
      vi.mocked(runCommand).mockResolvedValueOnce({
        exitCode: 1,
        stdout: '',
        stderr: 'Install failed',
      });

      const result = await exec(req, action);

      expect(result.error).toBe(true);
      expect(result.steps).toHaveLength(1);
      expect(result.steps[0].error).toBe(true);
    });

    it('should continue when AWS pattern registration fails', async () => {
      vi.mocked(getAPIs).mockReturnValue({ gitSecrets: { enabled: true, registerAws: true } });
      vi.mocked(runCommand)
        .mockResolvedValueOnce({ exitCode: 0, stdout: '', stderr: '' }) // git secrets --install
        .mockResolvedValueOnce({ exitCode: 1, stdout: '', stderr: 'AWS register failed' }) // git secrets --register-aws
        .mockResolvedValueOnce({ exitCode: 0, stdout: 'file1.ts\n', stderr: '' }) // git diff
        .mockResolvedValueOnce({ exitCode: 0, stdout: '', stderr: '' }); // git secrets --scan
      vi.mocked(filterExistingFiles).mockResolvedValue(['file1.ts']);

      const result = await exec(req, action);

      expect(result.error).toBe(false);
      expect(warnStub).toHaveBeenCalledWith('failed to register AWS patterns, continuing...');
    });

    it('should skip AWS registration when registerAws is false', async () => {
      vi.mocked(getAPIs).mockReturnValue({ gitSecrets: { enabled: true, registerAws: false } });
      vi.mocked(runCommand)
        .mockResolvedValueOnce({ exitCode: 0, stdout: '', stderr: '' }) // git secrets --install
        .mockResolvedValueOnce({ exitCode: 0, stdout: 'file1.ts\n', stderr: '' }) // git diff
        .mockResolvedValueOnce({ exitCode: 0, stdout: '', stderr: '' }); // git secrets --scan
      vi.mocked(filterExistingFiles).mockResolvedValue(['file1.ts']);

      const result = await exec(req, action);

      expect(result.error).toBe(false);
      expect(vi.mocked(runCommand)).toHaveBeenCalledTimes(3);
    });

    it('should handle custom patterns', async () => {
      vi.mocked(getAPIs).mockReturnValue({
        gitSecrets: { enabled: true, registerAws: false, customPatterns: ['MY_SECRET_.*'] },
      });
      vi.mocked(runCommand)
        .mockResolvedValueOnce({ exitCode: 0, stdout: '', stderr: '' }) // git secrets --install
        .mockResolvedValueOnce({ exitCode: 0, stdout: '', stderr: '' }) // git secrets --add (custom pattern)
        .mockResolvedValueOnce({ exitCode: 0, stdout: 'file1.ts\n', stderr: '' }) // git diff
        .mockResolvedValueOnce({ exitCode: 0, stdout: '', stderr: '' }); // git secrets --scan
      vi.mocked(filterExistingFiles).mockResolvedValue(['file1.ts']);

      const result = await exec(req, action);

      expect(result.error).toBe(false);
      expect(vi.mocked(runCommand)).toHaveBeenCalledWith(
        expect.any(String),
        'git',
        ['secrets', '--add', 'MY_SECRET_.*'],
      );
    });

    it('should handle allowed patterns', async () => {
      vi.mocked(getAPIs).mockReturnValue({
        gitSecrets: { enabled: true, registerAws: false, allowedPatterns: ['EXAMPLE_.*'] },
      });
      vi.mocked(runCommand)
        .mockResolvedValueOnce({ exitCode: 0, stdout: '', stderr: '' }) // git secrets --install
        .mockResolvedValueOnce({ exitCode: 0, stdout: '', stderr: '' }) // git secrets --add --allowed
        .mockResolvedValueOnce({ exitCode: 0, stdout: 'file1.ts\n', stderr: '' }) // git diff
        .mockResolvedValueOnce({ exitCode: 0, stdout: '', stderr: '' }); // git secrets --scan
      vi.mocked(filterExistingFiles).mockResolvedValue(['file1.ts']);

      const result = await exec(req, action);

      expect(result.error).toBe(false);
      expect(vi.mocked(runCommand)).toHaveBeenCalledWith(
        expect.any(String),
        'git',
        ['secrets', '--add', '--allowed', 'EXAMPLE_.*'],
      );
    });

    it('should warn when custom pattern addition fails', async () => {
      vi.mocked(getAPIs).mockReturnValue({
        gitSecrets: { enabled: true, registerAws: false, customPatterns: ['BAD_PATTERN'] },
      });
      vi.mocked(runCommand)
        .mockResolvedValueOnce({ exitCode: 0, stdout: '', stderr: '' }) // git secrets --install
        .mockResolvedValueOnce({ exitCode: 1, stdout: '', stderr: 'Pattern failed' }) // git secrets --add fails
        .mockResolvedValueOnce({ exitCode: 0, stdout: 'file1.ts\n', stderr: '' }) // git diff
        .mockResolvedValueOnce({ exitCode: 0, stdout: '', stderr: '' }); // git secrets --scan
      vi.mocked(filterExistingFiles).mockResolvedValue(['file1.ts']);

      const result = await exec(req, action);

      expect(result.error).toBe(false);
      expect(warnStub).toHaveBeenCalledWith('failed to add custom pattern: BAD_PATTERN');
    });

    it('should skip scan when no files changed', async () => {
      vi.mocked(getAPIs).mockReturnValue({ gitSecrets: { enabled: true } });
      vi.mocked(runCommand)
        .mockResolvedValueOnce({ exitCode: 0, stdout: '', stderr: '' }) // git secrets --install
        .mockResolvedValueOnce({ exitCode: 0, stdout: '', stderr: '' }) // git secrets --register-aws
        .mockResolvedValueOnce({ exitCode: 0, stdout: '', stderr: '' }); // git diff (no files)
      vi.mocked(filterExistingFiles).mockResolvedValue([]);

      const result = await exec(req, action);

      expect(result.error).toBe(false);
      expect(result.steps).toHaveLength(1);
      expect(result.steps[0].error).toBe(false);
      expect(logStub).toHaveBeenCalledWith('no files changed, skipping git-secrets scan');
    });

    it('should handle git diff failure', async () => {
      vi.mocked(getAPIs).mockReturnValue({ gitSecrets: { enabled: true } });
      vi.mocked(runCommand)
        .mockResolvedValueOnce({ exitCode: 0, stdout: '', stderr: '' }) // git secrets --install
        .mockResolvedValueOnce({ exitCode: 0, stdout: '', stderr: '' }) // git secrets --register-aws
        .mockResolvedValueOnce({ exitCode: 1, stdout: '', stderr: 'git diff error' }); // git diff fails

      const result = await exec(req, action);

      expect(result.error).toBe(true);
      expect(result.steps).toHaveLength(1);
      expect(result.steps[0].error).toBe(true);
    });

    it('should handle spawn failure', async () => {
      vi.mocked(getAPIs).mockReturnValue({ gitSecrets: { enabled: true } });
      vi.mocked(runCommand).mockRejectedValueOnce(new Error('Spawn error'));

      const result = await exec(req, action);

      expect(result.error).toBe(true);
      expect(result.steps).toHaveLength(1);
      expect(result.steps[0].error).toBe(true);
      expect(stepSpy).toHaveBeenCalledWith(
        'failed to spawn git-secrets, please contact an administrator\n',
      );
    });

    it('should handle invalid config types gracefully', async () => {
      vi.mocked(getAPIs).mockReturnValue({ gitSecrets: 'invalid' as any });

      const result = await exec(req, action);

      expect(result.error).toBe(false);
      expect(result.steps).toHaveLength(1);
      expect(logStub).toHaveBeenCalledWith('git-secrets is disabled, skipping');
    });

    it('should handle non-object userConfig (string)', async () => {
      vi.mocked(getAPIs).mockReturnValue('invalid-string' as any);

      const result = await exec(req, action);

      expect(result.error).toBe(false);
      expect(result.steps).toHaveLength(1);
      expect(logStub).toHaveBeenCalledWith('git-secrets is disabled, skipping');
    });

    it('should handle null userConfig as error', async () => {
      vi.mocked(getAPIs).mockReturnValue(null as any);

      const result = await exec(req, action);

      expect(result.error).toBe(true);
      expect(result.steps).toHaveLength(1);
    });

    it('should sanitize dangerous patterns from customPatterns', async () => {
      vi.mocked(getAPIs).mockReturnValue({
        gitSecrets: {
          enabled: true,
          registerAws: false,
          customPatterns: ['valid_pattern', 'dangerous;rm -rf /'],
        },
      });
      vi.mocked(runCommand)
        .mockResolvedValueOnce({ exitCode: 0, stdout: '', stderr: '' }) // git secrets --install
        .mockResolvedValueOnce({ exitCode: 0, stdout: '', stderr: '' }) // git secrets --add (only valid pattern)
        .mockResolvedValueOnce({ exitCode: 0, stdout: 'file1.ts\n', stderr: '' }) // git diff
        .mockResolvedValueOnce({ exitCode: 0, stdout: '', stderr: '' }); // git secrets --scan
      vi.mocked(filterExistingFiles).mockResolvedValue(['file1.ts']);

      const result = await exec(req, action);

      expect(result.error).toBe(false);
      const addCalls = vi.mocked(runCommand).mock.calls.filter(
        (call) => call[2] && call[2].includes('--add') && !call[2].includes('--allowed'),
      );
      expect(addCalls.length).toBe(1);
      expect(addCalls[0][2]).toContain('valid_pattern');
    });
  });
});
