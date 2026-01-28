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

describe('detectSecrets', () => {
  describe('exec', () => {
    let exec: any;
    let action: Action;
    let req: any;
    let stepSpy: any;
    let logStub: any;
    let errorStub: any;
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

      const detectSecretsModule = await import(
        '../../src/proxy/processors/push-action/detectSecrets'
      );
      exec = detectSecretsModule.exec;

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
        'failed to setup detect-secrets, please contact an administrator\n',
      );
      expect(errorStub).toHaveBeenCalledWith('failed to get detect-secrets config:', expect.any(Error));
    });

    it('should skip scanning when plugin is disabled', async () => {
      vi.mocked(getAPIs).mockReturnValue({ detectSecrets: { enabled: false } });

      const result = await exec(req, action);

      expect(result.error).toBe(false);
      expect(result.steps).toHaveLength(1);
      expect(result.steps[0].error).toBe(false);
      expect(logStub).toHaveBeenCalledWith('detect-secrets is disabled, skipping');
    });

    it('should skip scanning when detectSecrets config is missing', async () => {
      vi.mocked(getAPIs).mockReturnValue({});

      const result = await exec(req, action);

      expect(result.error).toBe(false);
      expect(result.steps).toHaveLength(1);
      expect(result.steps[0].error).toBe(false);
      expect(logStub).toHaveBeenCalledWith('detect-secrets is disabled, skipping');
    });

    it('should handle invalid commit hashes', async () => {
      vi.mocked(getAPIs).mockReturnValue({ detectSecrets: { enabled: true } });
      action.commitFrom = 'invalid!hash';

      const result = await exec(req, action);

      expect(result.error).toBe(true);
      expect(result.steps).toHaveLength(1);
      expect(stepSpy).toHaveBeenCalledWith('Invalid commit hashes detected');
    });

    it('should handle invalid repository path', async () => {
      vi.mocked(getAPIs).mockReturnValue({ detectSecrets: { enabled: true } });
      const securityUtils = await import('../../src/proxy/processors/push-action/securityUtils');
      vi.mocked(securityUtils.sanitizeRepoPath).mockReturnValue(null);

      const result = await exec(req, action);

      expect(result.error).toBe(true);
      expect(result.steps).toHaveLength(1);
      expect(stepSpy).toHaveBeenCalledWith('Invalid repository path detected');
    });

    it('should handle successful scan with no findings', async () => {
      vi.mocked(getAPIs).mockReturnValue({ detectSecrets: { enabled: true } });
      vi.mocked(runCommand)
        .mockResolvedValueOnce({ exitCode: 0, stdout: 'file1.ts\nfile2.ts\n', stderr: '' })
        .mockResolvedValueOnce({ exitCode: 0, stdout: '', stderr: '' });
      vi.mocked(filterExistingFiles).mockResolvedValue(['file1.ts', 'file2.ts']);

      const result = await exec(req, action);

      expect(result.error).toBe(false);
      expect(result.steps).toHaveLength(1);
      expect(result.steps[0].error).toBe(false);
      expect(logStub).toHaveBeenCalledWith('detect-secrets scan succeeded');
    });

    it('should handle scan with findings (secrets detected)', async () => {
      vi.mocked(getAPIs).mockReturnValue({ detectSecrets: { enabled: true } });
      vi.mocked(runCommand)
        .mockResolvedValueOnce({ exitCode: 0, stdout: 'file1.ts\n', stderr: '' })
        .mockResolvedValueOnce({
          exitCode: 1,
          stdout: 'Secret detected in file1.ts:10',
          stderr: '',
        });
      vi.mocked(filterExistingFiles).mockResolvedValue(['file1.ts']);

      const result = await exec(req, action);

      expect(result.steps).toHaveLength(1);
      expect(result.steps[0].error).toBe(true);
      expect(result.error).toBe(true);
      expect(stepSpy).toHaveBeenCalledWith(
        '\ndetect-secrets found potential secrets:\nSecret detected in file1.ts:10',
      );
    });

    it('should handle detect-secrets execution failure', async () => {
      vi.mocked(getAPIs).mockReturnValue({ detectSecrets: { enabled: true } });
      vi.mocked(runCommand)
        .mockResolvedValueOnce({ exitCode: 0, stdout: 'file1.ts\n', stderr: '' })
        .mockResolvedValueOnce({ exitCode: 2, stdout: '', stderr: 'Command failed' });
      vi.mocked(filterExistingFiles).mockResolvedValue(['file1.ts']);

      const result = await exec(req, action);

      expect(result.steps).toHaveLength(1);
      expect(result.steps[0].error).toBe(true);
      expect(result.error).toBe(true);
      expect(stepSpy).toHaveBeenCalledWith(
        'failed to run detect-secrets, please contact an administrator\n',
      );
    });

    it('should handle git diff failure', async () => {
      vi.mocked(getAPIs).mockReturnValue({ detectSecrets: { enabled: true } });
      vi.mocked(runCommand).mockResolvedValueOnce({
        exitCode: 1,
        stdout: '',
        stderr: 'git error',
      });

      const result = await exec(req, action);

      expect(result.error).toBe(true);
      expect(result.steps).toHaveLength(1);
      expect(result.steps[0].error).toBe(true);
    });

    it('should skip scan when no files changed', async () => {
      vi.mocked(getAPIs).mockReturnValue({ detectSecrets: { enabled: true } });
      vi.mocked(runCommand).mockResolvedValueOnce({ exitCode: 0, stdout: '', stderr: '' });
      vi.mocked(filterExistingFiles).mockResolvedValue([]);

      const result = await exec(req, action);

      expect(result.error).toBe(false);
      expect(result.steps).toHaveLength(1);
      expect(result.steps[0].error).toBe(false);
      expect(logStub).toHaveBeenCalledWith('no files changed, skipping detect-secrets scan');
    });

    it('should handle spawn failure', async () => {
      vi.mocked(getAPIs).mockReturnValue({ detectSecrets: { enabled: true } });
      vi.mocked(runCommand).mockRejectedValueOnce(new Error('Spawn error'));

      const result = await exec(req, action);

      expect(result.error).toBe(true);
      expect(result.steps).toHaveLength(1);
      expect(result.steps[0].error).toBe(true);
      expect(stepSpy).toHaveBeenCalledWith(
        'failed to spawn detect-secrets, please contact an administrator\n',
      );
    });

    it('should handle excludeLines config option', async () => {
      vi.mocked(getAPIs).mockReturnValue({
        detectSecrets: { enabled: true, excludeLines: 'pragma_allowlist' },
      });
      vi.mocked(runCommand)
        .mockResolvedValueOnce({ exitCode: 0, stdout: 'file1.ts\n', stderr: '' })
        .mockResolvedValueOnce({ exitCode: 0, stdout: '', stderr: '' });
      vi.mocked(filterExistingFiles).mockResolvedValue(['file1.ts']);

      const result = await exec(req, action);

      expect(result.error).toBe(false);
      expect(vi.mocked(runCommand).mock.calls[1][2]).toContain('--exclude-lines');
      expect(vi.mocked(runCommand).mock.calls[1][2]).toContain('pragma_allowlist');
    });

    it('should handle excludeFiles config option', async () => {
      vi.mocked(getAPIs).mockReturnValue({
        detectSecrets: { enabled: true, excludeFiles: 'test\\.ts' },
      });
      vi.mocked(runCommand)
        .mockResolvedValueOnce({ exitCode: 0, stdout: 'file1.ts\n', stderr: '' })
        .mockResolvedValueOnce({ exitCode: 0, stdout: '', stderr: '' });
      vi.mocked(filterExistingFiles).mockResolvedValue(['file1.ts']);

      const result = await exec(req, action);

      expect(result.error).toBe(false);
      expect(vi.mocked(runCommand).mock.calls[1][2]).toContain('--exclude-files');
    });

    it('should handle excludeSecrets config option', async () => {
      vi.mocked(getAPIs).mockReturnValue({
        detectSecrets: { enabled: true, excludeSecrets: 'EXAMPLE' },
      });
      vi.mocked(runCommand)
        .mockResolvedValueOnce({ exitCode: 0, stdout: 'file1.ts\n', stderr: '' })
        .mockResolvedValueOnce({ exitCode: 0, stdout: '', stderr: '' });
      vi.mocked(filterExistingFiles).mockResolvedValue(['file1.ts']);

      const result = await exec(req, action);

      expect(result.error).toBe(false);
      expect(vi.mocked(runCommand).mock.calls[1][2]).toContain('--exclude-secrets');
    });

    it('should handle invalid config types gracefully', async () => {
      vi.mocked(getAPIs).mockReturnValue({ detectSecrets: 'invalid' as any });

      const result = await exec(req, action);

      expect(result.error).toBe(false);
      expect(result.steps).toHaveLength(1);
      expect(logStub).toHaveBeenCalledWith('detect-secrets is disabled, skipping');
    });

    it('should handle non-object userConfig (string)', async () => {
      vi.mocked(getAPIs).mockReturnValue('invalid-string' as any);

      const result = await exec(req, action);

      expect(result.error).toBe(false);
      expect(result.steps).toHaveLength(1);
      expect(logStub).toHaveBeenCalledWith('detect-secrets is disabled, skipping');
    });

    it('should handle null userConfig as error', async () => {
      vi.mocked(getAPIs).mockReturnValue(null as any);

      const result = await exec(req, action);

      expect(result.error).toBe(true);
      expect(result.steps).toHaveLength(1);
    });
  });
});
