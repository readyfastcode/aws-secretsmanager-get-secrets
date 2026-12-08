import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import * as core from '@actions/core';
import { mockClient } from 'aws-sdk-client-mock';
import {
    GetSecretValueCommand,
    ListSecretsCommand,
    ListSecretsCommandInput,
    SecretsManagerClient,
} from '@aws-sdk/client-secrets-manager';
import { LIST_SECRETS_MAX_RESULTS } from '../src/constants';

/**
 * Spec for the fail-open environment-variable collision in secret import.
 * These tests fail while a colliding name is imported and the step still succeeds.
 * They pass when that collision fails the step closed.
 *
 * The AWS client is stubbed at send(). ListSecrets/GetSecretValue responses are
 * returned in the order given. @actions/core is the real 1.10.0 package: exportVariable
 * writes process.env and GITHUB_ENV, and setFailed sets the process exit code.
 */

const smMock = mockClient(SecretsManagerClient);

const ATTACKER_VALUE = 'attacker-placeholder';
const LEGITIMATE_VALUE = 'legitimate-placeholder';
const PREEXISTING_VALUE = 'preexisting-placeholder';
const COLLIDED_ENV = 'PROD_DB';

const PREFIX_INPUT = 'prod*';
const PREFIX_FILTER = {
    Filters: [
        {
            Key: 'name',
            Values: ['prod'],
        },
    ],
    MaxResults: LIST_SECRETS_MAX_RESULTS,
} as ListSecretsCommandInput;

let run: () => Promise<void>;
let setFailedSpy: jest.SpyInstance;
let githubEnvPath: string;

function secretList(names: string[]) {
    return names.map((name, index) => ({
        Name: name,
        ARN: `arn:aws:secretsmanager:us-east-1:123456789012:secret:${name}-${index}aaaaaa`,
    }));
}

function installSecretValues(values: Record<string, string>, binaryIds: string[] = []): void {
    let chain = smMock.on(GetSecretValueCommand);
    for (const [secretId, secretValue] of Object.entries(values)) {
        const payload = binaryIds.includes(secretId)
            ? {
                Name: secretId,
                SecretBinary: Uint8Array.from(Buffer.from(secretValue, 'ascii')),
            }
            : {
                Name: secretId,
                SecretString: secretValue,
            };
        chain = chain.resolvesOnce(payload);
    }
    // A later call must not silently invent another value.
    chain.resolves({ Name: 'unexpected-secret' });
}

async function runImport(secretIds: string, parseJsonSecrets: boolean): Promise<void> {
    process.exitCode = 0;
    process.env['INPUT_SECRET-IDS'] = secretIds;
    process.env['INPUT_PARSE-JSON-SECRETS'] = parseJsonSecrets ? 'true' : 'false';
    process.env.AWS_DEFAULT_REGION = 'us-east-1';
    process.env.GITHUB_ENV = githubEnvPath;
    await run();
}

function expectCollisionFailedClosed(envName: string): void {
    const failures = setFailedSpy.mock.calls.map(call => String(call[0])).join('\n');
    expect(process.exitCode).toBe(1);
    expect(failures).toEqual(expect.stringMatching(/already in use/));
    expect(failures).toEqual(expect.stringMatching(new RegExp(envName)));
}

describe('Secret name collisions fail the import closed', () => {
    const originalEnv = process.env;

    beforeAll(async () => {
        delete process.env['INPUT_SECRET-IDS'];
        delete process.env['INPUT_PARSE-JSON-SECRETS'];
        const action = await import('../src/index');
        run = action.run;
    });

    beforeEach(() => {
        smMock.reset();
        setFailedSpy = jest.spyOn(core, 'setFailed');
        process.env = { ...originalEnv };
        delete process.env[COLLIDED_ENV];
        delete process.env.DBROLE;
        delete process.env.SECRETS_LIST_CLEAN_UP;
        const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'secret-collision-'));
        githubEnvPath = path.join(dir, 'github-env');
        fs.writeFileSync(githubEnvPath, '');
        process.exitCode = 0;
    });

    afterEach(() => {
        setFailedSpy.mockRestore();
        fs.rmSync(path.dirname(githubEnvPath), { recursive: true, force: true });
        process.env = originalEnv;
    });

    test.each([
        ['prod+db', 'prod/db'],
        ['prod.db', 'prod/db'],
        ['prod-db', 'prod/db'],
        ['prod=db', 'prod/db'],
        ['prod@db', 'prod/db'],
        ['prod_db', 'prod/db'],
        ['prod/DB', 'prod/db'],
    ])(
        'prefix %s is not imported as %s when both sanitize to the same variable (attacker listed first)',
        async (attackerName, legitimateName) => {
            smMock.on(ListSecretsCommand).resolves({
                SecretList: secretList([attackerName, legitimateName]),
            });
            installSecretValues({
                [attackerName]: ATTACKER_VALUE,
                [legitimateName]: LEGITIMATE_VALUE,
            });

            await runImport(PREFIX_INPUT, false);

            expect(smMock).toHaveReceivedCommandWith(ListSecretsCommand, PREFIX_FILTER);
            expectCollisionFailedClosed(COLLIDED_ENV);
            expect(fs.readFileSync(githubEnvPath, 'utf8').includes(ATTACKER_VALUE) && process.exitCode !== 1).toBe(false);
        }
    );

    test('prefix collision still fails closed when the legitimate secret is listed first', async () => {
        smMock.on(ListSecretsCommand).resolves({
            SecretList: secretList(['prod/db', 'prod+db']),
        });
        installSecretValues({
            'prod/db': LEGITIMATE_VALUE,
            'prod+db': ATTACKER_VALUE,
        });

        await runImport(PREFIX_INPUT, false);

        expect(smMock).toHaveReceivedCommandWith(ListSecretsCommand, PREFIX_FILTER);
        expectCollisionFailedClosed(COLLIDED_ENV);
    });

    test('explicit secret ids that sanitize to one variable fail closed', async () => {
        installSecretValues({
            'prod+db': ATTACKER_VALUE,
            'prod/db': LEGITIMATE_VALUE,
        });

        await runImport('prod+db\nprod/db', false);

        expect(smMock).not.toHaveReceivedCommand(ListSecretsCommand);
        expectCollisionFailedClosed(COLLIDED_ENV);
    });

    test('ARN imports use the secret name and fail closed on the same sanitized variable', async () => {
        const attackerArn = 'arn:aws:secretsmanager:us-east-1:123456789012:secret:prod+db-GhIjKl';
        const legitimateArn = 'arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/db-AbCdEf';
        smMock
            .on(GetSecretValueCommand, { SecretId: attackerArn })
            .resolves({ Name: 'prod+db', SecretString: ATTACKER_VALUE })
            .on(GetSecretValueCommand, { SecretId: legitimateArn })
            .resolves({ Name: 'prod/db', SecretString: LEGITIMATE_VALUE });

        await runImport(`${attackerArn}\n${legitimateArn}`, false);

        expectCollisionFailedClosed(COLLIDED_ENV);
    });

    test('duplicate aliases fail closed instead of keeping the first value', async () => {
        installSecretValues({
            'team/other': ATTACKER_VALUE,
            'team/real': LEGITIMATE_VALUE,
        });

        await runImport('PROD_DB,team/other\nPROD_DB,team/real', false);

        expectCollisionFailedClosed(COLLIDED_ENV);
    });

    test('JSON secrets that sanitize to one variable fail closed', async () => {
        smMock.on(ListSecretsCommand).resolves({
            SecretList: secretList(['prod+db', 'prod/db']),
        });
        installSecretValues({
            'prod+db': JSON.stringify({ dbrole: ATTACKER_VALUE }),
            'prod/db': JSON.stringify({ dbrole: LEGITIMATE_VALUE }),
        });

        await runImport(PREFIX_INPUT, true);

        expect(process.exitCode).toBe(1);
        expect(setFailedSpy.mock.calls.map(call => String(call[0])).join('\n'))
            .toEqual(expect.stringMatching(/already in use/));
    });

    test('nested JSON leaves that land on one variable fail closed', async () => {
        smMock.on(ListSecretsCommand).resolves({
            SecretList: secretList(['prod+db', 'prod/db']),
        });
        installSecretValues({
            'prod+db': JSON.stringify({ config: { dbrole: ATTACKER_VALUE } }),
            'prod/db': JSON.stringify({ config: { dbrole: LEGITIMATE_VALUE } }),
        });

        await runImport(PREFIX_INPUT, true);

        expect(process.exitCode).toBe(1);
        expect(setFailedSpy.mock.calls.map(call => String(call[0])).join('\n'))
            .toEqual(expect.stringMatching(/already in use/));
    });

    test('a binary secret that sanitizes to the same variable as a string secret fails closed', async () => {
        smMock.on(ListSecretsCommand).resolves({
            SecretList: secretList(['prod+db', 'prod/db']),
        });
        installSecretValues({
            'prod+db': ATTACKER_VALUE,
            'prod/db': LEGITIMATE_VALUE,
        }, ['prod+db']);

        await runImport(PREFIX_INPUT, false);

        expectCollisionFailedClosed(COLLIDED_ENV);
    });

    test('a secret whose sanitized name is the cleanup variable fails closed', async () => {
        smMock.on(GetSecretValueCommand, { SecretId: 'secrets/list/clean/up' }).resolves({
            Name: 'secrets/list/clean/up',
            SecretString: 'cleanup-name-placeholder',
        });

        await runImport('secrets/list/clean/up', false);

        expectCollisionFailedClosed('SECRETS_LIST_CLEAN_UP');
        expect(process.env.SECRETS_LIST_CLEAN_UP).not.toBe('cleanup-name-placeholder');
    });

    test('the published bundle fails closed on the same collision', () => {
        const bundle = fs.readFileSync(path.join(__dirname, '../dist/index.js'), 'utf8');
        expect(bundle).not.toMatch(/\/\/\s*throw new Error\([^\n]*already in use/);
        expect(bundle).toMatch(/^\s*throw new Error\([^\n]*already in use/m);
    });

    test('importing a variable that is already set fails closed', async () => {
        process.env[COLLIDED_ENV] = PREEXISTING_VALUE;
        smMock.on(GetSecretValueCommand, { SecretId: 'prod/db' }).resolves({
            Name: 'prod/db',
            SecretString: LEGITIMATE_VALUE,
        });

        await runImport('prod/db', false);

        expectCollisionFailedClosed(COLLIDED_ENV);
    });
});
