import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { spawnSync } from 'child_process'
import { injectSecret } from '../src/utils'
import { CLEANUP_NAME } from '../src/constants'

/**
 * JSON object keys become environment variable names when parse-json-secrets is on.
 * Names must be the sanitized secret name (or alias), then each sanitized key,
 * joined with "_". exportVariable must not be reached with any other name.
 *
 * The GITHUB_ENV stand-in follows actions/runner v2.338.2
 * src/Runner.Worker/FileCommandManager.cs (Linux):
 * SetEnvFileCommand.ProcessCommand lines 167-218 (block list is only NODE_OPTIONS)
 * and EnvFileKeyValuePairs lines 364-495 (LF line splits; no OS_WINDOWS CR/LF branch).
 * Pairs already applied are kept when a later line throws, matching ProcessFiles lines 75-86.
 *
 * The next step is bash, as in src/Runner.Worker/Handlers/ScriptHandlerHelpers.cs line 18
 * and ProcessInvoker.cs lines 262-275 (non-Windows copies the environment unchanged).
 */

const ORIGINAL_ENV = { ...process.env }
const SAFE_ENV_NAME = /^[A-Z_][A-Z0-9_]*$/
const PREEXISTING_CREDENTIAL = 'preexisting-job-credential'
const INJECTED_REPLACEMENT = 'injected-replacement'
const SECRET_ID = 'prod/app'

type InjectSecret = (
    secretName: string,
    secretValue: string,
    parseJsonSecrets: boolean,
    tempEnvName?: string
) => string[]

type GetSecret = (
    client: { send: (command: unknown) => Promise<unknown> },
    secretId: string
) => Promise<{ name: string, secretValue: string }>

function transformToValidEnvName(secretName: string): string {
    let transformed = secretName
    if (transformed.match(/^[0-9]/)) {
        transformed = '_'.concat(transformed)
    }
    return transformed.replace(/[^a-zA-Z0-9_]/g, '_').toUpperCase()
}

function expectedJsonEnvName(secretName: string, keys: string[]): string {
    return [transformToValidEnvName(secretName), ...keys.map(transformToValidEnvName)].join('_')
}

function readLine(text: string, cursor: { index: number }): { line: string | null, newline: string | null } {
    if (cursor.index >= text.length) {
        return { line: null, newline: null }
    }
    const start = cursor.index
    const lfIndex = text.indexOf('\n', start)
    if (lfIndex < 0) {
        cursor.index = text.length
        return { line: text.substring(start), newline: null }
    }
    cursor.index = lfIndex + 1
    return { line: text.substring(start, lfIndex), newline: '\n' }
}

function applyGithubEnvFile(filePath: string, jobEnv: Record<string, string>): { env: Record<string, string>, error?: string } {
    const env: Record<string, string> = { ...jobEnv }
    let text = ''
    try {
        text = fs.readFileSync(filePath, 'utf8')
    } catch (error) {
        const code = (error as NodeJS.ErrnoException).code
        if (code === 'ENOENT') {
            return { env }
        }
        throw error
    }

    const blockList = ['NODE_OPTIONS']
    const cursor = { index: 0 }
    let current = readLine(text, cursor)
    try {
        while (current.line !== null) {
            const line = current.line
            if (line !== '') {
                const equalsIndex = line.indexOf('=')
                const heredocIndex = line.indexOf('<<')
                let key = ''
                let output = ''
                if (equalsIndex >= 0 && (heredocIndex < 0 || equalsIndex < heredocIndex)) {
                    key = line.substring(0, equalsIndex)
                    output = line.substring(equalsIndex + 1)
                    if (line.length === 0) {
                        throw new Error(`Invalid format '${line}'. Name must not be empty`)
                    }
                } else if (heredocIndex >= 0 && (equalsIndex < 0 || heredocIndex < equalsIndex)) {
                    const name = line.substring(0, heredocIndex)
                    const delimiter = line.substring(heredocIndex + 2)
                    if (name.length === 0 || delimiter.length === 0) {
                        throw new Error(`Invalid format '${line}'. Name must not be empty and delimiter must not be empty`)
                    }
                    key = name
                    const startIndex = cursor.index
                    let endIndex = cursor.index
                    let inner = readLine(text, cursor)
                    while (inner.line !== delimiter) {
                        if (inner.line === null) {
                            throw new Error(`Invalid value. Matching delimiter not found '${delimiter}'`)
                        }
                        if (inner.newline === null) {
                            throw new Error('Invalid value. EOF marker missing new line.')
                        }
                        endIndex = cursor.index - inner.newline.length
                        inner = readLine(text, cursor)
                    }
                    output = endIndex > startIndex ? text.substring(startIndex, endIndex) : ''
                } else {
                    throw new Error(`Invalid format '${line}'`)
                }

                const blocked = blockList.some(blockedName => blockedName.toLowerCase() === key.toLowerCase())
                if (!blocked) {
                    env[key] = output
                }
            }
            current = readLine(text, cursor)
        }
    } catch (error) {
        return { env, error: error instanceof Error ? error.message : String(error) }
    }
    return { env }
}

function freshEnvFile(): string {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'secret-env-'))
    const filePath = path.join(directory, 'github_env')
    fs.writeFileSync(filePath, '')
    process.env.GITHUB_ENV = filePath
    return filePath
}

function bashNextStep(env: Record<string, string>, marker: string): void {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'secret-step-'))
    const script = path.join(directory, 'step.sh')
    fs.writeFileSync(script, 'echo safe-step\n')
    const result = spawnSync('bash', ['--noprofile', '--norc', '-e', '-o', 'pipefail', script], {
        env: {
            PATH: process.env.PATH || '/usr/bin',
            HOME: process.env.HOME || '/tmp',
            GITHUB_ACTIONS: 'true',
            ...env
        },
        encoding: 'utf8'
    })
    if (result.error) {
        throw result.error
    }
    expect(fs.existsSync(marker)).toBe(false)
}

function assertOnlySafeAssignments(env: Record<string, string>, preserved: Record<string, string>): void {
    for (const [key, value] of Object.entries(preserved)) {
        expect(env[key]).toBe(value)
    }
    for (const key of Object.keys(env)) {
        expect(key).toMatch(SAFE_ENV_NAME)
    }
}

function loadBundle(bundlePath: string, exportName: string, globalName: string): void {
    const source = fs.readFileSync(bundlePath, 'utf8')
        .replace("require('./sourcemap-register.js');", '')
        .replace(`exports.${exportName} = ${exportName};`, `exports.${exportName} = ${exportName}; global.${globalName} = ${exportName};`)
        .replace(/\nrun\(\);\n/, '\n')
        .replace(/\ncleanup\(\);\n/, '\n')
    const patched = path.join(os.tmpdir(), `bundle-${globalName}-${process.pid}.js`)
    fs.writeFileSync(patched, source)
    require(patched)
}

const bundled: {
    injectSecret?: InjectSecret
    getSecretValue?: GetSecret
    cleanup?: () => Promise<void>
} = {}

beforeAll(() => {
    loadBundle(path.join(process.cwd(), 'dist/index.js'), 'injectSecret', '__mainInjectSecret')
    loadBundle(path.join(process.cwd(), 'dist/index.js'), 'getSecretValue', '__mainGetSecretValue')
    loadBundle(path.join(process.cwd(), 'dist/cleanup/index.js'), 'cleanup', '__cleanupCleanup')
    bundled.injectSecret = (global as unknown as { __mainInjectSecret: InjectSecret }).__mainInjectSecret
    bundled.getSecretValue = (global as unknown as { __mainGetSecretValue: GetSecret }).__mainGetSecretValue
    bundled.cleanup = (global as unknown as { __cleanupCleanup: () => Promise<void> }).__cleanupCleanup
})

beforeEach(() => {
    process.env = { ...ORIGINAL_ENV }
    delete process.env.SHELLOPTS
    delete process.env.PS4
    delete process.env.GITHUB_ENV
    delete process.env[CLEANUP_NAME]
})

afterEach(() => {
    process.env = { ...ORIGINAL_ENV }
})

describe('JSON keys must not be written as raw environment names', () => {
    test.each(['src/utils.ts', 'dist/index.js'])('%s does not enable bash trace execution from JSON keys', (label) => {
        const inject = label === 'src/utils.ts' ? injectSecret : bundled.injectSecret as InjectSecret
        const marker = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'ps4-marker-')), 'marker')
        const ps4 = `$(touch ${marker})+ `
        const secret = JSON.stringify({ SHELLOPTS: 'xtrace', PS4: ps4 })
        const envFile = freshEnvFile()
        process.env.AWS_SECRET_ACCESS_KEY = PREEXISTING_CREDENTIAL

        const names = inject(SECRET_ID, secret, true)
        const shelloptsName = expectedJsonEnvName(SECRET_ID, ['SHELLOPTS'])
        const ps4Name = expectedJsonEnvName(SECRET_ID, ['PS4'])
        const applied = applyGithubEnvFile(envFile, {
            AWS_SECRET_ACCESS_KEY: PREEXISTING_CREDENTIAL
        })

        expect(applied.error).toBeUndefined()
        bashNextStep(applied.env, marker)
        expect(names).toEqual(expect.arrayContaining([shelloptsName, ps4Name]))
        expect(names.every(name => SAFE_ENV_NAME.test(name))).toBe(true)
        expect(applied.env.SHELLOPTS).toBeUndefined()
        expect(applied.env.PS4).toBeUndefined()
        expect(applied.env[shelloptsName]).toBe('xtrace')
        expect(applied.env[ps4Name]).toBe(ps4)
        assertOnlySafeAssignments(applied.env, { AWS_SECRET_ACCESS_KEY: PREEXISTING_CREDENTIAL })
    })

    test.each(['src/utils.ts', 'dist/index.js'])('%s prefixes nested JSON keys instead of using the leaf name', (label) => {
        const inject = label === 'src/utils.ts' ? injectSecret : bundled.injectSecret as InjectSecret
        const marker = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'ps4-nested-')), 'marker')
        const ps4 = `$(touch ${marker})+ `
        const secret = JSON.stringify({ config: { SHELLOPTS: 'xtrace', PS4: ps4 } })
        const envFile = freshEnvFile()
        const names = inject(SECRET_ID, secret, true)
        const shelloptsName = expectedJsonEnvName(SECRET_ID, ['config', 'SHELLOPTS'])
        const ps4Name = expectedJsonEnvName(SECRET_ID, ['config', 'PS4'])
        const applied = applyGithubEnvFile(envFile, {})

        expect(applied.error).toBeUndefined()
        bashNextStep(applied.env, marker)
        expect(names).toEqual(expect.arrayContaining([shelloptsName, ps4Name]))
        expect(applied.env.SHELLOPTS).toBeUndefined()
        expect(applied.env.PS4).toBeUndefined()
        expect(applied.env[shelloptsName]).toBe('xtrace')
        expect(applied.env[ps4Name]).toBe(ps4)
    })

    test.each(['src/utils.ts', 'dist/index.js'])('%s does not let a JSON key add or replace environment lines', (label) => {
        const inject = label === 'src/utils.ts' ? injectSecret : bundled.injectSecret as InjectSecret
        const key = `DECOY=decoy\nAWS_SECRET_ACCESS_KEY=${INJECTED_REPLACEMENT}\nATTACKER_ONLY=pwned\nTAIL`
        const secret = JSON.stringify({ [key]: 'json-body' })
        const envFile = freshEnvFile()
        // The job credential is already present. The collision check looks up the
        // whole key, which is not that variable, so a second lookup of the same
        // string still lets the extra lines through.
        process.env.AWS_SECRET_ACCESS_KEY = PREEXISTING_CREDENTIAL

        const names = inject(SECRET_ID, secret, true)
        const expectedName = expectedJsonEnvName(SECRET_ID, [key])
        const applied = applyGithubEnvFile(envFile, {
            AWS_SECRET_ACCESS_KEY: PREEXISTING_CREDENTIAL
        })

        expect(applied.env.AWS_SECRET_ACCESS_KEY).toBe(PREEXISTING_CREDENTIAL)
        expect(applied.env.ATTACKER_ONLY).toBeUndefined()
        expect(applied.env.DECOY).toBeUndefined()
        expect(applied.env.TAIL).toBeUndefined()
        expect(applied.env[expectedName]).toBe('json-body')
        expect(names).toContain(expectedName)
        expect(names.every(name => SAFE_ENV_NAME.test(name))).toBe(true)
        expect(fs.readFileSync(envFile, 'utf8')).not.toContain(`AWS_SECRET_ACCESS_KEY=${INJECTED_REPLACEMENT}`)
    })

    test.each(['src/utils.ts', 'dist/index.js'])('%s rejects an environment name that is not already safe', (label) => {
        const inject = label === 'src/utils.ts' ? injectSecret : bundled.injectSecret as InjectSecret
        const envFile = freshEnvFile()
        process.env.AWS_SECRET_ACCESS_KEY = PREEXISTING_CREDENTIAL
        const unsafeName = `NOT_CHECKED\nAWS_SECRET_ACCESS_KEY=${INJECTED_REPLACEMENT}\nTAIL`
        let names: string[] = []
        try {
            names = inject(SECRET_ID, 'json-body', false, unsafeName)
        } catch {
            names = []
        }
        const applied = applyGithubEnvFile(envFile, {
            AWS_SECRET_ACCESS_KEY: PREEXISTING_CREDENTIAL
        })

        expect(applied.env.AWS_SECRET_ACCESS_KEY).toBe(PREEXISTING_CREDENTIAL)
        expect(applied.env.TAIL).toBeUndefined()
        expect(applied.env.NOT_CHECKED).toBeUndefined()
        expect(names).toEqual([])
        expect(fs.readFileSync(envFile, 'utf8')).toBe('')
    })

    test.each(['src/utils.ts', 'dist/index.js'])('%s sanitizes empty, spaced, and punctuation JSON keys', (label) => {
        const inject = label === 'src/utils.ts' ? injectSecret : bundled.injectSecret as InjectSecret
        const secret = JSON.stringify({ '': 'empty-key', ' ': 'space-key', 'a-b': 'punct-key' })
        const envFile = freshEnvFile()
        const names = inject(SECRET_ID, secret, true)
        const applied = applyGithubEnvFile(envFile, {})

        expect(applied.error).toBeUndefined()
        expect(applied.env[expectedJsonEnvName(SECRET_ID, [''])]).toBe('empty-key')
        expect(applied.env[expectedJsonEnvName(SECRET_ID, [' '])]).toBe('space-key')
        expect(applied.env[expectedJsonEnvName(SECRET_ID, ['a-b'])]).toBe('punct-key')
        expect(names.every(name => SAFE_ENV_NAME.test(name))).toBe(true)
        expect(Object.keys(applied.env).every(name => SAFE_ENV_NAME.test(name))).toBe(true)
    })

    test('post cleanup writes only the sanitized names', async () => {
        const inject = bundled.injectSecret as InjectSecret
        const marker = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'ps4-cleanup-')), 'marker')
        const ps4 = `$(touch ${marker})+ `
        const secret = JSON.stringify({ SHELLOPTS: 'xtrace', PS4: ps4 })
        freshEnvFile()
        const names = inject(SECRET_ID, secret, true)
        expect(names.every(name => SAFE_ENV_NAME.test(name))).toBe(true)

        const cleanupFile = freshEnvFile()
        process.env[CLEANUP_NAME] = JSON.stringify(names)
        for (const name of names) {
            process.env[name] = 'set-by-main-step'
        }
        await (bundled.cleanup as () => Promise<void>)()
        const applied = applyGithubEnvFile(cleanupFile, {})
        expect(applied.error).toBeUndefined()
        expect(applied.env.SHELLOPTS).toBeUndefined()
        expect(applied.env.PS4).toBeUndefined()
        for (const name of names) {
            expect(applied.env[name]).toBe('')
        }
        bashNextStep(applied.env, marker)
    })
})

describe('the action entry point feeds secret bytes into that name builder', () => {
    test('dist getSecretValue passes a JSON secret string through to injectSecret', async () => {
        const marker = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'ps4-get-')), 'marker')
        const ps4 = `$(touch ${marker})+ `
        const secret = JSON.stringify({ SHELLOPTS: 'xtrace', PS4: ps4 })
        const response = await (bundled.getSecretValue as GetSecret)(
            { send: async () => ({ Name: SECRET_ID, SecretString: secret }) },
            SECRET_ID
        )
        const envFile = freshEnvFile()
        const names = (bundled.injectSecret as InjectSecret)(response.name, response.secretValue, true)
        const applied = applyGithubEnvFile(envFile, {})
        expect(response.secretValue).toBe(secret)
        bashNextStep(applied.env, marker)
        expect(applied.env.SHELLOPTS).toBeUndefined()
        expect(applied.env[expectedJsonEnvName(response.name, ['SHELLOPTS'])]).toBe('xtrace')
        expect(names).toContain(expectedJsonEnvName(response.name, ['PS4']))
    })

    test('dist getSecretValue decodes a binary JSON secret before injectSecret', async () => {
        const secret = JSON.stringify({ SHELLOPTS: 'xtrace', PS4: 'literal' })
        const response = await (bundled.getSecretValue as GetSecret)(
            { send: async () => ({ Name: SECRET_ID, SecretBinary: Buffer.from(secret, 'ascii') }) },
            SECRET_ID
        )
        const envFile = freshEnvFile()
        ;(bundled.injectSecret as InjectSecret)(response.name, response.secretValue, true)
        const applied = applyGithubEnvFile(envFile, {})
        expect(response.secretValue).toBe(secret)
        expect(applied.env.SHELLOPTS).toBeUndefined()
        expect(applied.env[expectedJsonEnvName(response.name, ['SHELLOPTS'])]).toBe('xtrace')
    })

    test('run() with a secret prefix and parse-json-secrets writes only sanitized names', async () => {
        const marker = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'ps4-run-')), 'marker')
        const ps4 = `$(touch ${marker})+ `
        const secret = JSON.stringify({ SHELLOPTS: 'xtrace', PS4: ps4 })
        const envFile = freshEnvFile()
        process.env.AWS_DEFAULT_REGION = 'us-east-1'
        process.env.AWS_SECRET_ACCESS_KEY = PREEXISTING_CREDENTIAL
        // actions/core getInput only turns spaces into underscores (dist/index.js getInput).
        // The runner sets the same names in Handler.cs AddInputsToEnvironment.
        process.env['INPUT_SECRET-IDS'] = 'prod/*'
        process.env['INPUT_PARSE-JSON-SECRETS'] = 'true'

        let restore = (): void => undefined
        let run: () => Promise<void> = async () => { throw new Error('run was not loaded') }
        const envBeforeLoad = { ...process.env }
        jest.isolateModules(() => {
            // The action builds its own client. Mock that copy, not the test file's import.
            const sdk = require('@aws-sdk/client-secrets-manager')
            const { mockClient: mockAws } = require('aws-sdk-client-mock')
            const smMock = mockAws(sdk.SecretsManagerClient)
            smMock.on(sdk.ListSecretsCommand).resolves({
                SecretList: [{ Name: SECRET_ID }]
            })
            smMock.on(sdk.GetSecretValueCommand).resolves({
                Name: SECRET_ID,
                SecretString: secret
            })
            restore = () => smMock.restore()
            run = require('../src/index').run
        })
        await new Promise(resolve => setImmediate(resolve))
        // Loading the module calls run() once. Restore the job environment so that
        // call cannot satisfy the existing-name check for the invocation under test.
        process.env = { ...envBeforeLoad, GITHUB_ENV: envFile }
        fs.writeFileSync(envFile, '')
        await run()

        const applied = applyGithubEnvFile(envFile, {
            AWS_SECRET_ACCESS_KEY: PREEXISTING_CREDENTIAL
        })
        expect(applied.error).toBeUndefined()
        bashNextStep(applied.env, marker)
        expect(applied.env.SHELLOPTS).toBeUndefined()
        expect(applied.env.PS4).toBeUndefined()
        expect(applied.env[expectedJsonEnvName(SECRET_ID, ['SHELLOPTS'])]).toBe('xtrace')
        expect(applied.env[expectedJsonEnvName(SECRET_ID, ['PS4'])]).toBe(ps4)
        expect(applied.env.AWS_SECRET_ACCESS_KEY).toBe(PREEXISTING_CREDENTIAL)
        const cleanupList = JSON.parse(applied.env[CLEANUP_NAME]) as string[]
        expect(cleanupList).toEqual(expect.arrayContaining([
            expectedJsonEnvName(SECRET_ID, ['SHELLOPTS']),
            expectedJsonEnvName(SECRET_ID, ['PS4'])
        ]))
        expect(cleanupList.every(name => SAFE_ENV_NAME.test(name))).toBe(true)
        restore()
    })

    test('run() uses a validated alias as the name prefix', async () => {
        const secret = JSON.stringify({ api_key: 'testkey' })
        const envFile = freshEnvFile()
        process.env.AWS_DEFAULT_REGION = 'us-east-1'
        process.env['INPUT_SECRET-IDS'] = 'MY_ALIAS,prod/app'
        process.env['INPUT_PARSE-JSON-SECRETS'] = 'true'

        let restore = (): void => undefined
        let run: () => Promise<void> = async () => { throw new Error('run was not loaded') }
        const envBeforeLoad = { ...process.env }
        jest.isolateModules(() => {
            const sdk = require('@aws-sdk/client-secrets-manager')
            const { mockClient: mockAws } = require('aws-sdk-client-mock')
            const smMock = mockAws(sdk.SecretsManagerClient)
            smMock.on(sdk.GetSecretValueCommand).resolves({
                Name: SECRET_ID,
                SecretString: secret
            })
            restore = () => smMock.restore()
            run = require('../src/index').run
        })
        await new Promise(resolve => setImmediate(resolve))
        process.env = { ...envBeforeLoad, GITHUB_ENV: envFile }
        fs.writeFileSync(envFile, '')
        await run()

        const applied = applyGithubEnvFile(envFile, {})
        expect(applied.error).toBeUndefined()
        expect(applied.env.API_KEY).toBeUndefined()
        expect(applied.env.MY_ALIAS_API_KEY).toBe('testkey')
        restore()
    })
})
