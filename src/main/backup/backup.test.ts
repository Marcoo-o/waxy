import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

vi.mock('electron', () => ({ app: { on: () => undefined }, BrowserWindow: { getAllWindows: () => [] } }))
vi.mock('../credentials/secureStore', () => ({ encryptSecret: (plain: string) => Buffer.from(plain), decryptSecret: (bytes: Buffer) => bytes.toString() }))

import { parseBundle } from '@waxy/core/backupBundle'
import { closeDb, openDb } from '../db/db'
import type { BetterSqliteDb } from '../db/sqlDb'
import { insertAccount } from '../db/repositories/accountsRepo'
import { saveCredentials, loadCredentials } from '../credentials/CredentialStore'
import { createIdentity, listIdentities, setDefaultIdentity } from '../db/repositories/identitiesRepo'
import { createContact } from '../db/repositories/contactsRepo'
import { createTag, listTags } from '../db/repositories/tagsRepo'
import { createFilterRule, listFilterRules } from '../db/repositories/filterRulesRepo'
import { upsertFolder } from '../db/repositories/foldersRepo'
import { saveAccountPgpKey, listAccountPrivateKeys } from '../db/repositories/pgpKeysRepo'
import { updateAppSettings, getAppSettings } from '../db/repositories/appSettingsRepo'
import { nodeBackupCipher as referenceCipher } from '../../../packages/core/test-support/backupCipherNode'
import { collectBackup, makeBackup, nodeBackupCipher, openBackup, restoreBackup } from './backup'

const cipher = nodeBackupCipher(1000)

let source: BetterSqliteDb

async function seed(db: BetterSqliteDb): Promise<string> {
  const accountId = await insertAccount(db, {
    displayName: 'Work',
    emailAddress: 'work@example.org',
    imapHost: 'imap.example.org',
    imapPort: 993,
    imapSecure: 'tls',
    imapUsername: 'work',
    smtpHost: 'smtp.example.org',
    smtpPort: 587,
    smtpSecure: 'starttls',
    smtpUsername: 'work'
  })
  await saveCredentials(db, accountId, 'imap-secret', 'smtp-secret')
  const identity = await createIdentity(db, { accountId, displayName: 'Info', emailAddress: 'info@example.org', signature: 'Grüße' })
  await setDefaultIdentity(db, identity)
  await createContact(db, 'Dana', 'dana@example.org')
  await createTag(db, 'Budget', '#2f5d9f')
  const archive = await upsertFolder(db, { accountId, imapPath: 'Archive', displayName: 'Archive', specialUse: 'archive', parentId: null } as never)
  await createFilterRule(db, {
    accountId,
    name: 'Rechnungen',
    matchMode: 'all',
    conditions: [{ field: 'subject', operator: 'contains', value: 'Rechnung' }],
    actions: [{ type: 'move', targetFolderId: archive }]
  })
  await saveAccountPgpKey(db, accountId, 'PUBLIC', 'PRIVATE', 'ABCD1234')
  await updateAppSettings(db, { groupByTime: false })
  return accountId
}

beforeEach(async () => {
  source = openDb(':memory:', null)
  await seed(source)
})
afterEach(() => closeDb())

describe('the desktop backup', () => {
  it('leaves passwords and private keys out unless asked, and puts them in when asked', async () => {
    const without = await collectBackup(source, { passwords: false, privateKeys: false })
    expect(without.accounts[0].password).toBeUndefined()
    expect(without.ownKeys[0].privateKey).toBeUndefined()
    const text = JSON.stringify(without)
    expect(text).not.toContain('imap-secret')
    expect(text).not.toContain('PRIVATE')

    const withAll = await collectBackup(source, { passwords: true, privateKeys: true })
    expect(withAll.accounts[0].password).toBe('imap-secret')
    expect(withAll.accounts[0].smtpPassword).toBe('smtp-secret')
    expect(withAll.ownKeys[0].privateKey).toBe('PRIVATE')
  })

  it('is a file that does not give away its content and opens only with the password', async () => {
    const { file } = await makeBackup(source, cipher, 'correct horse', { passwords: true, privateKeys: true })
    expect(Buffer.from(file).toString('latin1')).not.toContain('work@example.org')
    expect(await openBackup(cipher, file, 'wrong')).toEqual({ problem: 'password' })
    expect(await openBackup(cipher, Uint8Array.from([1, 2, 3]), 'correct horse')).toEqual({ problem: 'password' })
    expect('bundle' in (await openBackup(cipher, file, 'correct horse'))).toBe(true)
  })

  it('reads and writes the same file as the reference cipher that the phone is checked against', async () => {
    const content = new TextEncoder().encode('{"app":"waxy"}')
    const reference = referenceCipher({ rounds: 1000 })
    expect(await cipher.open(await reference.seal(content, 'pw'), 'pw')).toEqual(content)
    expect(await reference.open(await cipher.seal(content, 'pw'), 'pw')).toEqual(content)
  })

  it('puts everything back into an empty profile, passwords and keys included', async () => {
    const { file, counts } = await makeBackup(source, cipher, 'pw', { passwords: true, privateKeys: true })
    expect(counts).toMatchObject({ accounts: 1, contacts: 1, tags: 1, rules: 1 })

    closeDb()
    const target = openDb(':memory:', null)
    const opened = await openBackup(cipher, file, 'pw')
    if (!('bundle' in opened)) throw new Error('did not open')
    // The folders of the account come with its first sync; here the same folder is made first, as a connected account has it.
    const result = await restoreBackup(target, opened.bundle)
    expect(result.added).toMatchObject({ accounts: 1, identities: 1, keys: 1, contacts: 1, tags: 1 })
    // The rule's folder is not in this profile (yet), so it waits for a restore after the first sync.
    expect(result.rulesWithoutFolder).toBe(1)
    expect(result.accountsWithoutPassword).toBe(0)

    const [account] = await target.all<{ id: string }>('SELECT id FROM accounts')
    expect(await loadCredentials(target, account.id)).toEqual({ imapPassword: 'imap-secret', smtpPassword: 'smtp-secret' })
    const identities = await listIdentities(target, account.id)
    expect(identities.find((identity) => identity.isDefault)?.emailAddress).toBe('info@example.org')
    expect((await listAccountPrivateKeys(target, account.id))[0].privateKeyArmored).toBe('PRIVATE')
    expect((await listTags(target)).map((tag) => tag.name)).toEqual(['Budget'])
    expect((await getAppSettings(target)).groupByTime).toBe(false)
  })

  it('puts a rule back when the folder it moves to is there', async () => {
    const { file } = await makeBackup(source, cipher, 'pw', { passwords: false, privateKeys: false })
    const opened = await openBackup(cipher, file, 'pw')
    if (!('bundle' in opened)) throw new Error('did not open')

    closeDb()
    const target = openDb(':memory:', null)
    // The account already is there, with its folder, as after a first sync.
    const accountId = await insertAccount(target, {
      displayName: 'Work',
      emailAddress: 'work@example.org',
      imapHost: 'imap.example.org',
      imapPort: 993,
      imapSecure: 'tls',
      imapUsername: 'work',
      smtpHost: 'smtp.example.org',
      smtpPort: 587,
      smtpSecure: 'starttls',
      smtpUsername: 'work'
    })
    const archive = await upsertFolder(target, { accountId, imapPath: 'Archive', displayName: 'Archive', specialUse: 'archive', parentId: null } as never)
    const result = await restoreBackup(target, opened.bundle)
    expect(result.known.accounts).toBe(1)
    expect(result.added.rules).toBe(1)
    const [rule] = await listFilterRules(target, accountId)
    expect(rule.actions[0]).toMatchObject({ type: 'move', targetFolderId: archive })
  })

  it('adds and never replaces: a second restore finds everything there', async () => {
    const { file } = await makeBackup(source, cipher, 'pw', { passwords: false, privateKeys: true })
    const opened = await openBackup(cipher, file, 'pw')
    if (!('bundle' in opened)) throw new Error('did not open')
    closeDb()
    const target = openDb(':memory:', null)
    await restoreBackup(target, opened.bundle)
    const second = await restoreBackup(target, opened.bundle)
    expect(second.added).toMatchObject({ accounts: 0, identities: 0, keys: 0, contacts: 0, tags: 0 })
    expect(second.known).toMatchObject({ accounts: 1, contacts: 1, tags: 1 })
    expect(second.accountsWithoutPassword).toBe(0)
    expect(await target.all('SELECT 1 FROM accounts')).toHaveLength(1)
  })

  it('writes a bundle that the shared reader takes as it is written', async () => {
    const bundle = await collectBackup(source, { passwords: false, privateKeys: false })
    const parsed = parseBundle(JSON.stringify(bundle))
    expect('bundle' in parsed && parsed.bundle.accounts.length).toBe(1)
  })
})
