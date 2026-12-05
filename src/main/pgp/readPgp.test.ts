import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import * as openpgp from 'openpgp'

vi.mock('electron', () => ({ app: { on: () => undefined }, BrowserWindow: { getAllWindows: () => [] } }))
vi.mock('../credentials/secureStore', () => ({ encryptSecret: (plain: string) => Buffer.from(plain), decryptSecret: (bytes: Buffer) => bytes.toString() }))

import type { MessageDetail } from '@waxy/core/types'
import { closeDb, openDb } from '../db/db'
import type { BetterSqliteDb } from '../db/sqlDb'
import { insertAccount } from '../db/repositories/accountsRepo'
import { saveAccountPgpKey } from '../db/repositories/pgpKeysRepo'
import { readPgpMessage } from './readPgp'

let db: BetterSqliteDb
let first: string
let second: string

async function addAccount(address: string): Promise<string> {
  return insertAccount(db, {
    displayName: address,
    emailAddress: address,
    imapHost: 'i',
    imapPort: 993,
    imapSecure: 'tls',
    imapUsername: address,
    imapPassword: 'p',
    smtpHost: 's',
    smtpPort: 465,
    smtpSecure: 'tls',
    smtpUsername: address,
    smtpPassword: 'p'
  } as never)
}

async function makeKey(address: string): Promise<{ privateKey: string; publicKey: string; fingerprint: string }> {
  const { privateKey, publicKey } = await openpgp.generateKey({ type: 'ecc', curve: 'curve25519Legacy', userIDs: [{ email: address }], format: 'armored' })
  const read = await openpgp.readKey({ armoredKey: publicKey })
  return { privateKey, publicKey, fingerprint: read.getFingerprint() }
}

async function encryptTo(publicKey: string, text: string): Promise<string> {
  return (await openpgp.encrypt({ message: await openpgp.createMessage({ text }), encryptionKeys: await openpgp.readKey({ armoredKey: publicKey }) })) as string
}

/** An inline encrypted message, which needs no stored source: the ciphertext is the text body. */
function inline(accountId: string, ciphertext: string): MessageDetail {
  return {
    id: 'm1',
    accountId,
    from: [{ name: '', address: 'sender@example.org' }],
    textBody: ciphertext,
    htmlBody: null,
    attachments: [],
    pgpStatus: 'none'
  } as unknown as MessageDetail
}

beforeEach(async () => {
  db = openDb(':memory:', null)
  first = await addAccount('first@example.org')
  second = await addAccount('second@example.org')
})
afterEach(() => closeDb())

describe('reading an encrypted message', () => {
  it('opens a message with the key of the receiving account', async () => {
    const key = await makeKey('first@example.org')
    await saveAccountPgpKey(db, first, key.publicKey, key.privateKey, key.fingerprint)
    const opened = await readPgpMessage(db, first, inline(first, await encryptTo(key.publicKey, 'hallo')))
    expect(opened.pgpStatus).toBe('encrypted-unverified')
    expect(opened.textBody).toBe('hallo')
  })

  it('opens a message for a key that belongs to another account of the profile', async () => {
    const key = await makeKey('second@example.org')
    await saveAccountPgpKey(db, second, key.publicKey, key.privateKey, key.fingerprint)
    // It arrived on the first account, which never got the key.
    const opened = await readPgpMessage(db, first, inline(first, await encryptTo(key.publicKey, 'hallo')))
    expect(opened.pgpStatus).toBe('encrypted-unverified')
    expect(opened.textBody).toBe('hallo')
  })

  it('says that the key is missing, and which one, when no key of the profile is the one', async () => {
    const mine = await makeKey('first@example.org')
    await saveAccountPgpKey(db, first, mine.publicKey, mine.privateKey, mine.fingerprint)
    const other = await makeKey('else@example.org')
    const opened = await readPgpMessage(db, first, inline(first, await encryptTo(other.publicKey, 'hallo')))
    expect(opened.pgpStatus).toBe('encrypted-failed')
    expect(opened.pgpFailure?.reason).toBe('noKey')
    expect(opened.pgpFailure?.keyIds.length).toBeGreaterThan(0)
  })

  it('says that the key is missing when the profile has none at all', async () => {
    const other = await makeKey('else@example.org')
    const opened = await readPgpMessage(db, first, inline(first, await encryptTo(other.publicKey, 'hallo')))
    expect(opened.pgpStatus).toBe('encrypted-failed')
    expect(opened.pgpFailure?.reason).toBe('noKey')
  })

  it('says that the message does not open when the key is there but the message is damaged', async () => {
    const key = await makeKey('first@example.org')
    await saveAccountPgpKey(db, first, key.publicKey, key.privateKey, key.fingerprint)
    const armored = await encryptTo(key.publicKey, 'hallo')
    // Flip a character in the middle of the encrypted data, which leaves the armor itself readable.
    const lines = armored.split('\n')
    const at = Math.floor(lines.length / 2)
    lines[at] = (lines[at][0] === 'A' ? 'B' : 'A') + lines[at].slice(1)
    vi.spyOn(console, 'error').mockImplementation(() => undefined)
    const opened = await readPgpMessage(db, first, inline(first, lines.join('\n')))
    expect(opened.pgpStatus).toBe('encrypted-failed')
  })
})
