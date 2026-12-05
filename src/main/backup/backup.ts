import { createCipheriv, createDecipheriv, pbkdf2, randomBytes, randomUUID } from 'node:crypto'
import { BACKUP_ROUNDS, buildHeader, IV_BYTES, KEY_BITS, parseHeader, SALT_BYTES, TAG_BYTES, type BackupCipher } from '@waxy/core/backupFormat'
import {
  BUNDLE_VERSION,
  NO_COUNTS,
  countsOf,
  parseBundle,
  type BackupBundle,
  type BackupCounts,
  type BackupOptions,
  type ParsedBundle,
  type RestoreResult
} from '@waxy/core/backupBundle'
import type { FilterAction } from '@waxy/core/types'
import type { SqlDb } from '../db/sqlDb'
import { listAccounts, insertAccount, updateAccount } from '../db/repositories/accountsRepo'
import { createIdentity, listIdentities, setDefaultIdentity } from '../db/repositories/identitiesRepo'
import { getAppSettings, updateAppSettings } from '../db/repositories/appSettingsRepo'
import { saveCredentials, loadCredentials } from '../credentials/CredentialStore'
import { decryptSecret, encryptSecret } from '../credentials/secureStore'

/**
 * The desktop's backup: what it holds is the bundle of `@waxy/core/backupBundle`, the same one the phone writes and reads, so a file made on one can be put back on the other. The settings are by name, and the desktop's are one
 * entry, `desktop`, that the phone leaves where it is; what the phone keeps under its own names is left where it is here.
 *
 * Putting it back adds and never replaces, as on the phone: what is there is left as it is and counted as there, so that a file can be put back twice, or onto a profile that is in use, and nothing changed since is overwritten.
 */

/** The name the desktop's settings have in a bundle. */
export const DESKTOP_SETTINGS = 'desktop'

const derive = (password: string, salt: Uint8Array, rounds: number): Promise<Buffer> =>
  new Promise((resolve, reject) => pbkdf2(password, salt, rounds, KEY_BITS / 8, 'sha256', (error, key) => (error ? reject(error) : resolve(key))))

/** The cipher of `@waxy/core/backupFormat` on Node. `rounds` is for the tests: a real file has the recommended number. */
export function nodeBackupCipher(rounds: number = BACKUP_ROUNDS): BackupCipher {
  return {
    async seal(content, password) {
      const salt = randomBytes(SALT_BYTES)
      const iv = randomBytes(IV_BYTES)
      const header = buildHeader(rounds, salt)
      const cipher = createCipheriv('aes-256-gcm', await derive(password, salt, rounds), iv)
      cipher.setAAD(header)
      return Uint8Array.from(Buffer.concat([header, iv, cipher.update(content), cipher.final(), cipher.getAuthTag()]))
    },
    async open(file, password) {
      const header = parseHeader(file)
      if (!header) return null
      try {
        const body = file.slice(header.bodyAt)
        const decipher = createDecipheriv('aes-256-gcm', await derive(password, header.salt, header.rounds), header.iv)
        decipher.setAAD(file.slice(0, header.bodyAt - IV_BYTES))
        decipher.setAuthTag(body.slice(body.length - TAG_BYTES))
        return Uint8Array.from(Buffer.concat([decipher.update(body.slice(0, body.length - TAG_BYTES)), decipher.final()]))
      } catch {
        return null
      }
    }
  }
}

/** A stored `datetime('now')` as the milliseconds it says (it is UTC), or now when it says nothing. */
const millisOf = (stored: string | null | undefined): number => {
  const parsed = stored ? Date.parse(`${stored.replace(' ', 'T')}Z`) : NaN
  return Number.isFinite(parsed) ? parsed : Date.now()
}

const lower = (text: string): string => text.trim().toLowerCase()
const accountKey = (account: { emailAddress: string; imapHost: string; imapUsername: string }): string =>
  `${lower(account.emailAddress)}|${lower(account.imapHost)}|${lower(account.imapUsername)}`

/** Reads what the profile has into a bundle. */
export async function collectBackup(db: SqlDb, options: BackupOptions, now: number = Date.now()): Promise<BackupBundle> {
  const accounts = await listAccounts(db)
  const created = new Map(
    (await db.all<{ id: string; created_at: string }>('SELECT id, created_at FROM accounts')).map((row) => [row.id, millisOf(row.created_at)])
  )
  const folders = await db.all<{ id: string; imap_path: string }>('SELECT id, imap_path FROM folders')
  const pathOf = new Map(folders.map((folder) => [folder.id, folder.imap_path]))

  const bundleAccounts = []
  for (const account of accounts) {
    const secrets = options.passwords ? await loadCredentials(db, account.id) : undefined
    bundleAccounts.push({
      id: account.id,
      displayName: account.displayName,
      emailAddress: account.emailAddress,
      imapHost: account.imapHost,
      imapPort: account.imapPort,
      imapSecure: account.imapSecure,
      imapUsername: account.imapUsername,
      smtpHost: account.smtpHost,
      smtpPort: account.smtpPort,
      smtpSecure: account.smtpSecure,
      smtpUsername: account.smtpUsername,
      ...(secrets ? { password: secrets.imapPassword, smtpPassword: secrets.smtpPassword } : {}),
      color: account.color,
      createdAt: created.get(account.id) ?? now
    })
  }

  const ownKeys = (
    await db.all<{ account_id: string; fingerprint: string; public_key_armored: string; private_key_encrypted: Buffer; created_at: string }>(
      'SELECT account_id, fingerprint, public_key_armored, private_key_encrypted, created_at FROM account_pgp_keys ORDER BY created_at, fingerprint'
    )
  ).map((row) => ({
    fingerprint: row.fingerprint,
    accountId: row.account_id,
    publicKey: row.public_key_armored,
    ...(options.privateKeys ? { privateKey: decryptSecret(row.private_key_encrypted) } : {}),
    createdAt: millisOf(row.created_at)
  }))

  const contactKeys = (
    await db.all<{ fingerprint: string; email: string; public_key_armored: string; created_at: string }>(
      `SELECT pk.fingerprint, c.email, pk.public_key_armored, pk.created_at
       FROM contact_pgp_keys pk JOIN contacts c ON c.id = pk.contact_id ORDER BY c.email, pk.created_at`
    )
  ).map((row) => ({ fingerprint: row.fingerprint, address: row.email, publicKey: row.public_key_armored, createdAt: millisOf(row.created_at) }))

  const rules = []
  for (const account of accounts) {
    for (const rule of await db.all<{ name: string; match_mode: string; conditions_json: string; actions_json: string; enabled: number; sort_order: number }>(
      'SELECT * FROM filter_rules WHERE account_id = ? ORDER BY sort_order',
      account.id
    )) {
      const actions = (JSON.parse(rule.actions_json) as FilterAction[]).map((action) =>
        action.type === 'move' && action.targetFolderId ? { ...action, targetFolderId: undefined, targetPath: pathOf.get(action.targetFolderId) } : action
      )
      rules.push({
        accountId: account.id,
        name: rule.name,
        matchMode: rule.match_mode,
        conditions: JSON.parse(rule.conditions_json),
        actions,
        enabled: rule.enabled === 1,
        sortOrder: rule.sort_order
      })
    }
  }

  return {
    app: 'waxy',
    version: BUNDLE_VERSION,
    createdAt: now,
    accounts: bundleAccounts,
    identities: (await listIdentities(db)).map((identity) => ({
      accountId: identity.accountId,
      displayName: identity.displayName,
      emailAddress: identity.emailAddress,
      signature: identity.signature,
      isDefault: identity.isDefault,
      sortOrder: identity.sortOrder
    })),
    ownKeys,
    contactKeys,
    contacts: (await db.all<{ name: string; email: string }>('SELECT name, email FROM contacts ORDER BY email')).map((row) => ({
      name: row.name,
      email: row.email,
      createdAt: now
    })),
    tags: (
      await db.all<{ name: string; keyword: string; color: string; sort_order: number }>(
        'SELECT name, keyword, color, sort_order FROM tags ORDER BY sort_order'
      )
    ).map((row) => ({
      name: row.name,
      keyword: row.keyword,
      color: row.color,
      sortOrder: row.sort_order
    })),
    rules,
    settings: { [DESKTOP_SETTINGS]: JSON.stringify(await getAppSettings(db)) }
  }
}

/** The bundle as the bytes that are sealed. */
export const bundleBytes = (bundle: BackupBundle): Uint8Array => new TextEncoder().encode(JSON.stringify(bundle))

/** The file for a backup of what the profile has. */
export async function makeBackup(
  db: SqlDb,
  cipher: BackupCipher,
  password: string,
  options: BackupOptions
): Promise<{ file: Uint8Array; counts: BackupCounts }> {
  const bundle = await collectBackup(db, options)
  return { file: await cipher.seal(bundleBytes(bundle), password), counts: countsOf(bundle) }
}

export type OpenedBackup = ParsedBundle | { problem: 'password' }

/** Opens a file: the bundle, or why not. A wrong password and a file that is not a backup are not told apart by the file, which does not say. */
export async function openBackup(cipher: BackupCipher, file: Uint8Array, password: string): Promise<OpenedBackup> {
  const content = await cipher.open(file, password)
  if (content === null) return { problem: 'password' }
  return parseBundle(new TextDecoder().decode(content))
}

/** Puts a bundle back, adding what is not there and leaving what is. */
export async function restoreBackup(db: SqlDb, bundle: BackupBundle): Promise<RestoreResult> {
  const added: BackupCounts = { ...NO_COUNTS }
  const known: BackupCounts = { ...NO_COUNTS }
  const result: RestoreResult = { added, known, rulesWithoutFolder: 0, accountsWithoutPassword: 0, skipped: 0 }

  // Accounts: one that is there (the same address, server and login) is the one the rest of the file belongs to; a new one gets an id of its own.
  const existing = await listAccounts(db)
  const byKey = new Map(existing.map((account) => [accountKey(account), account.id]))
  const idOf = new Map<string, string>()
  const fresh = new Set<string>()
  for (const account of bundle.accounts) {
    const there = byKey.get(accountKey(account))
    if (there) {
      idOf.set(account.id, there)
      known.accounts += 1
      continue
    }
    const id = await insertAccount(db, {
      displayName: account.displayName,
      emailAddress: account.emailAddress,
      imapHost: account.imapHost,
      imapPort: account.imapPort,
      imapSecure: account.imapSecure as 'tls' | 'starttls' | 'none',
      imapUsername: account.imapUsername,
      // The phone may have an account that sends over the server it reads from.
      smtpHost: account.smtpHost ?? account.imapHost,
      smtpPort: account.smtpPort ?? 465,
      smtpSecure: (account.smtpSecure ?? 'tls') as 'tls' | 'starttls' | 'none',
      smtpUsername: account.smtpUsername ?? account.imapUsername
    })
    await updateAccount(db, id, { color: account.color })
    if (account.password !== undefined) await saveCredentials(db, id, account.password, account.smtpPassword ?? account.password)
    else result.accountsWithoutPassword += 1
    idOf.set(account.id, id)
    byKey.set(accountKey(account), id)
    fresh.add(account.id)
    added.accounts += 1
  }

  // Identities: those of an account that was added come as they were, its default among them; those of one that was there are added beside what it has.
  for (const identity of bundle.identities) {
    const accountId = idOf.get(identity.accountId)
    if (!accountId) {
      result.skipped += 1
      continue
    }
    const has = (await listIdentities(db, accountId)).some((candidate) => lower(candidate.emailAddress) === lower(identity.emailAddress))
    if (has) {
      known.identities += 1
      continue
    }
    const id = await createIdentity(db, { accountId, displayName: identity.displayName, emailAddress: identity.emailAddress, signature: identity.signature })
    if (fresh.has(identity.accountId) && identity.isDefault) await setDefaultIdentity(db, id)
    added.identities += 1
  }
  // An account that was added and had no identity in the file still has to have one: the one a new message starts from.
  for (const account of bundle.accounts) {
    if (!fresh.has(account.id)) continue
    const accountId = idOf.get(account.id) as string
    if ((await listIdentities(db, accountId)).length === 0) {
      const id = await createIdentity(db, { accountId, displayName: account.displayName, emailAddress: account.emailAddress, signature: '' })
      await setDefaultIdentity(db, id)
      added.identities += 1
    }
  }

  // Keys: by fingerprint. A private half that the file has not is not made up; an own key without it is of no use as one, and its public half is kept with the others.
  for (const key of bundle.ownKeys) {
    const accountId = idOf.get(key.accountId)
    if (!accountId) {
      result.skipped += 1
      continue
    }
    if (key.privateKey === undefined) {
      const owner = bundle.accounts.find((account) => account.id === key.accountId)
      const done = await keepPublicKey(db, owner?.emailAddress ?? '', key.fingerprint, key.publicKey)
      if (done) added.keys += 1
      else known.keys += 1
      continue
    }
    const has = await db.get('SELECT 1 AS found FROM account_pgp_keys WHERE account_id = ? AND fingerprint = ?', accountId, key.fingerprint)
    if (has) {
      known.keys += 1
      continue
    }
    // The first key an account gets is the one that signs; the others are kept in its ring.
    const active = !(await db.get('SELECT 1 AS found FROM account_pgp_keys WHERE account_id = ? AND is_active = 1', accountId))
    await db.run(
      "INSERT INTO account_pgp_keys (account_id, fingerprint, public_key_armored, private_key_encrypted, is_active, created_at) VALUES (?, ?, ?, ?, ?, datetime(? / 1000, 'unixepoch'))",
      accountId,
      key.fingerprint,
      key.publicKey,
      encryptSecret(key.privateKey),
      active ? 1 : 0,
      key.createdAt
    )
    added.keys += 1
  }
  for (const key of bundle.contactKeys) {
    if (await keepPublicKey(db, key.address, key.fingerprint, key.publicKey)) added.keys += 1
    else known.keys += 1
  }

  // Contacts: by address.
  for (const contact of bundle.contacts) {
    const there = await db.get('SELECT 1 AS found FROM contacts WHERE lower(email) = ?', lower(contact.email))
    if (there) {
      known.contacts += 1
      continue
    }
    await db.run('INSERT INTO contacts (id, name, email) VALUES (?, ?, ?)', randomUUID(), contact.name, contact.email)
    added.contacts += 1
  }

  // Tags: by keyword, which is what the server has them by.
  for (const tag of bundle.tags) {
    const there = await db.get('SELECT 1 AS found FROM tags WHERE keyword = ?', tag.keyword)
    if (there) {
      known.tags += 1
      continue
    }
    const next = await db.get<{ n: number }>('SELECT COALESCE(MAX(sort_order), -1) + 1 AS n FROM tags')
    await db.run(
      'INSERT INTO tags (id, name, keyword, color, sort_order) VALUES (?, ?, ?, ?, ?)',
      randomUUID(),
      tag.name,
      tag.keyword,
      tag.color,
      next?.n ?? tag.sortOrder
    )
    added.tags += 1
  }

  // Rules: the folder of a move is found by its path among the folders of the account. A rule whose folder is not here is not made up.
  for (const rule of bundle.rules) {
    const accountId = idOf.get(rule.accountId)
    if (!accountId) {
      result.skipped += 1
      continue
    }
    const folders = await db.all<{ id: string; imap_path: string }>('SELECT id, imap_path FROM folders WHERE account_id = ?', accountId)
    let missing = false
    const actions = rule.actions.map((action): FilterAction => {
      if (action.type !== 'move') return { type: action.type }
      const folder = folders.find((candidate) => candidate.imap_path === action.targetPath)
      if (!folder) missing = true
      return { type: 'move', targetFolderId: folder?.id }
    })
    if (missing) {
      result.rulesWithoutFolder += 1
      continue
    }
    const conditions = JSON.stringify(rule.conditions)
    const same = await db.get(
      'SELECT 1 AS found FROM filter_rules WHERE account_id = ? AND name = ? AND conditions_json = ? AND actions_json = ?',
      accountId,
      rule.name,
      conditions,
      JSON.stringify(actions)
    )
    if (same) {
      known.rules += 1
      continue
    }
    const last = await db.get<{ m: number | null }>('SELECT MAX(sort_order) AS m FROM filter_rules WHERE account_id = ?', accountId)
    const first = rule.conditions[0]
    await db.run(
      `INSERT INTO filter_rules (id, account_id, name, condition_field, condition_value, action_type, action_target_folder_id, sort_order, match_mode, conditions_json, actions_json, enabled)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      randomUUID(),
      accountId,
      rule.name,
      first?.field ?? 'subject',
      first?.value ?? '',
      actions[0]?.type ?? 'markRead',
      actions.find((action) => action.targetFolderId)?.targetFolderId ?? null,
      (last?.m ?? -1) + 1,
      rule.matchMode === 'any' ? 'any' : 'all',
      conditions,
      JSON.stringify(actions),
      rule.enabled ? 1 : 0
    )
    added.rules += 1
  }

  // Settings: the desktop's own, and only those the profile has not set itself; the names of the phone are left out and counted as such.
  for (const [name, value] of Object.entries(bundle.settings)) {
    if (name !== DESKTOP_SETTINGS) {
      result.skipped += 1
      continue
    }
    const stored = new Set((await db.all<{ key: string }>('SELECT key FROM app_settings')).map((row) => row.key))
    let given: Record<string, unknown> = {}
    try {
      given = JSON.parse(value) as Record<string, unknown>
    } catch {
      result.skipped += 1
      continue
    }
    const fresh = Object.fromEntries(Object.entries(given).filter(([key]) => !stored.has(key)))
    if (Object.keys(fresh).length > 0) {
      await updateAppSettings(db, fresh)
      added.settings += 1
    } else known.settings += 1
  }
  return result
}

/** The public key of an address, kept with the keys of the contacts; true when it was not there. The contact is made when the address has none. */
async function keepPublicKey(db: SqlDb, address: string, fingerprint: string, publicKey: string): Promise<boolean> {
  if (!address) return false
  let contact = await db.get<{ id: string }>('SELECT id FROM contacts WHERE lower(email) = ?', lower(address))
  if (!contact) {
    const id = randomUUID()
    await db.run("INSERT INTO contacts (id, name, email) VALUES (?, '', ?)", id, address)
    contact = { id }
  }
  const has = await db.get('SELECT 1 AS found FROM contact_pgp_keys WHERE contact_id = ? AND fingerprint = ?', contact.id, fingerprint)
  if (has) return false
  const active = !(await db.get('SELECT 1 AS found FROM contact_pgp_keys WHERE contact_id = ? AND is_active = 1', contact.id))
  await db.run(
    "INSERT INTO contact_pgp_keys (contact_id, fingerprint, public_key_armored, source, updated_at, is_active) VALUES (?, ?, ?, 'manual', datetime('now'), ?)",
    contact.id,
    fingerprint,
    publicKey,
    active ? 1 : 0
  )
  return true
}
