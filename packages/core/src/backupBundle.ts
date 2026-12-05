import type { FilterAction, FilterCondition } from './types'

/**
 * What a backup holds, which both the phone and the desktop write and read: a JSON document that is sealed by `backupFormat.ts` to make the file.
 *
 * What is in it is what the user made and would not get back from the server: the accounts, with their passwords only when asked for, the identities and signatures, the OpenPGP keys (the private halves only when asked for),
 * the contacts, the tags, the rules, and the settings. What is not: the messages (the server has them), what waits in the queue, the lock of the application and what is of one device. The settings are by name, and each platform
 * keeps the names that are its own and leaves the others where they are.
 */

export const BUNDLE_VERSION = 1

export interface BundleAccount {
  id: string
  displayName: string
  emailAddress: string
  imapHost: string
  imapPort: number
  imapSecure: string
  imapUsername: string
  smtpHost: string | null
  smtpPort: number | null
  smtpSecure: string | null
  smtpUsername: string | null
  /** Only when the user asked for the passwords to be in the file. */
  password?: string
  smtpPassword?: string | null
  color: string
  createdAt: number
}

export interface BundleIdentity {
  accountId: string
  displayName: string
  emailAddress: string
  signature: string
  isDefault: boolean
  sortOrder: number
}

export interface BundleOwnKey {
  fingerprint: string
  accountId: string
  publicKey: string
  /** Only when the user asked for the private keys to be in the file. */
  privateKey?: string
  createdAt: number
}

export interface BundleRule {
  accountId: string
  name: string
  matchMode: string
  conditions: FilterCondition[]
  /** A move says its folder by the path the server has for it, since the id is this phone's. */
  actions: Array<FilterAction & { targetPath?: string }>
  enabled: boolean
  sortOrder: number
}

/** What backups called themselves before the application was named Waxy. */
export const LEGACY_APP = 'peregrine'

export interface BackupBundle {
  app: 'waxy'
  version: number
  createdAt: number
  accounts: BundleAccount[]
  identities: BundleIdentity[]
  ownKeys: BundleOwnKey[]
  contactKeys: Array<{ fingerprint: string; address: string; publicKey: string; createdAt: number }>
  contacts: Array<{ name: string; email: string; createdAt: number }>
  tags: Array<{ name: string; keyword: string; color: string; sortOrder: number }>
  rules: BundleRule[]
  settings: Record<string, string>
}

/** What goes into the file beyond what is always in it. */
export interface BackupOptions {
  passwords: boolean
  privateKeys: boolean
}

/** How many of each there are or were. */
export interface BackupCounts {
  accounts: number
  identities: number
  keys: number
  contacts: number
  tags: number
  rules: number
  settings: number
}

export const NO_COUNTS: BackupCounts = { accounts: 0, identities: 0, keys: 0, contacts: 0, tags: 0, rules: 0, settings: 0 }

export interface RestoreResult {
  /** What was new and is there now. */
  added: BackupCounts
  /** What was there already and was left as it was. */
  known: BackupCounts
  /** Rules whose folder is not on this phone (yet): a restore after the account has been connected puts them back. */
  rulesWithoutFolder: number
  /** Accounts that were added without a password, which cannot connect until one is given. */
  accountsWithoutPassword: number
  /** What is in the file that this version does not know, which is left out. */
  skipped: number
}

/** The same counts of what a bundle holds. */
export const countsOf = (bundle: BackupBundle): BackupCounts => ({
  accounts: bundle.accounts.length,
  identities: bundle.identities.length,
  keys: bundle.ownKeys.length + bundle.contactKeys.length,
  contacts: bundle.contacts.length,
  tags: bundle.tags.length,
  rules: bundle.rules.length,
  settings: Object.keys(bundle.settings).length
})

export type ParsedBundle = { bundle: BackupBundle } | { problem: 'notBackup' | 'newer' }

/** The bundle a document says, or why it is not one. A backup made while the application was still called Peregrine is one as well. A list that a version left out is an empty one, so that an older file can be read. */
export function parseBundle(text: string): ParsedBundle {
  let given: Partial<BackupBundle> | null
  try {
    given = JSON.parse(text) as Partial<BackupBundle> | null
  } catch {
    return { problem: 'notBackup' }
  }
  const kind = given?.app as string | undefined
  if (!given || (kind !== 'waxy' && kind !== LEGACY_APP) || typeof given.version !== 'number') return { problem: 'notBackup' }
  if (given.version > BUNDLE_VERSION) return { problem: 'newer' }
  const list = <T>(value: T[] | undefined): T[] => (Array.isArray(value) ? value : [])
  return {
    bundle: {
      app: 'waxy',
      version: given.version,
      createdAt: given.createdAt ?? 0,
      accounts: list(given.accounts),
      identities: list(given.identities),
      ownKeys: list(given.ownKeys),
      contactKeys: list(given.contactKeys),
      contacts: list(given.contacts),
      tags: list(given.tags),
      rules: list(given.rules),
      settings: given.settings && typeof given.settings === 'object' ? given.settings : {}
    }
  }
}
