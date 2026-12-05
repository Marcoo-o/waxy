import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Download, Info, Upload } from 'lucide-react'
import type { BackupCounts } from '@waxy/core/backupBundle'
import { toastError } from '@renderer/state/toastStore'
import { useAccountsStore } from '@renderer/state/accountsStore'
import { Button, Card, Label, Note, Page, Toggle } from './SettingsUi'

/** The fewest characters of a password; the main process holds to the same number. */
const MIN_PASSWORD = 8

const COUNT_KEYS: (keyof BackupCounts)[] = ['accounts', 'identities', 'keys', 'contacts', 'tags', 'rules', 'settings']

/**
 * The backup page: a file with what the user made, sealed with a password they know, and the way back.
 *
 * The file is the one the phone writes, so a backup can go from one to the other. Where it is written and which file is read is asked by the system's own dialog in the main process; this page only hands over the password and the two choices of what goes in.
 */
function BackupPage(): JSX.Element {
  const { t } = useTranslation()
  const loadAccounts = useAccountsStore((s) => s.load)
  const [passwords, setPasswords] = useState(false)
  const [privateKeys, setPrivateKeys] = useState(false)
  const [password, setPassword] = useState('')
  const [restorePassword, setRestorePassword] = useState('')
  const [busy, setBusy] = useState(false)
  const [messages, setMessages] = useState<string[]>([])
  const [problem, setProblem] = useState<string | null>(null)

  const countsText = (counts: BackupCounts): string => {
    const parts = COUNT_KEYS.filter((key) => counts[key] > 0).map((key) => t(`sx.backup.counts.${key}`, { count: counts[key] }))
    return parts.length > 0 ? parts.join(', ') : t('sx.backup.counts.nothing')
  }

  async function create(): Promise<void> {
    setBusy(true)
    setMessages([])
    setProblem(null)
    try {
      const result = await window.waxy.backup.create({ password, passwords, privateKeys })
      // Null means the dialog was dismissed, which is not worth a message.
      if (result) setMessages([t('sx.backup.created', { path: result.savedPath, counts: countsText(result.counts) })])
    } catch (err) {
      toastError(err, t('sx.backup.create'))
    } finally {
      setBusy(false)
    }
  }

  async function restore(): Promise<void> {
    setBusy(true)
    setMessages([])
    setProblem(null)
    try {
      const result = await window.waxy.backup.restore(restorePassword)
      if (!result) return
      if ('problem' in result) {
        setProblem(t(`sx.backup.problem.${result.problem}`))
        return
      }
      const sum = (counts: BackupCounts): number => COUNT_KEYS.reduce((total, key) => total + counts[key], 0)
      const lines = [t('sx.backup.restoreDone', { added: sum(result.restored.added), known: sum(result.restored.known) })]
      if (result.restored.accountsWithoutPassword > 0) lines.push(t('sx.backup.noPassword', { count: result.restored.accountsWithoutPassword }))
      if (result.restored.rulesWithoutFolder > 0) lines.push(t('sx.backup.rulesWaiting', { count: result.restored.rulesWithoutFolder }))
      setMessages(lines)
      void loadAccounts()
    } catch (err) {
      toastError(err, t('sx.backup.restore'))
    } finally {
      setBusy(false)
    }
  }

  return (
    <Page title={t('sx.pages.backup')} lead={t('sx.leads.backup')}>
      <Label>{t('sx.backup.make')}</Label>
      <Note icon={Info}>{t('sx.backup.makeHint')}</Note>
      <Card>
        <Toggle title={t('sx.backup.passwords')} hint={t('sx.backup.passwordsHint')} checked={passwords} onChange={setPasswords} />
        <Toggle title={t('sx.backup.privateKeys')} hint={t('sx.backup.privateKeysHint')} checked={privateKeys} onChange={setPrivateKeys} />
      </Card>
      <div className="sx-form sx-backup-form">
        <label htmlFor="sx-backup-password">{t('sx.backup.password')}</label>
        <input
          id="sx-backup-password"
          className="sx-in"
          type="password"
          autoComplete="new-password"
          value={password}
          onChange={(event) => setPassword(event.target.value)}
        />
      </div>
      <p className="sx-hint">{t('sx.backup.passwordHint', { n: MIN_PASSWORD })}</p>
      <div className="sx-actions sx-actions-start">
        <Button kind="primary" icon={Download} disabled={busy || password.length < MIN_PASSWORD} onClick={() => void create()}>
          {t('sx.backup.create')}
        </Button>
      </div>

      <Label>{t('sx.backup.restore')}</Label>
      <Note icon={Info}>{t('sx.backup.restoreHint')}</Note>
      <div className="sx-form sx-backup-form">
        <label htmlFor="sx-restore-password">{t('sx.backup.password')}</label>
        <input
          id="sx-restore-password"
          className="sx-in"
          type="password"
          autoComplete="current-password"
          value={restorePassword}
          onChange={(event) => setRestorePassword(event.target.value)}
        />
      </div>
      <div className="sx-actions sx-actions-start">
        <Button icon={Upload} disabled={busy || restorePassword === ''} onClick={() => void restore()}>
          {t('sx.backup.restoreAction')}
        </Button>
      </div>

      {problem && (
        <p className="sx-problem" role="alert">
          {problem}
        </p>
      )}
      {messages.map((message) => (
        <Note key={message}>{message}</Note>
      ))}
    </Page>
  )
}

export default BackupPage
