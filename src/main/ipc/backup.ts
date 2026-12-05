import { dialog, type BrowserWindow, type IpcMain } from 'electron'
import { readFile, writeFile } from 'node:fs/promises'
import type { BackupCounts, RestoreResult } from '@waxy/core/backupBundle'
import { countsOf } from '@waxy/core/backupBundle'
import { IpcChannels } from '@shared/ipcContracts'
import type { SqlDb } from '../db/sqlDb'
import { makeBackup, nodeBackupCipher, openBackup, restoreBackup } from '../backup/backup'

/** The fewest characters of a password: as on the phone, since the file is opened with it anywhere and has no other protection. */
export const MIN_PASSWORD = 8

/** The extension both the phone and the desktop give a backup file. */
const EXTENSION = 'pgbk'

function stamp(now: Date): string {
  const two = (n: number): string => String(n).padStart(2, '0')
  return `${now.getFullYear()}-${two(now.getMonth() + 1)}-${two(now.getDate())}`
}

/** The two things a backup does, each after the system's own dialog asked where: the file is never named by the page that asks. */
export function registerBackupIpc(ipcMain: IpcMain, db: SqlDb, getWindow: () => BrowserWindow | undefined | null): void {
  ipcMain.handle(
    IpcChannels.backupCreate,
    async (_event, args: { password: string; passwords: boolean; privateKeys: boolean }): Promise<{ savedPath: string; counts: BackupCounts } | null> => {
      const win = getWindow()
      if (!win) return null
      if (typeof args.password !== 'string' || args.password.length < MIN_PASSWORD) throw new Error(`The password has fewer than ${MIN_PASSWORD} characters`)
      const picked = await dialog.showSaveDialog(win, {
        defaultPath: `waxy-backup-${stamp(new Date())}.${EXTENSION}`,
        filters: [{ name: 'Waxy Backup', extensions: [EXTENSION] }]
      })
      if (picked.canceled || !picked.filePath) return null
      const { file, counts } = await makeBackup(db, nodeBackupCipher(), args.password, {
        passwords: Boolean(args.passwords),
        privateKeys: Boolean(args.privateKeys)
      })
      await writeFile(picked.filePath, file)
      return { savedPath: picked.filePath, counts }
    }
  )

  ipcMain.handle(
    IpcChannels.backupRestore,
    async (
      _event,
      args: { password: string }
    ): Promise<{ problem: 'password' | 'notBackup' | 'newer' } | { restored: RestoreResult; contained: BackupCounts } | null> => {
      const win = getWindow()
      if (!win) return null
      const picked = await dialog.showOpenDialog(win, {
        properties: ['openFile'],
        filters: [
          { name: 'Waxy Backup', extensions: [EXTENSION] },
          { name: 'All files', extensions: ['*'] }
        ]
      })
      const path = picked.filePaths[0]
      if (picked.canceled || !path) return null
      const opened = await openBackup(nodeBackupCipher(), new Uint8Array(await readFile(path)), typeof args.password === 'string' ? args.password : '')
      if ('problem' in opened) return { problem: opened.problem }
      return { restored: await restoreBackup(db, opened.bundle), contained: countsOf(opened.bundle) }
    }
  )
}
