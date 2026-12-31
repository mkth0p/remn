/**
 * An attacker's methods, read from a record in a form that carries nothing of the client: the shape
 * of a command (its program and the names of its options, never what they were given), the name of a
 * program, service or task it put there.
 */

/** own: distinctive enough to count beside another trace. common: everyone's, shown for context only. */
export type MethodReach = 'limited' | 'shared' | 'out'
export interface Method {
  value: string
  reach: MethodReach
  why: string
}

const words = (s: string) => new Set(s.split(/\s+/).filter(Boolean))
const EXECUTABLE = /\.(?:exe|dll|sys|scr|com|cpl|msi|bat|cmd|ps1|psm1|vbs|vbe|js|jse|wsf|hta|jar|py|sh|elf|php|aspx|ashx|asmx|jsp|jspx|lnk|iso)$/i
/** where Windows and installed software live: a program run from there is the client's own */
const INSTALLED =
  /^(?:[a-z]:|\\\\\?\\[a-z]:|%systemroot%|\\systemroot|\\device\\harddiskvolume\d+)?\\?(?:windows\\(?:system32|syswow64|winsxs|servicing|microsoft\.net|systemapps|immersivecontrolpanel)|program files(?: \(x86\))?|programdata\\microsoft\\windows defender)\\/i
/** programs of Windows, wherever a record names them without their folder */
const WINDOWS = words(
  'cmd.exe powershell.exe powershell_ise.exe pwsh.exe conhost.exe svchost.exe services.exe lsass.exe explorer.exe rundll32.exe regsvr32.exe mshta.exe wscript.exe cscript.exe wmic.exe wmiprvse.exe net.exe net1.exe ' +
    'netsh.exe nltest.exe whoami.exe hostname.exe ipconfig.exe systeminfo.exe tasklist.exe taskkill.exe schtasks.exe sc.exe reg.exe regedit.exe certutil.exe bitsadmin.exe msiexec.exe vssadmin.exe wbadmin.exe ' +
    'bcdedit.exe wevtutil.exe fsutil.exe cipher.exe curl.exe tar.exe esentutl.exe ntdsutil.exe dsquery.exe quser.exe query.exe ping.exe nslookup.exe arp.exe route.exe netstat.exe tracert.exe mstsc.exe ' +
    'taskhostw.exe dllhost.exe winlogon.exe csrss.exe smss.exe wininit.exe spoolsv.exe searchindexer.exe w3wp.exe forfiles.exe attrib.exe icacls.exe takeown.exe robocopy.exe xcopy.exe find.exe findstr.exe cmdkey.exe ' +
    'at.exe wsmprovhost.exe setup.exe install.exe installer.exe update.exe updater.exe uninstall.exe msedge.exe chrome.exe firefox.exe outlook.exe winword.exe excel.exe teams.exe onedrive.exe',
)
/** tools anyone downloads: many attackers, and many administrators, use the same */
const PUBLIC_TOOLS = words(
  'psexec.exe psexec64.exe psexesvc.exe psexesvc paexec.exe mimikatz.exe rclone.exe anydesk.exe teamviewer.exe screenconnect.exe atera.exe splashtop.exe ngrok.exe plink.exe putty.exe pscp.exe winscp.exe filezilla.exe ' +
    'adfind.exe sharphound.exe sharphound.ps1 bloodhound.exe rubeus.exe seatbelt.exe certify.exe procdump.exe procdump64.exe nc.exe nc64.exe ncat.exe nmap.exe masscan.exe advanced_ip_scanner.exe netscan.exe ' +
    '7z.exe 7za.exe 7zg.exe winrar.exe rar.exe megasync.exe restic.exe chisel.exe ligolo.exe cloudflared.exe tor.exe lazagne.exe winpeas.exe winpeasx64.exe powerview.ps1 invoke-mimikatz.ps1 powercat.ps1 python.exe ' +
    'process hacker.exe processhacker.exe gmer.exe pchunter64.exe rustdesk.exe meshagent.exe tacticalrmm.exe supremo.exe wget.exe',
)
/** the long options written with one dash or a slash; any other is cut to its first letter, since some programs take a password there (-pSecret) */
const LONG_OPTIONS = words(
  'accepteula noprofile nop noni noninteractive windowstyle executionpolicy exec bypass encodedcommand enc command file sta mta version urlcache split decode encode verifyctl addstore download transfer create delete ' +
    'query change run tn tr sc st ru rl mo sd ed xml quiet all for shadows user domain domain_trusts dclist trusted_domains groups priv node format process call config start binpath import export save add set stop ' +
    'format list csv recurse include exclude config transfers checkers ignore-existing no-check-certificate max-age max-size auto-confirm copy sync connect listen remote socks reverse server client keyfile ssh batch passive minimize silent install gcb sc computer default subtree',
)

const leaf = (path: string) => path.trim().replace(/^"|"$/g, '').split(/[\\/]/).pop()!.trim().toLowerCase()

/** The name of a program or script an attacker left, from its path. */
export function fileMethod(path: unknown): Method | null {
  const p = String(path ?? '').trim()
  const name = leaf(p)
  if (!name || name.length > 80 || !EXECUTABLE.test(name) || INSTALLED.test(p)) return null
  if (WINDOWS.has(name)) return { value: name, reach: 'shared', why: 'a name many programs have' }
  if (PUBLIC_TOOLS.has(name)) return { value: name, reach: 'shared', why: 'a tool anyone can download' }
  return { value: name, reach: 'limited', why: 'a name the attacker chose, or the one its tool comes with' }
}

const COMMON_NAMES = /^(?:update|updater|test|service|svc|task|backup|temp|tmp|system|windows ?update|psexesvc|winrm|bits)$/i

/** A service or scheduled task put there. Microsoft's own tasks are left out. */
export function namedMethod(name: unknown): Method | null {
  let n = String(name ?? '')
    .trim()
    .toLowerCase()
  if (!n || n.length > 80 || n.startsWith('\\microsoft\\')) return null
  n = n.replace(/^\\/, '')
  return COMMON_NAMES.test(n) || PUBLIC_TOOLS.has(n)
    ? { value: n, reach: 'shared', why: 'a name many tools give' }
    : { value: n, reach: 'limited', why: 'a name the attacker chose, or the one its tool comes with' }
}

/** The name of a mailbox rule, only where it is no word: attackers write ".", ".." or ";;". */
export function mailRuleMethod(name: unknown): Method | null {
  const n = String(name ?? '').trim()
  if (!n || n.length > 8 || /[\p{L}\p{N}]/u.test(n)) return null
  return n === '.' ? { value: n, reach: 'shared', why: 'the name most intruders give' } : { value: n, reach: 'limited', why: 'a rule named with signs only' }
}

/** An option's name without its value: `--config=x` is `--config`, `-pSecret` is `-p*`. */
function option(token: string): string | null {
  const t = token.replace(/^["']/, '').replace(/["']$/, '')
  const long = /^--([a-z][a-z0-9-]{1,30})(?:[=:].*)?$/i.exec(t)
  if (long) return `--${long[1].toLowerCase()}`
  // a path of another system starts with a slash too
  const short = /^([-/])([a-z?][^/]*)$/i.exec(t)
  if (!short) return null
  const name = short[2].split(/[=:]/)[0].toLowerCase()
  return `${short[1]}${name.length === 1 || LONG_OPTIONS.has(name) ? name : `${name[0]}*`}`
}

/**
 * The shape of a command: its program and its options' names in order. Nothing they were given is
 * kept (paths, hosts, accounts, passwords, addresses), so it is the same shape at another client.
 */
export function commandShape(line: unknown): Method | null {
  const s = String(line ?? '')
    .trim()
    .slice(0, 4000)
  const m = /^(?:"([^"]+)"|(\S+))\s*([\s\S]*)$/.exec(s)
  if (!m) return null
  const path = m[1] ?? m[2]
  let program = leaf(path)
  if (!/^[\w .+-]{2,60}$/.test(program)) return null
  if (!program.includes('.')) program += '.exe'
  const options = (m[3].match(/"[^"]*"|'[^']*'|\S+/g) ?? []).map(option).filter((o): o is string => !!o)
  if (options.length < 3) return null
  const value = [program, ...options.slice(0, 16)].join(' ')
  // PowerShell and cmd options are the same in half of all intrusions; other programs of Windows need more of them to say something
  if (/^(?:powershell|pwsh|cmd)\.exe$/.test(program) || (WINDOWS.has(program) && options.length < 5)) return { value, reach: 'shared', why: 'a common way to run a Windows program' }
  return { value, reach: 'limited', why: `${options.length} options in the same order` }
}
