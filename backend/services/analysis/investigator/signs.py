"""
What a flagged record says about who was behind it.

``hostile``: signs that neither an administrator at work nor installed software leaves. Each says
why, because the analyst has to be able to disagree with it. A penetration tester leaves the same:
no log tells one from an intruder, and the explanation says so.

``ordinary``: the cause of a record that Windows or installed software gives by itself, read from
the programs that led to it, never from the record's own word for it.
"""

from __future__ import annotations

import base64
import binascii
import re
from typing import Any

from .evidence import Evidence, base, data_of, is_sysmon, num

_TOOLS = re.compile(
    r"mimikatz|sekurlsa|lsadump|kerberos::(?:ptt|golden|list)|privilege::debug|\brubeus|sharphound|bloodhound|invoke-(?:mimi|kerberoast|bloodhound|shellcode|"
    r"reflectivepe|psinject|smbexec|wmiexec|powershelltcp|dcsync|tokenmanipulation|ninjacopy|inveigh|thehash|credentialinjection|bypassuac|eventvwrbypass|portscan|"
    r"userhunter|sharefinder|allchecks|powerdump|sqloscmd|psremoting_shell|conptyshell|dllinjection)|powersploit|powerupsql|\bpowercat\b|\bmeterpreter|metasploit|nanodump|"
    r"outflank-dumpert|andrewspecial|ppldump|keethief|keefarce|\blazagne|safetykatz|sharpdpapi|sharpview|\bseatbelt\.exe|winpeas|juicypotato|juicy_potato|"
    r"printspoofer|roguepotato|\bkoadic|crackmapexec|\bcme\.exe|secretsdump|wmiexec\.py|pwdump|gsecdump|\bkekeo|\.kirbi\b|mimilsa\.log|mimidrv|mimilib|"
    r"minidumpwritedump|psattack|nishang|powerglot|\bwce(?:64)?\.exe|\bfgdump|covenant|gruntstager|sliver|\bbeacon\.(?:dll|exe)|"
    r"tokenvator|sharpup\b|internalmonologue|dumpcreds|zerologon|petitpotam|spoolsample|adfspoof|adfsdump|aadinternals",
    re.I,
)
_LSASS_DUMP = re.compile(r"comsvcs(?:\.dll)?\s{0,8},?\s{0,8}['\"]?\s{0,8}(?:minidump|#\+?0{0,8}24)|rdrleakdiag.{0,60}/fullmemdmp|sqldumper.{0,40}0x01100", re.I)
# the same dump by a tool vendors' support does ask for
_LSASS_COPY = re.compile(r"procdump\S{0,20}\s.{0,80}lsass|lsass[^\\/\s\"']{0,20}\.(?:dmp|mdmp|zip)", re.I)
_SECRETS = re.compile(
    r"\breg(?:\.exe)?\"?\s+save\s+\"?(?:hklm|hkey_local_machine)\\(?:sam|security)\b|ntdsutil.{0,80}\b(?:ifm|ac(?:tivate)? i)|copy.{0,60}harddiskvolumeshadowcopy.{0,60}(?:ntds\.dit|\\sam|\\security)|esentutl.{0,60}ntds\.dit",
    re.I,
)
_REMOTE_CODE = re.compile(
    r"mshta(?:\.exe)?\"?\s+.{0,20}(?:https?:|javascript:|vbscript:)|rundll32(?:\.exe)?\"?\s+.{0,10}(?:javascript:|https?:)|regsvr32.{0,80}/i:\s*https?:|"
    r"/i:\s*https?:|regsvr32.{0,120}scrobj|javascript:.{0,20}\\?\.\.\\?mshtml|msxsl.{0,60}https?:|wmic.{0,60}/format:\s*\"?https?:|installutil.{0,80}/logfile=\s*/logtoconsole=false",
    re.I,
)
_TUNNEL = re.compile(r"\s-R\s{1,8}(?:[^\s:]{0,255}:){2,3}(?:3389|445|22|5985)\b", re.I)
_RECOVERY = re.compile(
    r"vssadmin.{0,20}delete\s+shadows|wmic.{0,20}shadowcopy.{0,40}delete|win32_shadowcopy.{0,80}(?:delete|remove)|bcdedit.{0,60}recoveryenabled\s+\"?no|"
    r"wbadmin.{0,20}delete\s+(?:catalog|systemstatebackup)",
    re.I,
)
_PIPE_ECHO = re.compile(r"/c\s+echo\s+\S+\s*>\s*\\\\\.\\pipe\\", re.I)
_SERVICE_SHELL = re.compile(
    r"(?:%comspec%|\bcmd(?:\.exe)?\b).{0,40}(?:/b\s*/c\s*start|/q\s*/c\s*echo|\\\\127\.0\.0\.1\\|echo.{0,200}\^?>)|powershell.{0,120}(?:-e(?:nc|ncodedcommand)?\s|frombase64|iex|hidden)",
    re.I,
)
_CMD_OUTPUT = re.compile(r"cmd(?:\.exe)?\s+/q\s+/c\s+.{0,400}\\\\127\.0\.0\.1\\(?:admin|c)\$", re.I)
_MEMORY_CODE = re.compile(
    r"virtualalloc|createthread|getdelegateforfunctionpointer|\[system\.reflection\.assembly\]::load\(|reflection\.assembly\]::load\(\s*\[(?:system\.)?convert|memset\(|"
    r"net\.sockets\.tcpclient.{0,200}(?:iex|invoke-expression|getstream)|io\.compression\.gzipstream.{0,300}frombase64string|"
    r"frombase64string.{0,500}io\.compression\.(?:gzip|deflate)stream|system\.management\.automation\.amsiutils|amsiinitfailed|amsiscanbuffer",
    re.I | re.S,
)
_ENCODED = re.compile(r"(?:^|\s)[-/]e(?:c|n|nc|nco|ncod|ncode|ncoded|ncodedc\w*)?\s+[\"']?([A-Za-z0-9+/]{40,}={0,2})", re.I)
_CRADLE = re.compile(r"downloadstring|downloadfile|downloaddata|invoke-webrequest|\biwr\b|start-bitstransfer|net\.webclient|invoke-restmethod", re.I)
_RUNS_TEXT = re.compile(r"\biex\b|invoke-expression|\.invoke\(", re.I)
_UAC = re.compile(
    r"\\(?:ms-settings|mscfile|exefile|folder|appx[^\\]*)\\shell\\(?:open|runas)\\command|\\environment\\(?:windir|systemroot|cor_profiler)|app paths\\control\.exe",
    re.I,
)
_ACCESSIBILITY = re.compile(r"image file execution options\\(?:sethc|utilman|osk|narrator|magnify|displayswitch|atbroker)\.exe", re.I)
_SWAP = re.compile(r"(?:copy|move|takeown|icacls).{0,120}\\(?:sethc|utilman|osk|narrator|magnify)\.exe", re.I)
_REPLICATION = re.compile(r"1131f6a[ad]-9c07-11d1-f79f-00c04fc2dcd2|89e95b76-444d-4c62-991a-0facbeda640c", re.I)
_ELEVATORS = {"fodhelper.exe", "computerdefaults.exe", "sdclt.exe", "eventvwr.exe", "wsreset.exe", "slui.exe", "cmstp.exe"}
_SHELLS = {"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "bash.exe", "powershell_ise.exe"}
_SCRIPT = {"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe"}
_OFFICE = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "msaccess.exe", "mspub.exe", "onenote.exe", "visio.exe", "eqnedt32.exe"}
WEB_WORKERS = {"w3wp.exe", "httpd.exe", "nginx.exe", "php-cgi.exe", "php.exe", "tomcat.exe", "tomcat7.exe", "tomcat8.exe", "tomcat9.exe", "umworkerprocess.exe"}
_RECON = re.compile(
    r"\bwhoami\b|\bnet1?(?:\.exe)?\s+(?:user|group|localgroup|view)|\bipconfig\b|\bsysteminfo\b|\bquser\b|\bnltest\b|\btasklist\b|\bquery\s+user", re.I
)
# programs of Windows that run from Windows' own folders and nowhere else
_WINDOWS_ONLY = {
    "svchost.exe", "lsass.exe", "csrss.exe", "smss.exe", "wininit.exe", "winlogon.exe", "services.exe", "taskhostw.exe", "taskhost.exe", "spoolsv.exe",
    "dllhost.exe", "rundll32.exe", "regsvr32.exe", "conhost.exe", "wmiprvse.exe", "runtimebroker.exe", "lsm.exe", "explorer.exe", "userinit.exe", "dwm.exe",
    "sihost.exe", "ctfmon.exe", "searchindexer.exe", "werfault.exe", "wuauclt.exe",
}  # fmt: skip
_DISGUISED = re.compile(r"(?<![^\\/\s\"'])([^\\/\s\"']{1,200}\.(?:pdf|docx?|xlsx?|pptx?|rtf|txt|jpe?g|png)\s{0,64}\.(?:exe|scr|com|pif))\b", re.I)
_USER_WRITABLE = re.compile(
    r"\\users\\(?:public\\|[^\\]+\\(?:appdata|downloads|desktop|documents|music|pictures|videos)\\)|\\programdata\\[^\\\s\"]+\.\w+(?=[\"\s]|$)|\\windows\\temp\\|\\temp\\|\\perflogs\\|\\\$recycle\.bin\\",
    re.I,
)
_WINDOWS = re.compile(r"^(?:[a-z]:|\\systemroot|\\\?\?\\[a-z]:|\\device\\harddiskvolume\d+)\\windows\\(?!temp\\|tasks\\|tracing\\)", re.I)
_INSTALLED = re.compile(
    r"^(?:[a-z]:|\\device\\harddiskvolume\d+)\\(?:windows|program files(?: \(x86\))?|programdata\\(?:microsoft|package cache))\\(?!temp\\)", re.I
)
_NOT_MALWARE = re.compile(r"eicar|^(?:pua|app|unwanted|adware|softwarebundler|bundler)[:_/]", re.I)


# signs an administrator does leave, seldom: installing a domain controller from media, freeing a disk
# of its snapshots. They speak for an intruder and rule nobody out.
RARE = {"password-store", "password-dump", "recovery"}


def text_of(row: dict[str, Any]) -> str:
    """What a record says was run, written or asked, in one text."""
    d = data_of(row)
    parts = [
        row.get(k)
        for k in (
            "commandLine",
            "scriptBlockText",
            "serviceFile",
            "serviceName",
            "targetFilename",
            "targetObject",
            "details",
            "taskContent",
            "query",
            "image",
            "pipeName",
        )
    ]
    parts += [
        d.get(k) for k in ("Details", "PipeName", "Payload", "ScriptBlockText", "TaskContent", "ImagePath", "Destination", "HostApplication", "ObjectName")
    ]
    text = "\n".join(str(p) for p in parts if p)
    for m in _ENCODED.finditer(text):
        text += "\n" + decoded(m.group(1))
    return text


def decoded(b64: str) -> str:
    try:
        raw = base64.b64decode(b64 + "=" * (-len(b64) % 4))
    except (binascii.Error, ValueError):
        return ""
    plain = raw.decode("utf-16-le", "ignore") if raw[1:2] == b"\0" else raw.decode("latin-1")
    return plain if sum(c.isprintable() or c in "\r\n\t" for c in plain) > 0.9 * max(1, len(plain)) else ""


def _short(v: Any, n: int = 110) -> str:
    s = re.sub(r"\s+", " ", str(v or "")).strip()
    return s if len(s) <= n else s[: n - 1] + "…"


def said(row: dict[str, Any]) -> str:
    """The record in a few words: its command, else its program, script, service or key."""
    d = data_of(row)
    if row.get("commandLine"):
        return _short(row["commandLine"])
    if row.get("scriptBlockText"):
        return f"a PowerShell script ({_short(row['scriptBlockText'], 80)})"
    if num(row.get("eventId")) in (7045, 4697):
        return f"the service {_short(row.get('serviceName'), 40)} ({_short(row.get('serviceFile'), 70)})"
    img = base(row.get("image") or row.get("processName") or row.get("sourceImage") or d.get("SourceImage"))
    target = row.get("targetFilename") or row.get("targetObject") or row.get("targetImage") or d.get("TargetImage")
    if target:
        return f"{img or 'a program'} on {_short(target, 90)}"
    return img or _short(row.get("summary") or row.get("description") or f"event {row.get('eventId')}", 90)


def hostile(ev: Evidence, row: dict[str, Any]) -> list[tuple[str, str]]:
    """(id, sentence) for each sign on a record that no ordinary work explains."""
    out: list[tuple[str, str]] = []
    d, eid, sysmon = data_of(row), num(row.get("eventId")), is_sysmon(row)
    text = text_of(row)
    images = ev.images(row)
    own = images[0] if images else str(row.get("image") or row.get("processName") or "")
    names = [base(i) for i in images]
    what = said(row)
    antivirus = eid in (1116, 1117) and "defender" in str(row.get("channel") or "").lower()

    def sign(sid: str, why: str) -> None:
        out.append((sid, why))

    if antivirus:
        threat = str(row.get("threatName") or d.get("Threat Name") or "")
        if threat and not _NOT_MALWARE.search(threat):
            sign("antivirus", f"the antivirus named {_short(threat, 60)}: a program made to attack, not a tool of ordinary work")
        return out
    if m := _TOOLS.search(text):
        sign("attack-tool", f"{_short(m.group(0), 40)} appears in {what}: a tool made to attack")
    if _LSASS_DUMP.search(text):
        sign("password-memory", f"the memory that holds the passwords of logged-on accounts was written to a file: {what}")
    elif _LSASS_COPY.search(text):
        sign(
            "password-dump",
            f"the memory that holds the passwords of logged-on accounts was written to a file, which a vendor's support asks for at times: {what}",
        )
    if _SECRETS.search(text):
        sign("password-store", f"the store of account passwords was copied: {what}")
    if _REMOTE_CODE.search(text):
        sign("remote-code", f"a Windows tool was made to run code it is not meant to run: {what}")
    if _TUNNEL.search(text):
        sign("tunnel", f"the machine's own remote access was opened to an outside machine through a tunnel: {what}")
    if _RECOVERY.search(text):
        sign("recovery", f"the means to recover the machine's files were removed, as before encrypting them: {what}")
    if _PIPE_ECHO.search(text):
        sign("pipe", f"a service writes to a named pipe, the way an attack tool takes SYSTEM's rights: {what}")
    if eid in (7045, 4697) and _SERVICE_SHELL.search(str(row.get("serviceFile") or d.get("ImagePath") or "")):
        sign("service-shell", f"a service was installed whose program is a command: {what}")
    if _CMD_OUTPUT.search(text):
        sign("remote-shell", f"a command writes its output to the machine's own admin share, as remote shells of attack tools do: {what}")
    if _MEMORY_CODE.search(text):
        sign("memory-code", f"a script loads code into memory or turns off the scan of scripts: {what}")
    elif any(_CRADLE.search(t) and _RUNS_TEXT.search(t) for t in [decoded(m.group(1)) for m in _ENCODED.finditer(text)]):
        sign("hidden-download", f"an encoded command downloads a script and runs it: {what}")
    # Windows' own app service writes the same key when it registers its apps
    if sysmon and eid in (12, 13, 14) and _UAC.search(str(row.get("targetObject") or "")) and base(row.get("image")) != "svchost.exe":
        sign("elevation", f"a registry key was set that makes Windows start a program with full rights without asking: {what}")
    if m := _DISGUISED.search(text):
        sign("disguise", f"a program carries the name of a document, {m.group(1)}: {what}")
    if _ACCESSIBILITY.search(text) or _SWAP.search(text):
        sign("logon-screen", f"a program of the logon screen was replaced, which opens a shell without a password: {what}")
    if eid == 4662 and _REPLICATION.search(str(d.get("Properties") or row.get("properties") or "")):
        who = str(row.get("subjectUser") or "")
        if who and not who.endswith("$") and not who.lower().startswith(("msol_", "aad_")):
            sign("replication", f"{who} asked the domain controller for the domain's passwords, as another domain controller does")
    if eid in (4742, 4738) and "anonymous" in str(row.get("subjectUser") or "").lower():
        sign("anonymous-change", "an account was changed by someone who gave no name (ANONYMOUS LOGON)")
    if sysmon and eid in (1, 3, 7, 10, 11, 13) or eid == 4688:
        program = own.lower()
        if names and names[0] in _WINDOWS_ONLY and "\\" in program and not _WINDOWS.match(program) and not program.startswith("\\systemroot"):
            sign("disguise", f"{own} has the name of a program of Windows and is not in Windows' folder")
        if names and names[0] in _OFFICE and "\\" in program and not _INSTALLED.match(program):
            sign("disguise", f"{own} has the name of an Office program and is not where Office is installed")
        if "\u202e" in f"{own}{row.get('commandLine') or ''}":
            sign("disguise", f"the name of {own!r} is written backwards in part, to look like a document")
    if eid in (1, 4688) and len(names) > 1:
        child, parent = names[0], names[1]
        if parent in _ELEVATORS and child in _SHELLS:
            sign("elevation", f"{parent} started {child}, which it does only when it was hijacked to give full rights: {what}")
        if parent in _OFFICE and child in _SCRIPT | {"rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe"}:
            sign("document", f"{parent} started {child}: a document ran a command ({what})")
        if any(n in WEB_WORKERS for n in names[1:4]) and _RECON.search(text):
            sign("web-shell", f"the web server ran a command that asks where it is and who it is: {what}")
    if sysmon and eid == 8:
        source, module = str(row.get("sourceImage") or d.get("SourceImage") or ""), str(d.get("StartModule") or row.get("startModule") or "")
        if module.strip() in ("", "-") and (base(source) in _SHELLS | _OFFICE or _USER_WRITABLE.search(source)):
            sign("injection", f"{base(source)} started code that is in no file inside {base(row.get('targetImage') or d.get('TargetImage'))}")
    if sysmon and eid == 10 and base(row.get("targetImage") or d.get("TargetImage")) == "lsass.exe":
        source, trace = str(row.get("sourceImage") or d.get("SourceImage") or ""), str(row.get("callTrace") or d.get("CallTrace") or "")
        granted = num(
            int(str(row.get("grantedAccess") or d.get("GrantedAccess") or "0"), 16)
            if re.fullmatch(r"0x[0-9a-fA-F]+", str(row.get("grantedAccess") or d.get("GrantedAccess") or ""))
            else 0
        )
        if granted & 0x10 and ("unknown(" in trace.lower() or base(source) in _SHELLS):
            sign(
                # Process Explorer reads every program an administrator looks at, from code its driver placed
                "password-dump" if base(source) in ("procexp.exe", "procexp64.exe", "procexp64a.exe") else "password-memory",
                f"{base(source)} read the memory that holds the passwords of logged-on accounts{' from code that is in no file' if 'unknown(' in trace.lower() else ''}",
            )
    return out


# programs that change a machine by themselves, from their own protected folder
_SERVICING = {
    "trustedinstaller.exe": "Windows servicing", "tiworker.exe": "Windows servicing", "dismhost.exe": "Windows servicing", "setuphost.exe": "Windows setup",
    "msiexec.exe": "the Windows installer", "wuauclt.exe": "Windows Update", "mousocoreworker.exe": "Windows Update", "usoclient.exe": "Windows Update",
    "wuaucltcore.exe": "Windows Update", "musnotification.exe": "Windows Update", "microsoftedgeupdate.exe": "the Edge updater", "googleupdate.exe": "the Google updater",
    "updater.exe": "an installed updater", "onedrivesetup.exe": "the OneDrive installer", "onedrivestandaloneupdater.exe": "the OneDrive updater",
    "filesyncconfig.exe": "the OneDrive installer", "mscorsvw.exe": ".NET's own compiler", "ngen.exe": ".NET's own compiler", "ngentask.exe": ".NET's own compiler",
    "compattelrunner.exe": "Windows' compatibility check", "msmpeng.exe": "Defender", "mpcmdrun.exe": "Defender", "mpsigstub.exe": "Defender's update",
    "nissrv.exe": "Defender", "mssense.exe": "Defender for Endpoint", "senseir.exe": "Defender for Endpoint", "officeclicktorun.exe": "the Office updater",
    "sppsvc.exe": "Windows' licence service", "cleanmgr.exe": "Windows' disk cleanup", "oobe.exe": "Windows setup", "msoobe.exe": "Windows setup",
    "windeploy.exe": "Windows setup", "setup.exe": "an installer", "searchindexer.exe": "Windows Search", "drvinst.exe": "Windows' driver installer",
    "gc_worker.exe": "Azure's guest agent", "windowsazureguestagent.exe": "Azure's guest agent", "waappagent.exe": "Azure's guest agent", "backgroundtaskhost.exe": "a Windows app",
}  # fmt: skip
# Not there: services.exe, svchost.exe, wmiprvse.exe and the like do what others ask of them, and
# werfault.exe reports a crash someone may have caused, so neither says who was behind a record.
_BOOT_POLICY = {4719, 4826, 6005, 6006, 1100, 4608}


def ordinary(ev: Evidence, row: dict[str, Any]) -> str | None:
    """What gives this record by itself, when the programs that led to it say so. None: nothing says it was not someone."""
    eid, sysmon = num(row.get("eventId")), is_sysmon(row)
    images = ev.images(row)
    names = [base(i) for i in images]
    subject = str(row.get("subjectUser") or "")
    machine = str(row.get("computer") or "").split(".", 1)[0].lower()
    loaded = str(row.get("imageLoaded") or data_of(row).get("ImageLoaded") or "") if sysmon and eid == 7 else ""
    for i, (path, name) in enumerate(zip(images, names, strict=True)):
        if loaded and not _INSTALLED.match(loaded):
            break  # the library it was made to load is what would have to be explained
        what = _SERVICING.get(name)
        if not what or not _INSTALLED.match(path):
            continue
        if name == "msiexec.exe" and i and names[i - 1] in _SHELLS:
            continue  # a package can start any command: the package is what would have to be explained
        if any(_USER_WRITABLE.search(str(p.get("commandLine") or "")) for p in ev.chain(row)[: i + 1]):
            continue  # it was given a file of a user's or a temporary folder to work on
        # everything between it and the record must be installed as well: an updater does not run a shell from a temporary folder
        if all(_INSTALLED.match(p) for p in images[:i]) and not any(n in _SCRIPT for n in names[:i]):
            return what
    if eid in _BOOT_POLICY and not sysmon and (not subject or subject.lower().rstrip("$") == machine or subject.endswith("$") or subject.lower() == "system"):
        return "Windows, as it starts or stops"
    if eid in (4720, 4722, 4724, 4728, 4732, 4738) and subject.endswith("$") and re.match(r"(?:win-|minwinpc|desktop-)", subject.lower()):
        return "Windows setup, before the machine had its name"
    if eid in (2004, 2005, 2006, 2033) and "firewall" in str(row.get("channel") or "").lower():
        by = str(d_app := data_of(row).get("ModifyingApplication") or row.get("image") or "")
        if d_app and _INSTALLED.match(by):
            return f"{base(by)}, installed on the machine"
    # conhost.exe opens a console for whatever program asked for one: it says nothing of who did
    if (
        sysmon
        and eid in (8, 10)
        and images
        and _INSTALLED.match(images[0])
        and names[0] not in _SHELLS
        and names[0] not in _OFFICE
        and names[0] != "conhost.exe"
    ):
        if "unknown(" not in str(row.get("callTrace") or data_of(row).get("CallTrace") or "").lower():
            return f"{names[0]}, installed on the machine"
    return None


def typed(ev: Evidence, row: dict[str, Any]) -> tuple[str, dict[str, Any] | None] | None:
    """A sentence when a person was at a command prompt: a shell started bare from the desktop or a remote shell led to the record."""
    ch = ev.chain(row)
    for i, p in enumerate(ch):
        if base(p.get("image")) not in ("cmd.exe", "powershell.exe", "pwsh.exe", "powershell_ise.exe"):
            continue
        parent = base(p.get("parentImage"))
        args = re.sub(r'^\s*(?:"[^"]*"|\S+)\s*', "", str(p.get("commandLine") or "x x"))
        if parent in ("explorer.exe", "windowsterminal.exe", "openconsole.exe", "wsmprovhost.exe", "sshd.exe") and not args.strip() and i:
            return f"it was typed at a {base(p['image'])} prompt opened from {parent}", p
    return None


def downloaded(ev: Evidence, row: dict[str, Any]) -> str | None:
    """The program a person fetched and opened, when it led to the record."""
    for path in ev.images(row):
        if re.search(r"\\users\\[^\\]+\\(?:downloads|desktop)\\[^\\]+\.(?:exe|msi|scr|com)$", path, re.I):
            return path
    return None


__all__ = ["RARE", "WEB_WORKERS", "decoded", "downloaded", "hostile", "ordinary", "said", "text_of", "typed"]
