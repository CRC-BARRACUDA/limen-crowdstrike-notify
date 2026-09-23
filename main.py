#!/usr/bin/env python3
"""crowdstrike-notify — show a text message on CrowdStrike fleet hosts.

Optional companion to the ``crowdstrike`` module, which it depends on for
authentication and the live host inventory. For the chosen hosts it runs an
**OS-appropriate script over Falcon Real Time Response (RTR)** to display a
popup dialog or a desktop notification — the remote OS (from the inventory)
selects the script:

  * Windows  -> popup: ``msg.exe`` message box (signed built-in, straight from
                SYSTEM); notification: a WinRT ``ToastGeneric`` toast shown via
                PowerShell's registered AUMID, launched into the user's session
  * macOS    -> ``osascript`` dialog / notification, run as the console user
  * Linux    -> ``zenity`` / ``notify-send`` as the GUI user, ``wall`` fallback

The Windows toast uses ``CreateToastNotifier`` with PowerShell's own registered
AppUserModelID (``_PS_AUMID``) — a toast only displays for a registered AUMID
(so the toast's app name reads "Windows PowerShell"; a custom name needs a
registered app id). ``Show()`` is denied from SYSTEM, so the RTR runscript (which
runs as SYSTEM) grabs the logged-on user's session token and ``CreateProcessAsUser``
launches the toast PowerShell with ``CREATE_NO_WINDOW`` (``_LAUNCH_CS``) — real
toast, in the user's session, with no window. No scheduled task, no WSH, no
``conhost --headless``. Note: session-token APIs may draw EDR attention.

Methods:
  ui             -> compose form + host picker
  fetch          -> load the inventory from the ``crowdstrike`` capability
  send_all       -> notify every listed host
  send_selected  -> notify every ticked host

NOTE: the RTR calls and notification scripts require a configured ``crowdstrike``
module and a Falcon tenant with RTR enabled; they can't be exercised offline and
the per-OS scripts are sensible starting points to tune for your environment.
"""
import json
import os
import urllib.request
from collections import defaultdict

from limen_sdk import (
    Button,
    Catalog,
    Label,
    Module,
    Row,
    Select,
    Separator,
    Table,
    Text,
    Window,
)

# The checkbox widget arrived in a later host SDK; on an older host, degrade to a
# read-only table + "send to all" instead of failing.
try:
    from limen_sdk import Checkbox
except ImportError:  # pragma: no cover
    Checkbox = None

CAT = Catalog.from_dir(os.path.dirname(os.path.abspath(__file__)), ("en", "uk"))
_lang = {"code": "en"}


def t(key, **args):
    """Translate for the language the host last reported."""
    return CAT.tr(_lang["code"], key, **args)


m = Module("crowdstrike-notify", ["crowdstrike.notify"])


def _sync_locale():
    """Re-read the host's language before drawing."""
    try:
        _lang["code"] = m.host.locale()
    except Exception:  # noqa: BLE001
        pass  # keep the last language rather than failing to draw


def _wants_popup(params):
    """Whether the chosen kind is the popup rather than the notification.

    A `Select` hands back the text that was *shown*, so once the options are
    translated the value arrives in whatever language the form was drawn in.
    The English label is accepted alongside the current one so that switching
    language with the form already open cannot quietly turn a popup into a
    desktop notification — a different thing appearing on somebody's screen.
    """
    chosen = str(params.get("type", ""))
    return chosen in (t("ui.popup"), "Popup dialog")

# Last fetched inventory and a status line — both rendered in the UI.
_hosts = {"rows": None}
_status = {"msg": ""}


# --------------------------------------------------------------------------- #
# Falcon RTR (uses the crowdstrike module's token + API base).
# --------------------------------------------------------------------------- #
def _http(method, url, token, body=None):
    headers = {"Authorization": f"Bearer {token}"}
    data = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode()
    req = urllib.request.Request(url, method=method, headers=headers, data=data)
    with urllib.request.urlopen(req, timeout=30) as resp:
        raw = resp.read().decode("utf-8")
        return resp.status, (json.loads(raw) if raw else {})


def _auth(host):
    """Bearer token + API base from the crowdstrike capability."""
    token = (host.call("crowdstrike", "token", {}) or {}).get("token")
    base = (host.call("crowdstrike", "api", {}) or {}).get(
        "base_url", "https://api.crowdstrike.com"
    ).rstrip("/")
    if not token:
        raise RuntimeError("no CrowdStrike token — configure the crowdstrike module first")
    return token, base


def _rtr_run(host, platform, token, base, host_ids, script):
    """Init a batch RTR session over `host_ids` and run `script` as an admin
    runscript. Logs each step and every per-host outcome so failures are
    diagnosable. Returns (ok, failed)."""
    host.log(f"cs-notify[{platform}]: {len(host_ids)} host(s); script: {script[:400]}")

    st, init = _http(
        "POST",
        f"{base}/real-time-response/combined/batch-init-session/v1",
        token,
        {"host_ids": host_ids, "timeout": 30},
    )
    host.log(f"cs-notify[{platform}]: init HTTP {st}: {json.dumps(init)[:800]}")
    batch_id = init.get("batch_id")
    if not batch_id:
        raise RuntimeError(f"RTR session init returned no batch_id (RTR enabled?) HTTP {st}")

    command_string = "runscript -Raw=```" + script + "```"
    st, res = _http(
        "POST",
        f"{base}/real-time-response/combined/batch-admin-command/v1",
        token,
        {"batch_id": batch_id, "base_command": "runscript", "command_string": command_string},
    )
    host.log(f"cs-notify[{platform}]: command HTTP {st}: {json.dumps(res)[:1500]}")

    per_host = res.get("combined", {}).get("resources", {})
    ok = failed = 0
    for hid, r in per_host.items():
        stderr = r.get("stderr") or ""
        errors = r.get("errors") or []
        if stderr or errors or r.get("complete") is False:
            failed += 1
            host.log(
                f"cs-notify[{platform}]: host {hid} FAILED — "
                f"complete={r.get('complete')} stderr={stderr!r} "
                f"errors={errors} stdout={(r.get('stdout') or '')[:300]!r}"
            )
        else:
            ok += 1
    # Any host the API didn't report on counts as failed.
    missing = len(host_ids) - len(per_host)
    if missing > 0:
        failed += missing
        host.log(f"cs-notify[{platform}]: {missing} host(s) missing from the response")
    return ok, failed


# --------------------------------------------------------------------------- #
# OS-specific notification scripts.
# --------------------------------------------------------------------------- #
def _sanitize(text):
    # The message is embedded in shell / PowerShell / AppleScript strings inside a
    # ```...``` RTR block, each with different quoting rules. Rather than escape
    # for every context, strip the characters that could break out — safe over
    # perfectly faithful (a notification rarely needs quotes/backslashes).
    t = (text or "").replace("\r", " ").replace("\n", " ")
    for ch in "`$\\\"'":
        t = t.replace(ch, "")
    return t


# PowerShell's own registered AppUserModelID. A toast is shown only for a
# *registered* AUMID (an unregistered one is dropped silently); PowerShell's is
# always present, so using it makes the toast reliably appear — and lets the
# modern ToastGeneric template work.
_PS_AUMID = "{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\WindowsPowerShell\\v1.0\\powershell.exe"


def _xml(text):
    """Escape text for embedding in the toast XML document."""
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _win_toast(msg, title):
    """The PowerShell for a WinRT toast (ToastGeneric): `title` heading + `msg`
    body, shown via PowerShell's registered AUMID (an unregistered id is dropped
    silently). Must run in the user's session — Show() is E_ACCESSDENIED from
    SYSTEM."""
    doc = (
        '<toast><visual><binding template="ToastGeneric">'
        f"<text>{_xml(title)}</text>"
        f"<text>{_xml(msg)}</text>"
        "</binding></visual></toast>"
    )
    return (
        "[void][Windows.UI.Notifications.ToastNotificationManager,Windows.UI.Notifications,ContentType=WindowsRuntime];"
        # RTR's PowerShell starts fresh, so load the XmlDocument WinRT type too
        # (an interactive session often has it already — RTR does not).
        "[void][Windows.Data.Xml.Dom.XmlDocument,Windows.Data.Xml.Dom,ContentType=WindowsRuntime];"
        "$x=New-Object Windows.Data.Xml.Dom.XmlDocument;"
        f"$x.LoadXml('{doc}');"
        f"[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('{_PS_AUMID}')"
        ".Show((New-Object Windows.UI.Notifications.ToastNotification $x))"
    )


# C# that starts a process in the logged-on user's session with NO window. SYSTEM
# (which the RTR runscript is) grabs the active console session's user token and
# CreateProcessAsUser's the target with CREATE_NO_WINDOW — so the toast runs in the
# user's session (where Show() is allowed, unlike SYSTEM) with zero console. This
# is the only path to a real toast AND no flash without the WSH/conhost launchers
# policy blocks; note session-token APIs may draw EDR attention.
_LAUNCH_CS = r'''using System;
using System.Runtime.InteropServices;
public class LimenLaunch{
[DllImport("kernel32.dll")] static extern uint WTSGetActiveConsoleSessionId();
[DllImport("wtsapi32.dll",SetLastError=true)] static extern bool WTSQueryUserToken(uint s,out IntPtr t);
[DllImport("advapi32.dll",SetLastError=true)] static extern bool DuplicateTokenEx(IntPtr t,uint a,IntPtr sa,int il,int tt,out IntPtr nt);
[DllImport("userenv.dll",SetLastError=true)] static extern bool CreateEnvironmentBlock(out IntPtr e,IntPtr t,bool inh);
[DllImport("userenv.dll",SetLastError=true)] static extern bool DestroyEnvironmentBlock(IntPtr e);
[DllImport("kernel32.dll",SetLastError=true)] static extern bool CloseHandle(IntPtr h);
[DllImport("advapi32.dll",SetLastError=true,CharSet=CharSet.Unicode)] static extern bool CreateProcessAsUser(IntPtr t,string app,string cmd,IntPtr pa,IntPtr ta,bool inh,uint f,IntPtr env,string dir,ref SI si,out PI pi);
[StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)] struct SI{public int cb;public string a,b,c;public int d,e,f,g,h,i,j,k;public short l,m;public IntPtr n,o,p,q;}
[StructLayout(LayoutKind.Sequential)] struct PI{public IntPtr a,b;public int c,d;}
public static void AsUser(string cmd){
uint s=WTSGetActiveConsoleSessionId();if(s==0xFFFFFFFF)return;
IntPtr t;if(!WTSQueryUserToken(s,out t))return;
IntPtr d;if(!DuplicateTokenEx(t,0x02000000,IntPtr.Zero,2,1,out d)){CloseHandle(t);return;}
IntPtr env=IntPtr.Zero;CreateEnvironmentBlock(out env,d,false);
SI si=new SI();si.cb=Marshal.SizeOf(si);si.b="winsta0\\default";
PI pi;
CreateProcessAsUser(d,null,cmd,IntPtr.Zero,IntPtr.Zero,false,0x08000400,env,null,ref si,out pi);
if(pi.a!=IntPtr.Zero)CloseHandle(pi.a);
if(pi.b!=IntPtr.Zero)CloseHandle(pi.b);
if(env!=IntPtr.Zero)DestroyEnvironmentBlock(env);
CloseHandle(d);CloseHandle(t);
}
}'''


def _win_toast_launch(msg, title):
    """Show the toast in the user's session with NO window: write the toast script,
    then (as SYSTEM) CreateProcessAsUser a hidden `powershell -File` with
    CREATE_NO_WINDOW via `_LAUNCH_CS`. Fire-and-forget — returns within RTR's 30s."""
    toast = (
        _win_toast(msg, title)
        + ";Start-Sleep -Seconds 2;"
        "Remove-Item -LiteralPath $PSCommandPath -Force -ErrorAction SilentlyContinue"
    )
    return (
        "$toast=@'\n" + toast + "\n'@\n"
        "$tf=Join-Path $env:PUBLIC 'limen_notify.ps1'\n"
        "Set-Content -LiteralPath $tf -Value $toast -Encoding UTF8\n"
        "$src=@'\n" + _LAUNCH_CS + "\n'@\n"
        "Add-Type -TypeDefinition $src\n"
        "[LimenLaunch]::AsUser('powershell.exe -NoProfile -ExecutionPolicy Bypass "
        "-WindowStyle Hidden -File \"'+$tf+'\"')"
    )


def _message_part(p, msg, popup, title):
    """The OS-specific script that shows `title`/`msg` as a popup vs a notification."""
    if "win" in p:
        # Popup -> msg.exe message box, straight from SYSTEM (signed built-in).
        # Notification -> the WinRT toast (PowerShell's registered AUMID), launched
        # into the user's session with no window via _win_toast_launch (a toast is
        # E_ACCESSDENIED from SYSTEM).
        if popup:
            return f'msg * /TIME:120 "{title}: {msg}"'
        return _win_toast_launch(msg, title)
    if "mac" in p or "darwin" in p:
        verb = (
            f'display dialog "{msg}" buttons {{"OK"}} with title "{title}"'
            if popup
            else f'display notification "{msg}" with title "{title}"'
        )
        return (
            'u=$(stat -f%Su /dev/console); '
            f"launchctl asuser $(id -u \"$u\") sudo -u \"$u\" osascript -e '{verb}'"
        )
    # Linux: zenity dialog (popup) / notify-send (notification) as the GUI user;
    # fall back to `wall` (all terminals) when there's no usable graphical session.
    gui = (
        f'zenity --info --title="{title}" --text="{msg}"'
        if popup
        else f'notify-send -u critical "{title}" "{msg}"'
    )
    return (
        "u=$(who 2>/dev/null | awk 'NR==1{print $1}'); "
        'if [ -n "$u" ]; then uid=$(id -u "$u"); '
        f'sudo -u "$u" DISPLAY=:0 DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus" {gui} '
        f'2>/dev/null || wall "{title}: {msg}"; else wall "{title}: {msg}"; fi'
    )


def _script_for(platform, message, popup, title):
    """The RTR script for one OS: show the message as a popup or notification."""
    msg = _sanitize(message)
    if not msg.strip():
        return ""
    ttl = _sanitize(title) or "Message"
    return _message_part((platform or "").lower(), msg, popup, ttl)


def _notify(host, targets, message, popup, title):
    """`targets`: [{id, platform}]. Group by OS and run one RTR batch each."""
    if not (message or "").strip():
        return "enter a message"
    if not targets:
        return t("msg.none")
    try:
        token, base = _auth(host)
    except Exception as exc:  # noqa: BLE001
        host.log(f"cs-notify: auth failed: {exc}")
        return str(exc)
    by_os = defaultdict(list)
    for t in targets:
        by_os[t.get("platform", "")].append(t["id"])
    kind = "popup" if popup else "notification"
    host.log(f"cs-notify: sending {kind} to "
             f"{len(targets)} host(s) across {len(by_os)} OS group(s)")
    ok = failed = 0
    for platform, ids in by_os.items():
        try:
            o, f = _rtr_run(host, platform or "?", token, base, ids,
                            _script_for(platform, message, popup, title))
            ok += o
            failed += f
        except Exception as exc:  # noqa: BLE001
            failed += len(ids)
            host.log(f"cs-notify[{platform or '?'}]: batch raised: {exc}")
    host.log(f"cs-notify: done — {ok} ok, {failed} failed")
    return t("msg.sent", n=ok) + (t("msg.sent_failed", n=failed) if failed else "")


# --------------------------------------------------------------------------- #
# Methods.
# --------------------------------------------------------------------------- #
@m.method("fetch")
def fetch(params, host):
    """Load the host inventory from the crowdstrike capability, then re-render."""
    try:
        inv = host.call("crowdstrike", "hosts", {})
        # Only reachable hosts — an unreachable one can't receive a notification.
        rows = inv.get("accessible", []) if isinstance(inv, dict) else []
        _hosts["rows"] = rows
        _status["msg"] = t("msg.hosts", n=len(rows))
    except Exception as exc:  # noqa: BLE001
        _hosts["rows"] = None
        _status["msg"] = t("msg.fetch_failed", err=exc)
        host.log(f"crowdstrike-notify: fetch failed: {exc}")
    return m._view_spec()


def _targets_from(rows):
    return [{"id": h["id"], "platform": h.get("platform", "")} for h in rows if h.get("id")]


@m.method("send_all")
def send_all(params, host):
    """Notify every host in the current list."""
    popup = _wants_popup(params)
    _status["msg"] = _notify(host, _targets_from(_hosts["rows"] or []),
                             params.get("message", ""), popup, params.get("title", ""))
    return m._view_spec()


@m.method("send_selected")
def send_selected(params, host):
    """Notify every host whose checkbox is ticked."""
    rows = _hosts["rows"] or []
    selected = [h for h in rows if params.get(f"sel_{h.get('id')}")]
    if not selected:
        _status["msg"] = "no hosts selected — tick at least one"
        return m._view_spec()
    popup = _wants_popup(params)
    _status["msg"] = _notify(host, _targets_from(selected),
                             params.get("message", ""), popup, params.get("title", ""))
    return m._view_spec()


@m.ui
def ui():
    _sync_locale()
    widgets = [
        Label(t("ui.title"), style="heading"),
        Label(t("ui.subtitle"), style="weak"),
        Text("title", label=t("ui.title_field"), placeholder=t("ui.title_hint"),
             default=t("ui.message")),
        Text("message", label=t("ui.message"), placeholder=t("ui.message_hint")),
        Select("type", [t("ui.popup"), t("ui.desktop")], label=t("ui.show_as")),
    ]
    rows = _hosts["rows"]

    # Toolbar: Fetch, plus — once hosts are listed — Send to Selected Hosts.
    toolbar = [Button(t("ui.fetch"), calls="fetch", primary=True)]
    if rows is not None:
        toolbar.append(Button(
            t("ui.send_selected"),
            calls=("send_selected" if Checkbox is not None else "send_all"),
        ))
    widgets.append(Row(toolbar))

    if _status["msg"]:
        widgets.append(Label(_status["msg"], style="weak"))

    if rows is not None:
        widgets.append(Separator())
        widgets.append(Label(t("ui.reachable", n=len(rows)), style="strong"))
        if Checkbox is not None:
            # One unchecked checkbox per host (ticked ids drive send_selected),
            # with a muted, wrapping line of the rest below it: OS, serial, tags,
            # and device id.
            for h in rows:
                hid = h.get("id", "")
                parts = [
                    h.get("os", ""),
                    f"SN {h['serial']}" if h.get("serial") else "",
                    h.get("tags", ""),
                    f"id {hid}" if hid else "",
                ]
                detail = "   ·   ".join(p for p in parts if p)
                widgets.append(Checkbox(f"sel_{hid}", label=h.get("hostname", "?")))
                widgets.append(Label("      " + detail, style="weak"))
        else:
            # Older host without the checkbox widget: read-only table (the toolbar
            # button falls back to notifying all listed hosts).
            widgets.append(Table(
                [t("col.hostname"), t("col.os"), t("col.serial"), t("col.id")],
                [[h.get("hostname", ""), h.get("os", ""), h.get("serial", ""),
                  h.get("id", "")] for h in rows],
            ))
    return Window(t("ui.title"), widgets)


m.run()
