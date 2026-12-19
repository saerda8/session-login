"""输入 Session JSON → 用本地普通 Chrome 或 比特指纹浏览器 打开已登录 chatgpt.com 的窗口。

完全不使用 Playwright 等自动化框架：
- Chrome 模式：后台空白页离线落盘加密登录 Cookie（保留已有放行凭证），再零调试参数拉起真 Chrome；
- 比特浏览器模式：通过比特官方本地管理口（127.0.0.1:54345）列出 1~10+ 号窗口，按数字选窗口写入分片 Cookie 并直接打开官网；
- 账号与窗口对照管理：统一账号库，支持双端占用总览、切换、退出清空（Chrome 目录或比特指定窗口）、删号双端联动清理。
"""
from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import json
import os
import random
import re
import secrets
import shutil
import socket
import sqlite3
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from urllib.parse import urlencode

for _stream_name in ("stdout", "stderr"):
    _stream = getattr(sys, _stream_name, None)
    if hasattr(_stream, "reconfigure"):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

CHATGPT = "https://chatgpt.com/"
HERE = Path(__file__).resolve().parent
LEGACY_PROFILE = HERE / "profile"
PROFILES = HERE / "profiles"
ACCOUNTS = HERE / "accounts"
BIT_STATE_FILE = HERE / "bit_state.json"
DEFAULT_SESSION_FILE = HERE / "session.json"
COOKIE_NAME = "__Secure-next-auth.session-token"
# 换号或重登时需要清除的 ChatGPT 旧账号身份相关 Cookie（保留 cf_clearance / __cf_bm 等放行凭证）
AUTH_COOKIE_EXACT = {
    COOKIE_NAME,
    "_account",
    "oai-sc",
    "oai-mweb-auth-pending",
    "oai-client-session-epoch",
    "__Host-next-auth.csrf-token",
    "__Secure-next-auth.callback-url",
}


def _is_stale_auth_cookie(name: str, clear_oai_did: bool = False) -> bool:
    if name in AUTH_COOKIE_EXACT or name.startswith(f"{COOKIE_NAME}."):
        return True
    if clear_oai_did and name in (
        "oai-did",
        "oai-did-first-seen",
        "_puid",
        "oai-client-auth-info",
    ):
        return True
    return False
CHUNK_SIZE = 3933
COOKIE_TTL_SECONDS = 30 * 86400
DEFAULT_BIT_API = "http://127.0.0.1:54345"
DEFAULT_BIT_EXE = r"D:\bitbrowser\比特浏览器.exe"
REMARK_PREFIX = "ChatGPT: "


def _safe(name: str) -> str:
    return re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", str(name)).strip() or "unknown"


def session_identity(data: dict) -> str:
    session = data.get("session") if isinstance(data.get("session"), dict) else data
    user = session.get("user") if isinstance(session.get("user"), dict) else {}
    email = str(user.get("email") or session.get("email") or "").strip().lower()
    if email:
        return email
    account = session.get("account") if isinstance(session.get("account"), dict) else {}
    return str(account.get("id") or session.get("account_id") or "").strip()


def read_session(value: str) -> dict[str, str]:
    text = str(value or "").strip()
    if not text:
        raise SystemExit("请把 Session JSON 保存为 session.json，或用 --session 指定文件/内容")
    candidate = Path(text)
    try:
        is_file = candidate.is_file()
    except OSError:
        is_file = False
    if is_file:
        text = candidate.read_text(encoding="utf-8-sig")
    if not text.strip():
        raise SystemExit("Session 文件还是空的，请先粘贴 Session 再运行")
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise SystemExit("Session 不是合法 JSON") from exc
    if not isinstance(data, dict):
        raise SystemExit("Session JSON 必须是对象")
    session = data.get("session") if isinstance(data.get("session"), dict) else data
    token = str(session.get("sessionToken") or session.get("session_token") or "").strip()
    if not token:
        raise SystemExit("这个 Session 里没有 sessionToken，无法登录")
    user = session.get("user") if isinstance(session.get("user"), dict) else {}
    statsig = session.get("statsigContext") if isinstance(session.get("statsigContext"), dict) else {}
    return {
        "session_token": token,
        "email": str(user.get("email") or "").strip(),
        "identity": session_identity(data),
        "device_id": str(statsig.get("deviceId") or statsig.get("deviceID") or "").strip(),
        "user_agent": str(statsig.get("userAgent") or "").strip(),
        "raw": text,
    }


def account_profile_dir(identity: str, profiles_root: Path = PROFILES) -> Path:
    return profiles_root / _safe(identity or "default")


def profile_has_login(profile_dir: Path) -> bool:
    """判断该 Chrome 目录里是否已存在未过期的登录分片 Cookie（用于避免用旧 Session 覆盖手动登录好的窗口）。"""
    db = profile_dir / "Default" / "Network" / "Cookies"
    if not db.is_file():
        return False
    try:
        con = sqlite3.connect(f"file:{db}?mode=ro&immutable=1", uri=True, timeout=2)
        try:
            now_chrome = int((time.time() + 11644473600) * 1_000_000)
            row = con.execute(
                "select count(*) from cookies where name like '__Secure-next-auth.session-token%'"
                " and (expires_utc = 0 or expires_utc > ?)",
                (now_chrome,),
            ).fetchone()
            return bool(row and row[0])
        finally:
            con.close()
    except Exception:
        return False


DEVICE_IDS_FILE = HERE / "devices.json"


def _load_devices(state_file: Path = DEVICE_IDS_FILE) -> dict:
    if not state_file.is_file():
        return {}
    try:
        data = json.loads(state_file.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _save_devices(mapping: dict, state_file: Path = DEVICE_IDS_FILE) -> None:
    state_file.write_text(json.dumps(mapping, ensure_ascii=False, indent=2), encoding="utf-8")


def resolve_device_identity(
    identity: str,
    existing_did: str = "",
    device_id: str = "",
    state_file: Path = DEVICE_IDS_FILE,
) -> dict:
    """为账号取一个固定的设备身份：同一账号跨 IP、跨窗口始终保持同一套 oai-did。

    优先级：会话记录里的 statsigContext.deviceId > 窗口已有的 oai-did > 本地存档 > 新生成。
    会话记录里的设备标识是服务端认识的唯一身份，必须原样沿用，否则会被当成“换设备”。
    """
    key = _safe(identity or "default")
    devices = _load_devices(state_file)
    rec = devices.get(key)
    now = int(time.time())
    session_did = str(device_id or "").strip()
    if session_did:
        if isinstance(rec, dict) and rec.get("did") == session_did:
            try:
                first = int(rec.get("first_seen") or now)
            except (TypeError, ValueError):
                first = now
        else:
            first = now
            devices[key] = {"did": session_did, "first_seen": first}
            try:
                _save_devices(devices, state_file)
            except Exception:
                pass
        return {"did": session_did, "first_seen": first}
    if isinstance(rec, dict) and rec.get("did"):
        try:
            first = int(rec.get("first_seen") or now)
        except (TypeError, ValueError):
            first = now
        return {"did": str(rec["did"]), "first_seen": first}
    did = str(existing_did or "").strip() or str(uuid.uuid4())
    devices[key] = {"did": did, "first_seen": now}
    try:
        _save_devices(devices, state_file)
    except Exception:
        pass
    return {"did": did, "first_seen": now}


def _load_bit_state(state_file: Path = BIT_STATE_FILE) -> dict[str, str]:
    if not state_file.is_file():
        return {}
    try:
        data = json.loads(state_file.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return {str(k): str(v) for k, v in data.items() if v}
    except Exception:
        pass
    return {}


def _save_bit_state(mapping: dict[str, str], state_file: Path = BIT_STATE_FILE) -> None:
    clean = {str(k): str(v) for k, v in sorted(mapping.items()) if v}
    if not clean:
        if state_file.is_file():
            state_file.unlink()
        return
    state_file.write_text(json.dumps(clean, ensure_ascii=False, indent=2), encoding="utf-8")


def save_account(raw: str, identity: str, directory: Path = ACCOUNTS) -> str:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{_safe(identity)}.json"
    path.write_text(raw, encoding="utf-8")
    return path.stem


def list_accounts(directory: Path = ACCOUNTS) -> list[str]:
    if not directory.exists():
        return []
    return sorted(path.stem for path in directory.glob("*.json"))


def load_account(identity: str, directory: Path = ACCOUNTS) -> str:
    path = directory / f"{_safe(identity)}.json"
    if not path.is_file():
        raise SystemExit(f"没有保存过账号：{identity}")
    return path.read_text(encoding="utf-8-sig")


def logout_account_profile(identity: str, profiles_root: Path = PROFILES) -> bool:
    target = account_profile_dir(identity, profiles_root)
    if not target.exists():
        return False
    try:
        shutil.rmtree(target)
    except PermissionError as exc:
        raise SystemExit(f"无法清理 [{identity}] 的浏览器目录：请先关闭该账号正在打开的 Chrome 窗口") from exc
    return True


def _try_clear_bit_for_identity(
    identity: str,
    api_base: str | None = None,
    state_file: Path = BIT_STATE_FILE,
) -> list[str]:
    """删号时若比特客户端在线，顺便把登着该账号的比特窗口清空；离线则清本地状态记录。"""
    norm = identity.strip().lower()
    cleared_seqs: list[str] = []
    try:
        wins = list_bit_windows(api_base=api_base, auto_launch=False, state_file=state_file)
        target_remark = f"{REMARK_PREFIX}{identity}".lower()
        for win in wins:
            rem = str(win.get("remark") or "").strip().lower()
            if rem == target_remark or rem == f"{REMARK_PREFIX}{norm}":
                logout_bit_window(win, api_base=api_base, state_file=state_file)
                cleared_seqs.append(str(win.get("seq") or win.get("id")))
        return cleared_seqs
    except ( SystemExit, RuntimeError ):
        state = _load_bit_state(state_file)
        changed = False
        for seq_key, bound in list(state.items()):
            if bound.strip().lower() == norm:
                del state[seq_key]
                changed = True
        if changed:
            _save_bit_state(state, state_file)
        return []


def delete_account(
    identity: str,
    directory: Path = ACCOUNTS,
    profiles_root: Path = PROFILES,
    api_base: str | None = None,
    state_file: Path = BIT_STATE_FILE,
) -> bool:
    stem = _safe(identity)
    json_path = directory / f"{stem}.json"
    removed = False
    if profiles_root.exists():
        removed = logout_account_profile(identity, profiles_root) or removed
    try:
        if json_path.is_file():
            json_path.unlink()
            removed = True
    finally:
        _forget_retired_tokens(identity, directory)
    if _try_clear_bit_for_identity(identity, api_base=api_base, state_file=state_file):
        removed = True
    return removed


def delete_all_accounts(
    directory: Path = ACCOUNTS,
    profiles_root: Path = PROFILES,
    api_base: str | None = None,
    state_file: Path = BIT_STATE_FILE,
) -> int:
    names = list_accounts(directory)
    count = 0
    for name in names:
        if delete_account(name, directory, profiles_root, api_base=api_base, state_file=state_file):
            count += 1
    if profiles_root.exists():
        for sub in list(profiles_root.iterdir()):
            if sub.is_dir():
                try:
                    shutil.rmtree(sub)
                except PermissionError as exc:
                    raise SystemExit(f"目录占用中（{sub.name}），请先关闭对应的 Chrome 窗口") from exc
    _save_bit_state({}, state_file)
    return count


def clean_legacy_profile(legacy_dir: Path = LEGACY_PROFILE) -> bool:
    if not legacy_dir.exists():
        return False
    try:
        shutil.rmtree(legacy_dir)
    except PermissionError as exc:
        raise SystemExit("旧版 profile 目录仍被 Chrome 占用，请先关闭旧窗口后再清理") from exc
    return True


def session_cookies(
    session_token: str, expires: float | None = None, domain: str = ""
) -> list[dict[str, object]]:
    exp = float(time.time() + COOKIE_TTL_SECONDS if expires is None else expires)

    def base(name: str, value: str) -> dict[str, object]:
        item: dict[str, object] = {
            "name": name,
            "value": value,
            "secure": True,
            "httpOnly": True,
            "sameSite": "Lax",
            "expires": exp,
        }
        if domain:
            # 域级（.chatgpt.com）：与服务端下发的形态一致，避免主机级与域级两份同名分片打架
            item["domain"] = domain
            item["path"] = "/"
        else:
            item["url"] = CHATGPT
        return item

    if len(session_token) <= CHUNK_SIZE:
        return [base(COOKIE_NAME, session_token)]
    return [
        base(f"{COOKIE_NAME}.{index}", session_token[index * CHUNK_SIZE : (index + 1) * CHUNK_SIZE])
        for index in range((len(session_token) + CHUNK_SIZE - 1) // CHUNK_SIZE)
    ]


def bitbrowser_cookies(
    session_token: str,
    expires: float | None = None,
    device_id: str = "",
    domain: str = ".chatgpt.com",
) -> list[dict[str, object]]:
    """生成符合比特浏览器 Vt() 校验规则的分片 Cookie（必须含 domain / path / hostOnly）。

    统一按域级 .chatgpt.com 写入，并带上与会话记录一致的设备标识，形态与本地 Chrome 完全一致。
    """
    exp = int(time.time() + COOKIE_TTL_SECONDS if expires is None else expires)
    result: list[dict[str, object]] = []
    for item in session_cookies(session_token, expires=float(exp), domain=domain):
        result.append(
            {
                "name": item["name"],
                "value": item["value"],
                "domain": domain,
                "path": "/",
                "hostOnly": False,
                "secure": True,
                "httpOnly": True,
                "sameSite": "Lax",
                "expirationDate": exp,
            }
        )
    if device_id:
        result.append(
            {
                "name": "oai-did",
                "value": device_id,
                "domain": domain,
                "path": "/",
                "hostOnly": False,
                "secure": True,
                "httpOnly": False,
                "sameSite": "Lax",
                "expirationDate": int(time.time() + 365 * 86400),
            }
        )
    return result


# ============================ 本地 Chrome 模式 ============================


def find_chrome_exe() -> str:
    env_chrome = os.environ.get("CHROME_PATH", "").strip()
    candidates = [
        env_chrome,
        shutil.which("chrome") or "",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        os.path.expandvars(r"%LOCALAPPDATA%\Google\Chrome\Application\chrome.exe"),
    ]
    for item in candidates:
        if item and Path(item).is_file():
            return str(Path(item))
    raise SystemExit("未找到本地 Google Chrome（可通过环境变量 CHROME_PATH 指定 chrome.exe 路径）")


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _cdp_call(ws_url: str, commands: list[tuple[str, dict]]) -> list[dict]:
    rest = ws_url.split("ws://", 1)[1]
    host_port, path_part = rest.split("/", 1)
    host, port_str = host_port.split(":", 1)
    req_path = "/" + path_part

    with socket.create_connection((host, int(port_str)), timeout=10) as sock:
        sec_key = base64.b64encode(os.urandom(16)).decode("ascii")
        handshake = (
            f"GET {req_path} HTTP/1.1\r\n"
            f"Host: {host}:{port_str}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {sec_key}\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
        )
        sock.sendall(handshake.encode("ascii"))
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = sock.recv(4096)
            if not chunk:
                raise RuntimeError("浏览器本地握手中断")
            buf += chunk

        def send_json(obj: dict) -> None:
            payload = json.dumps(obj).encode("utf-8")
            mask = os.urandom(4)
            frame = bytearray([0x81])
            length = len(payload)
            if length < 126:
                frame.append(0x80 | length)
            elif length < 65536:
                frame.append(0x80 | 126)
                frame.extend(struct.pack("!H", length))
            else:
                frame.append(0x80 | 127)
                frame.extend(struct.pack("!Q", length))
            frame.extend(mask)
            frame.extend(b ^ mask[i % 4] for i, b in enumerate(payload))
            sock.sendall(bytes(frame))

        def recv_exact(size: int) -> bytes:
            out = b""
            while len(out) < size:
                part = sock.recv(size - len(out))
                if not part:
                    raise EOFError()
                out += part
            return out

        def recv_frame() -> tuple[int, bytes]:
            b1, b2 = recv_exact(2)
            length = b2 & 0x7F
            if length == 126:
                length = struct.unpack("!H", recv_exact(2))[0]
            elif length == 127:
                length = struct.unpack("!Q", recv_exact(8))[0]
            mask = recv_exact(4) if (b2 & 0x80) else None
            data = recv_exact(length)
            if mask:
                data = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
            return b1 & 0x0F, data

        responses: list[dict] = []
        attached_session = ""
        for idx, command in enumerate(commands, 1):
            method, params = command[0], command[1]
            session_id = str(command[2]) if len(command) > 2 else ""
            if session_id == "$attach":
                session_id = attached_session
            message: dict = {"id": idx, "method": method, "params": params}
            if session_id:
                message["sessionId"] = session_id
            send_json(message)
            while True:
                try:
                    opcode, raw = recv_frame()
                except EOFError:
                    break
                if opcode == 0x8:
                    break
                if opcode == 0x9:
                    pong = bytearray([0x8A, 0x80]) + os.urandom(4)
                    sock.sendall(bytes(pong))
                    continue
                if opcode == 0x1:
                    msg = json.loads(raw.decode("utf-8"))
                    if msg.get("id") == idx:
                        if "error" in msg:
                            raise RuntimeError(f"{method} 失败: {msg['error']}")
                        result = msg.get("result") or {}
                        if method == "Target.attachToTarget":
                            attached_session = str(result.get("sessionId") or "")
                        responses.append(result)
                        break
        return responses


def write_cookies_offline(
    profile_dir: Path,
    session_token: str,
    chrome_exe: str | None = None,
    device_id: str = "",
) -> None:
    """后台不联网打开空白页，仅替换 NextAuth 登录 Cookie（保留已有放行 Cookie）并落盘关闭。

    device_id 传入会话里记录的设备标识时，浏览器会沿用同一设备身份，服务端不会把它当成换设备。
    """
    exe = chrome_exe or find_chrome_exe()
    profile_dir.mkdir(parents=True, exist_ok=True)
    port = _free_port()
    proc = subprocess.Popen(
        [
            exe,
            f"--user-data-dir={profile_dir}",
            "--headless=new",
            "--no-first-run",
            "--no-default-browser-check",
            f"--remote-debugging-port={port}",
            "about:blank",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        ws_url = ""
        deadline = time.time() + 8.0
        while time.time() < deadline:
            if proc.poll() is not None:
                raise SystemExit(
                    f"该账号的 Chrome 窗口可能已经开着（目录：{profile_dir.name}）。\n"
                    "请先关闭该账号的 Chrome 窗口后再重新注入，或直接在已打开窗口操作。"
                )
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/json/version", timeout=0.5) as resp:
                    ws_url = str(json.loads(resp.read().decode("utf-8")).get("webSocketDebuggerUrl") or "")
                    if ws_url:
                        break
            except Exception:
                time.sleep(0.1)
        if not ws_url:
            raise SystemExit("等待本地 Chrome 写入凭证超时，请先关闭已打开的同账号 Chrome 窗口后重试")

        # Network 域只在页面通道可用；用它精确删除同名旧 Cookie，再统一写入新凭证。
        page_ws = ""
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/json/list", timeout=1.0) as resp:
                for target in json.loads(resp.read().decode("utf-8")):
                    if isinstance(target, dict) and target.get("type") == "page":
                        page_ws = str(target.get("webSocketDebuggerUrl") or "")
                        if page_ws:
                            break
        except Exception:
            page_ws = ""
        conn_ws = page_ws or ws_url

        existing = _cdp_call(conn_ws, [("Storage.getCookies", {})])[0].get("cookies") or []
        has_oai_did = False
        delete_cmds: list[tuple[str, dict]] = []
        fallback_expired: list[dict[str, object]] = []
        for ck in existing:
            ck_name = str(ck.get("name") or "")
            ck_domain = str(ck.get("domain") or "")
            if not ck_domain.lstrip(".").endswith("chatgpt.com"):
                continue
            if ck_name == "oai-did":
                has_oai_did = True
                if not device_id:
                    continue  # 没有对齐值就保留原设备标识
            elif not _is_stale_auth_cookie(ck_name, clear_oai_did=False):
                continue
            # 精确删除：域级 Cookie 用 domain+path，主机级 Cookie 用 url，避免同名旧值残留。
            cmd: dict[str, object] = {"name": ck_name, "path": ck.get("path") or "/"}
            if ck_domain.startswith("."):
                cmd["domain"] = ck_domain
                fallback_expired.append({**cmd, "value": "", "secure": True, "expires": 1.0})
            else:
                cmd["url"] = f"https://{ck_domain or 'chatgpt.com'}/"
                fallback_expired.append(
                    {"name": ck_name, "value": "", "url": cmd["url"], "path": cmd["path"],
                     "secure": True, "httpOnly": bool(ck.get("httpOnly", False)), "expires": 1.0}
                )
            delete_cmds.append(("Network.deleteCookies", cmd))

        exp = float(time.time() + COOKIE_TTL_SECONDS)
        # 与服务端 Set-Cookie 保持同形态：登录分片写成域级 .chatgpt.com。
        # 若写成主机级，浏览器运行时会再生成一份域级副本，支付/刷新时新值被旧值压住导致掉登录。
        new_cookies: list[dict[str, object]] = []
        for item in session_cookies(session_token):
            new_cookies.append(
                {
                    "name": item["name"],
                    "value": item["value"],
                    "domain": ".chatgpt.com",
                    "path": "/",
                    "secure": True,
                    "httpOnly": True,
                    "sameSite": "Lax",
                    "expires": exp,
                }
            )
        did_value = device_id or ("" if has_oai_did else str(uuid.uuid4()))
        if did_value:
            new_cookies.append(
                {
                    "name": "oai-did",
                    "value": did_value,
                    "domain": ".chatgpt.com",
                    "path": "/",
                    "secure": True,
                    "httpOnly": False,
                    "sameSite": "Lax",
                    "expires": float(time.time() + 365 * 86400),
                }
            )
        if page_ws and delete_cmds:
            _cdp_call(page_ws, delete_cmds)
        else:
            cmds_fallback: list[tuple[str, dict]] = []
            if fallback_expired:
                cmds_fallback.append(("Storage.setCookies", {"cookies": fallback_expired}))
            cmds_fallback.append(("Storage.setCookies", {"cookies": new_cookies}))
            cmds_fallback.append(("Browser.close", {}))
            _cdp_call(ws_url, cmds_fallback)
            proc.wait(timeout=8)
            return
        _cdp_call(ws_url, [("Storage.setCookies", {"cookies": new_cookies}), ("Browser.close", {})])
        proc.wait(timeout=8)
    finally:
        if proc.poll() is None:
            proc.kill()


def open_clean_chrome(
    profile_dir: Path,
    url: str = CHATGPT,
    chrome_exe: str | None = None,
    sync_identity: str = "",
) -> None:
    """以纯原生普通模式拉起 Chrome（无自动化标志），并为该窗口保持一条本地回读通道。

    回读通道只监听本机回环端口，用于在支付、续订等触发令牌换发后，把窗口里最新的
    登录凭据自动写回账号存档，避免下一次打开仍用旧值而掉登录。
    """
    exe = chrome_exe or find_chrome_exe()
    creationflags = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(
        subprocess, "CREATE_NEW_PROCESS_GROUP", 0
    )
    port = _load_debug_port(profile_dir)
    if not (port and _port_alive(port)):
        port = _free_port()
        _remember_debug_port(profile_dir, port)
    subprocess.Popen(
        [
            exe,
            f"--user-data-dir={profile_dir}",
            "--no-first-run",
            "--no-default-browser-check",
            f"--remote-debugging-port={port}",
            url,
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        close_fds=True,
        creationflags=creationflags,
    )
    if sync_identity:
        start_session_sync(port, sync_identity)


DEBUG_PORT_FILE = ".debug_port"
WATCH_PID_FILE = ".watch_pid"


def _log_sync(identity: str, message: str) -> None:
    try:
        with (account_profile_dir(identity) / ".sync.log").open("a", encoding="utf-8") as fh:
            fh.write(f"{time.strftime('%m-%d %H:%M:%S')} {message}\n")
    except Exception:
        pass


def _log_preopen_check(
    identity: str, alive: bool, why: str, source: str = ""
) -> None:
    """记录打开浏览器前的只读校验结果，用于区分是 Session 本身失效还是打开后失效。"""
    try:
        key = identity or "default"
        account_profile_dir(key).mkdir(parents=True, exist_ok=True)
        origin = f"（{source}）" if source else ""
        status = "有效" if alive else "失效"
        _log_sync(key, f"打开前只读校验 accessToken{origin}：{status} - {why}")
    except Exception:
        pass


def _load_watch_pids(profile_dir: Path) -> dict[str, int]:
    path = profile_dir / WATCH_PID_FILE
    try:
        raw = path.read_text(encoding="utf-8").strip()
    except Exception:
        return {}
    if not raw:
        return {}
    if raw.isdigit():
        return {"": int(raw)}  # 旧版单守护记录
    try:
        data = json.loads(raw)
    except Exception:
        return {}
    if not isinstance(data, dict):
        return {}
    out: dict[str, int] = {}
    for key, value in data.items():
        try:
            out[str(key)] = int(value)
        except (TypeError, ValueError):
            continue
    return out


def _stop_old_watcher(profile_dir: Path, key: str = "") -> None:
    pids = _load_watch_pids(profile_dir)
    if not pids:
        return
    if "" in pids:
        # 旧版纯数字记录：分不清目标，直接结束，后续按新格式重写
        doomed = pids
        remaining: dict[str, int] = {}
    else:
        # 同一账号的 Chrome profile 同时只可能开一个窗口，端口换过就说明旧守护已无宿主
        doomed = {
            k: v for k, v in pids.items()
            if k == key or (key.startswith("chrome:") and k.startswith("chrome:"))
        }
        remaining = {k: v for k, v in pids.items() if k not in doomed}
    for pid in doomed.values():
        if pid > 0:
            subprocess.run(["taskkill", "/PID", str(pid), "/F"], capture_output=True)
    path = profile_dir / WATCH_PID_FILE
    try:
        if remaining:
            path.write_text(json.dumps(remaining), encoding="utf-8")
        elif path.exists():
            path.unlink()
    except Exception:
        pass


def start_session_sync(target: object, identity: str, key: str = "") -> None:
    """默认开启：起一个独立守护进程，窗口开着时持续回写凭据、掉登录自动自愈、拦住退出跳转。

    独立进程不依赖主菜单是否还活着，关掉命令行也不会停。
    target 可以是本地 Chrome 的调试端口，也可以是比特窗口返回的 CDP http 地址；同一账号的
    多个窗口各自记一个 pid，只替换同一目标的旧守护，互不误杀。
    """
    if not identity:
        return
    profile_dir = account_profile_dir(identity)
    target_text = str(target).strip()
    if not target_text:
        return
    if not key:
        key = f"chrome:{target_text}" if target_text.isdigit() else target_text
    _stop_old_watcher(profile_dir, key)
    flags = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    proc = subprocess.Popen(
        [sys.executable, str(Path(__file__).resolve()), "--watch-session", target_text, identity],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        close_fds=True,
        creationflags=flags,
    )
    try:
        profile_dir.mkdir(parents=True, exist_ok=True)
        pids = _load_watch_pids(profile_dir)
        pids[key] = proc.pid
        (profile_dir / WATCH_PID_FILE).write_text(json.dumps(pids), encoding="utf-8")
    except Exception:
        pass
    _log_sync(identity, f"守护启动 target={target_text} pid={proc.pid}")


def _watch_base(target: object) -> str:
    """守护目标：本地 Chrome 传端口，比特浏览器传其 /browser/open 返回的 http 调试地址。"""
    text = str(target).strip().rstrip("/")
    if text.startswith("http://") or text.startswith("https://"):
        return text
    return f"http://127.0.0.1:{text}"


def _port_alive(target: object) -> bool:
    base = _watch_base(target)
    for path in ("/json/version", "/json"):
        try:
            with urllib.request.urlopen(f"{base}{path}", timeout=0.6):
                return True
        except Exception:
            continue
    return False


def _load_debug_port(profile_dir: Path) -> int:
    try:
        return int((profile_dir / DEBUG_PORT_FILE).read_text(encoding="utf-8").strip())
    except Exception:
        return 0


def _remember_debug_port(profile_dir: Path, port: int) -> None:
    try:
        profile_dir.mkdir(parents=True, exist_ok=True)
        (profile_dir / DEBUG_PORT_FILE).write_text(str(port), encoding="utf-8")
    except Exception:
        pass


def _token_chunks_from(ws_url: str) -> dict[str, str]:
    """只读本地 Cookie（不联网）：取出登录分片的名称与值。"""
    try:
        cookies = _cdp_call(ws_url, [("Storage.getCookies", {})])[0].get("cookies") or []
    except Exception:
        return {}
    out: dict[str, str] = {}
    ranks: dict[str, int] = {}
    for ck in cookies:
        name = str(ck.get("name") or "")
        if name != COOKIE_NAME and not name.startswith(f"{COOKIE_NAME}."):
            continue
        domain = str(ck.get("domain") or "")
        if not domain.lstrip(".").endswith("chatgpt.com"):
            continue
        # 同名分片同时存在主机级与域级时，域级是服务端写入的现行版本，优先采用
        rank = 1 if domain.startswith(".") else 0
        if name not in out or rank >= ranks.get(name, -1):
            out[name] = str(ck.get("value") or "")
            ranks[name] = rank
    return out


def _token_from_chunks(chunks: dict[str, str]) -> str:
    """重组登录令牌。分片必须从 .0 起连续，避免服务端换签写了一半时把残片写回存档。"""
    parsed: list[tuple[int, str]] = []
    for name, value in chunks.items():
        if name == COOKIE_NAME:
            continue
        if name.startswith(f"{COOKIE_NAME}."):
            try:
                parsed.append((int(name.rsplit(".", 1)[1]), value))
            except (TypeError, ValueError):
                continue
    if parsed:
        parsed.sort()
        if parsed[0][0] != 0 or [idx for idx, _ in parsed] != list(range(len(parsed))):
            return ""
        token = "".join(value for _, value in parsed)
        return token if len(token) >= 40 else ""
    whole = chunks.get(COOKIE_NAME, "")
    return whole if len(whole) >= 40 else ""


def _chunks_signature(chunks: dict[str, str]) -> str:
    if not chunks:
        return ""
    return hashlib.sha1(json.dumps(chunks, sort_keys=True).encode()).hexdigest()


def _merge_cookie_token(identity: str, token: str) -> bool:
    """把窗口本地拼出的登录令牌写回存档：只写本地文件，不联网、不触发服务端重签。"""
    if not token:
        return False
    try:
        old = json.loads(load_account(identity, ACCOUNTS))
    except Exception:
        return False
    if not isinstance(old, dict):
        return False
    before = json.dumps(old, ensure_ascii=False)
    target = old.get("session") if isinstance(old.get("session"), dict) else old
    prev_session = str(target.get("sessionToken") or "")
    prev_access = str(target.get("accessToken") or target.get("access_token") or "")
    target["sessionToken"] = token
    # 旧存档里两份令牌一致时一起换，避免 accessToken 停在过期值被误判成需要重新登录
    if "accessToken" in target and prev_access and prev_access == prev_session:
        target["accessToken"] = token
    after = json.dumps(old, ensure_ascii=False)
    if prev_session and prev_session != token:
        _remember_retired_tokens(identity, prev_session)
    if after == before:
        return False
    save_account(after, identity, ACCOUNTS)
    return True


def _account_record_path(identity: str) -> Path:
    return ACCOUNTS / f"{_safe(identity or 'default')}.json"


def _token_history_path(directory: Path | None = None) -> Path:
    return (directory if directory is not None else ACCOUNTS) / ".token_history"


def _token_fingerprint(token: str) -> str:
    text = str(token or "")
    if not text:
        return ""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:32]


def _load_retired_tokens(identity: str, directory: Path | None = None) -> list[str]:
    path = _token_history_path(directory)
    if not path.is_file():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return []
    if not isinstance(data, dict):
        return []
    items = data.get(_safe(identity or "default"))
    if not isinstance(items, list):
        return []
    return [str(item) for item in items if item]


def _remember_retired_tokens(
    identity: str, *tokens: str, directory: Path | None = None
) -> None:
    """记录已被页面轮换作废的令牌指纹（只存哈希，不存令牌原文）。"""
    fps = [_token_fingerprint(token) for token in tokens if token]
    fps = [fp for fp in fps if fp]
    if not fps:
        return
    path = _token_history_path(directory)
    data: dict = {}
    if path.is_file():
        try:
            loaded = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                data = loaded
        except Exception:
            data = {}
    key = _safe(identity or "default")
    existing = data.get(key) if isinstance(data.get(key), list) else []
    ordered = [str(item) for item in existing if item]
    changed = False
    for fp in fps:
        if fp in ordered:
            continue
        ordered.append(fp)
        changed = True
    if len(ordered) > 200:
        ordered = ordered[-200:]
        changed = True
    if not changed:
        return
    data[key] = ordered
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    except Exception:
        pass


def _forget_retired_tokens(identity: str, directory: Path | None = None) -> None:
    path = _token_history_path(directory)
    if not path.is_file():
        return
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return
    if not isinstance(data, dict):
        return
    key = _safe(identity or "default")
    if key not in data:
        return
    del data[key]
    try:
        if data:
            path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        else:
            path.unlink()
    except Exception:
        pass


def _is_retired_token(identity: str, token: str) -> bool:
    fp = _token_fingerprint(token)
    if not fp:
        return False
    return fp in _load_retired_tokens(identity)


def _prefer_newer_saved_info(
    info: dict, session_file: Path | None = None
) -> tuple[dict, bool]:
    """默认 session.json 还是旧令牌、而本机存档已经更新时，优先使用存档里的最新凭据。"""
    identity = str(info.get("identity") or "default")
    acct = _account_record_path(identity)
    if not acct.is_file():
        return info, False
    src = session_file if session_file is not None else DEFAULT_SESSION_FILE
    try:
        incoming = str(info.get("session_token") or "")
        saved = read_session(acct.read_text(encoding="utf-8-sig"))
        saved_token = str(saved.get("session_token") or "")
        if not saved_token or saved_token == incoming:
            return info, False
        # 已记录为轮换作废的令牌：即使把旧内容重新保存成更新的文件时间，也不覆盖当前登录态
        retired = _load_retired_tokens(identity)
        if _token_fingerprint(incoming) in retired:
            return saved, True
        # 兼容升级前的旧判断：该账号还没有令牌历史时，用文件时间兜底一次
        if not retired and src.is_file() and acct.stat().st_mtime > src.stat().st_mtime:
            src_info = read_session(src.read_text(encoding="utf-8-sig"))
            if (src_info.get("identity") or "default") != identity:
                return info, False
            if src_info.get("session_token") != incoming:
                return info, False
            _remember_retired_tokens(identity, incoming)
            return saved, True
        return info, False
    except (Exception, SystemExit):
        return info, False


def _resolve_token_before_write(
    identity: str,
    token: str,
    saved_token_before: str = "",
    source_file: Path | None = None,
) -> tuple[str, bool]:
    """写入浏览器前，防止旧令牌覆盖本机刚轮换（或刚关闭窗口时守护同步）的新令牌。"""
    saved_token = _account_session_token(identity)
    if not saved_token or saved_token == token:
        return token, False
    if saved_token_before and token == saved_token_before and saved_token != saved_token_before:
        _remember_retired_tokens(identity, token)
        return saved_token, True
    retired = _load_retired_tokens(identity)
    if _token_fingerprint(token) in retired:
        return saved_token, True
    src = source_file if source_file is not None else DEFAULT_SESSION_FILE
    try:
        if not retired and src.is_file():
            src_info = read_session(src.read_text(encoding="utf-8-sig"))
            acct = _account_record_path(identity)
            if (
                (src_info.get("identity") or "default") == (identity or "default")
                and src_info.get("session_token") == token
                and acct.is_file()
                and acct.stat().st_mtime > src.stat().st_mtime
            ):
                _remember_retired_tokens(identity, token)
                return saved_token, True
    except (Exception, SystemExit):
        pass
    return token, False


def _read_live_session(target: object) -> dict | None:
    """手动/诊断用：向服务端询问当前会话。

    注意：该接口每调一次服务端都会重签登录 Cookie，守护循环不再调用它，
    避免在页面正用旧令牌时触发二次换签。正常回读只走本地 Cookie。
    """
    expr = (
        "(async () => { try {"
        "  const r = await fetch('/api/auth/session', {credentials: 'include', cache: 'no-store'});"
        "  const j = await r.json();"
        "  await new Promise(res => setTimeout(res, 600));"
        "  return JSON.stringify(j || {});"
        "} catch (e) { return ''; } })()"
    )
    for page in _list_page_targets(target):
        page_url = str(page.get("url") or "")
        if "chatgpt.com" not in page_url:
            continue
        if _is_payment_url(page_url) or _is_logout_url(page_url):
            continue  # 付款/退出过程中不向这些页面发任何请求
        ws_url = str(page.get("webSocketDebuggerUrl") or "")
        if not ws_url:
            continue
        try:
            res = _cdp_call(
                ws_url,
                [("Runtime.evaluate", {"expression": expr, "awaitPromise": True, "returnByValue": True})],
            )
        except Exception:
            continue
        value = (res[0].get("result") or {}).get("value") if res else None
        if not value:
            continue
        try:
            data = json.loads(value)
        except Exception:
            continue
        if not isinstance(data, dict) or not data.get("accessToken"):
            continue
        email = str((data.get("user") or {}).get("email") or "").strip()
        if not email:
            continue
        # 登录令牌本身只在 httpOnly Cookie 里，支付后可能被轮换；必须一起回读，否则自愈会写回旧令牌
        chunks = _token_chunks_from(ws_url)
        data["_tokenSig"] = _chunks_signature(chunks)
        token_now = _token_from_chunks(chunks)
        if token_now:
            data["_sessionToken"] = token_now
        return data
    return None


def _merge_live_session(live: dict, identity: str) -> str:
    """把窗口里最新的会话合并进账号存档，返回写入的 accessToken。"""
    try:
        old = json.loads(load_account(identity))
    except Exception:
        old = {}
    if not isinstance(old, dict):
        old = {}
    before = json.dumps(old, ensure_ascii=False)
    updates = {
        key: live[key]
        for key in ("accessToken", "sessionToken", "user", "account", "expires", "authProvider", "marketingEligibility")
        if live.get(key)
    }
    # 回读到的 httpOnly 登录令牌优先，保证存档里始终是服务端刚认可的那一份
    if live.get("_sessionToken"):
        updates["sessionToken"] = live["_sessionToken"]
    nested = old.get("session")
    if isinstance(nested, dict):
        nested.update(updates)
    else:
        old.update(updates)
    after = json.dumps(old, ensure_ascii=False)
    if after != before:
        save_account(after, identity)
    return str(updates.get("accessToken") or "")


def _is_payment_url(url: str) -> bool:
    return "/checkout" in url or "/payments" in url or "pay.openai.com" in url


def _is_logout_url(url: str) -> bool:
    low = str(url or "").lower()
    return "/auth/logout" in low or "/accounts/logout" in low or "logout_navigation" in low


def _list_page_targets(target: object) -> list[dict]:
    base = _watch_base(target)
    targets = None
    for path in ("/json/list", "/json"):
        try:
            with urllib.request.urlopen(f"{base}{path}", timeout=1.0) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            if isinstance(data, list):
                targets = data
                break
        except Exception:
            continue
    return [
        t for t in (targets or [])
        if isinstance(t, dict) and t.get("type") == "page"
    ]


def _first_chatgpt_ws(target: object) -> str:
    for target_item in _list_page_targets(target):
        url = str(target_item.get("url") or "")
        if "chatgpt.com" not in url:
            continue
        # 结算/支付页面不做任何自动刷新，避免打断正在进行的付款
        if _is_payment_url(url) or _is_logout_url(url):
            continue
        ws = str(target_item.get("webSocketDebuggerUrl") or "")
        if ws:
            return ws
    return ""


_LOGOUT_GUARD_JS = r"""
(() => {
  try {
    if (/\/auth\/logout|\/accounts\/logout/i.test(location.pathname + location.search)) {
      window.stop();
      location.replace('https://chatgpt.com/');
      return;
    }
    const blocked = (u) => /\/api\/accounts\/logout|\/api\/auth\/logout|\/auth\/logout/i.test(String(u || ''));
    if (!window.__oaLogoutGuard) {
      window.__oaLogoutGuard = true;
      const _fetch = window.fetch;
      if (_fetch) {
        window.fetch = function (input, init) {
          const u = typeof input === 'string' ? input : (input && input.url) || '';
          if (blocked(u)) {
            return Promise.resolve(new Response(null, {status: 204}));
          }
          return _fetch.apply(this, arguments);
        };
      }
      const _open = XMLHttpRequest.prototype.open;
      XMLHttpRequest.prototype.open = function (method, url) {
        if (blocked(url)) { arguments[1] = 'about:blank'; }
        return _open.apply(this, arguments);
      };
      const _sb = navigator.sendBeacon && navigator.sendBeacon.bind(navigator);
      if (_sb) {
        navigator.sendBeacon = function (url, data) {
          if (blocked(url)) { return true; }
          return _sb(url, data);
        };
      }
      for (const key of ['pushState', 'replaceState']) {
        const orig = history[key].bind(history);
        history[key] = function (state, title, url) {
          if (blocked(url)) { return; }
          return orig(state, title, url);
        };
      }
    }
  } catch (e) {}
})();
"""


def _install_logout_guard(ws_url: str) -> bool:
    """在页面脚本运行前装好防退出网：拦掉注销接口请求，遇到 logout 路由立刻拉回首页。"""
    try:
        _cdp_call(
            ws_url,
            [
                ("Page.addScriptToEvaluateOnNewDocument", {"source": _LOGOUT_GUARD_JS}),
                ("Runtime.evaluate", {"expression": _LOGOUT_GUARD_JS, "returnByValue": True}),
            ],
        )
        return True
    except Exception:
        return False


def _codex_authorize_url() -> str:
    """构造服务端重新授权地址：走完会让服务端重签登录 Cookie（参考项目的续命方式）。"""
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    return "https://auth.openai.com/authorize?" + urlencode(
        {
            "client_id": "Tp9ab1QF7HdpiyfOEr4xNIrGcIQltXcA",
            "redirect_uri": "https://chatgpt.com/api/auth/callback/codex",
            "response_type": "code",
            "scope": "openid profile email offline_access",
            "state": secrets.token_urlsafe(24),
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "codex_cli_simplified_flow": "true",
            "prompt": "consent",
        }
    )


def _recover_session(ws_url: str) -> bool:
    """掉登录时在窗口里自动重新授权，成功后服务端会写回新的登录 Cookie。"""
    try:
        _cdp_call(ws_url, [("Page.navigate", {"url": _codex_authorize_url()})])
        return True
    except Exception:
        return False


def _is_local_ws(ws_url: str) -> bool:
    low = str(ws_url or "").lower()
    return low.startswith(("ws://127.0.0.1", "ws://localhost", "ws://[::1]"))


def _page_has_session_expired(ws_url: str) -> bool:
    """只读页面文本：识别“登录会话已过期”，不发网络请求、不刷新。"""
    if not _is_local_ws(ws_url):
        return False
    expr = r"""(() => {
      try {
        const path = String(location.pathname || '');
        if (/\/(auth\/login|auth\/log-in|login)(\/|$)/i.test(path)) return true;
        const textParts = [];
        for (const n of document.querySelectorAll('[role="dialog"], [role="alert"], [data-testid*="expired"], [data-testid*="session"]')) {
          textParts.push(n.innerText || '');
        }
        const composer = document.querySelector('#prompt-textarea, [contenteditable="true"], textarea[data-id="root"]');
        if (!composer) textParts.push((document.body && document.body.innerText) || '');
        const text = textParts.join(' ').slice(0, 6000);
        return /登录会话已过期|请重新登录|登录已过期|会话已过期|已退出登录|Your session has expired|Your session has ended|Session expired|Please log in again|Log in to continue|You've been logged out|You have been logged out/i.test(text);
      } catch (e) { return false; }
    })()"""
    try:
        res = _cdp_call(ws_url, [("Runtime.evaluate", {"expression": expr, "returnByValue": True})])
        return bool((res[0].get("result") or {}).get("value")) if res else False
    except Exception:
        return False


def _page_is_login_screen(ws_url: str) -> bool:
    """只读页面状态：识别登录页/登录表单，避免守护用旧 Cookie 把用户刚打开的登录页冲掉。"""
    if not _is_local_ws(ws_url):
        return False
    expr = r"""(() => {
      try {
        const path = String(location.pathname || '');
        if (/\/(auth\/login|auth\/log-in|login)(\/|$)/i.test(path)) return true;
        if (document.querySelector('input[type=password], input[name=email]')) return true;
        for (const n of document.querySelectorAll('[role="dialog"], [role="alert"], [data-testid*="expired"], [data-testid*="session"]')) {
          if (/请重新登录|登录会话已过期|登录已过期|会话已过期|Your session has expired|Your session has ended|Session expired|Please log in again/i.test(n.innerText || '')) return true;
        }
        const composer = document.querySelector('#prompt-textarea, [contenteditable="true"], textarea[data-id="root"]');
        if (composer) return false;
        const text = String((document.body && document.body.innerText) || '').slice(0, 3000);
        return /请重新登录|登录会话已过期|Your session has expired|Please log in again/i.test(text);
      } catch (e) { return false; }
    })()"""
    try:
        res = _cdp_call(ws_url, [("Runtime.evaluate", {"expression": expr, "returnByValue": True})])
        return bool((res[0].get("result") or {}).get("value")) if res else False
    except Exception:
        return False


def _account_chrome_running(profile_dir: Path) -> bool:
    port = _load_debug_port(profile_dir)
    return bool(port and _port_alive(port))


def _close_account_chrome_window(profile_dir: Path, timeout: float = 6.0) -> bool:
    """通过调试口正常关闭本工具启动的同账号 Chrome 窗口，避免两个窗口抢同一份会话。"""
    port = _load_debug_port(profile_dir)
    if not (port and _port_alive(port)):
        return False
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/json/version", timeout=1.0) as resp:
            ws_url = str(json.loads(resp.read().decode("utf-8")).get("webSocketDebuggerUrl") or "")
        if ws_url:
            _cdp_call(ws_url, [("Browser.close", {})])
    except Exception:
        return False
    deadline = time.time() + timeout
    while time.time() < deadline:
        if not _port_alive(port):
            return True
        time.sleep(0.2)
    return not _port_alive(port)


def _enum_visible_windows() -> list[tuple[int, int, str]]:
    """返回本机所有可见顶层窗口的 (句柄, 进程 PID, 标题)。"""
    if os.name != "nt":
        return []
    try:
        import ctypes
        from ctypes import wintypes

        user32 = ctypes.WinDLL("user32", use_last_error=True)
        user32.IsWindowVisible.argtypes = [wintypes.HWND]
        user32.IsWindowVisible.restype = wintypes.BOOL
        user32.GetWindowTextLengthW.argtypes = [wintypes.HWND]
        user32.GetWindowTextLengthW.restype = ctypes.c_int
        user32.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
        user32.GetWindowTextW.restype = ctypes.c_int
        user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
        user32.GetWindowThreadProcessId.restype = wintypes.DWORD
        windows: list[tuple[int, int, str]] = []

        @ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
        def _callback(hwnd, _lparam):
            if not user32.IsWindowVisible(hwnd):
                return True
            length = user32.GetWindowTextLengthW(hwnd)
            if length <= 0:
                return True
            buf = ctypes.create_unicode_buffer(length + 1)
            user32.GetWindowTextW(hwnd, buf, length + 1)
            pid = wintypes.DWORD(0)
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            title = str(buf.value or "").strip()
            if title:
                windows.append((int(hwnd), int(pid.value), title))
            return True

        user32.EnumWindows(_callback, 0)
        return windows
    except Exception:
        return []


def _chrome_root_commandlines() -> dict[int, str]:
    """返回本机所有 Chrome 主进程的 PID 与命令行（用于区分普通 Chrome 与本工具窗口）。"""
    if os.name != "nt":
        return {}
    out: dict[int, str] = {}
    try:
        res = subprocess.run(
            ["wmic", "process", "where", "name='chrome.exe'", "get", "ProcessId,CommandLine", "/format:csv"],
            capture_output=True, text=True, errors="ignore", timeout=8,
        )
        for line in (res.stdout or "").splitlines():
            raw = line.strip()
            if not raw or raw.lower().startswith("node,") or "," not in raw:
                continue
            head, sep, tail = raw.rpartition(",")
            if not sep or not tail.strip().isdigit():
                continue
            # 去掉开头的计算机名及其后的逗号
            _, _, cmdline = head.partition(",")
            out[int(tail.strip())] = cmdline
    except Exception:
        out = {}
    if out:
        return out
    # 新版 Windows 可能已移除 wmic，用 PowerShell 兜底
    try:
        res = subprocess.run(
            [
                "powershell", "-NoProfile", "-Command",
                "Get-CimInstance Win32_Process -Filter \"Name='chrome.exe'\" | "
                "Select-Object ProcessId,CommandLine | ConvertTo-Json -Compress",
            ],
            capture_output=True, text=True, errors="ignore", timeout=12,
        )
        data = json.loads((res.stdout or "").strip() or "[]")
        rows = data if isinstance(data, list) else [data]
        for row in rows:
            if isinstance(row, dict) and str(row.get("ProcessId") or "").isdigit():
                out[int(row["ProcessId"])] = str(row.get("CommandLine") or "")
    except Exception:
        return {}
    return out


def _foreign_chatgpt_window_handles(
    cmds: dict[int, str] | None = None,
) -> list[tuple[int, str]]:
    """返回不属于本工具的、标题含 ChatGPT/OpenAI 的普通 Chrome 窗口句柄与标题。"""
    commands = _chrome_root_commandlines() if cmds is None else cmds
    if not commands:
        return []
    here = str(HERE).replace("\\", "/").lower()
    tool_pids = {
        pid for pid, cmd in commands.items()
        if here in cmd.replace("\\", "/").lower()
    }
    found: list[tuple[int, str]] = []
    for hwnd, pid, title in _enum_visible_windows():
        if pid not in commands or pid in tool_pids:
            continue
        low = title.lower()
        if "chatgpt" in low or "openai" in low:
            found.append((hwnd, title))
    return found


def _list_foreign_chatgpt_windows() -> list[str]:
    return [title for _hwnd, title in _foreign_chatgpt_window_handles()]


def _post_wm_close(entries: list[tuple[int, str]]) -> None:
    if not entries or os.name != "nt":
        return
    try:
        import ctypes
        from ctypes import wintypes

        user32 = ctypes.WinDLL("user32", use_last_error=True)
        user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
        user32.PostMessageW.restype = wintypes.BOOL
        for hwnd, _title in entries:
            # WM_CLOSE：只正常关闭这一个窗口，不杀 Chrome 进程，也不影响其它普通窗口
            user32.PostMessageW(hwnd, 0x0010, 0, 0)
    except Exception:
        pass


_FOREIGN_CLEAR_AT = 0.0


def _clear_foreign_chatgpt_windows(wait_seconds: float = 90.0, strict: bool = True) -> bool:
    """打开工具窗口前，自动关掉普通 Chrome 里开着的 ChatGPT 窗口，避免两边抢同一登录会话。"""
    global _FOREIGN_CLEAR_AT
    now = time.time()
    if now - _FOREIGN_CLEAR_AT < 2.0:
        return True
    _FOREIGN_CLEAR_AT = now
    cmds = _chrome_root_commandlines()
    entries = _foreign_chatgpt_window_handles(cmds)
    if not entries:
        return True
    print("\n检测到普通 Chrome 里还开着 ChatGPT 窗口，正在自动关闭，避免两个浏览器同时使用同一登录会话：")
    for _hwnd, title in entries[:5]:
        print(f"  - {title}")
    _post_wm_close(entries)
    deadline = time.time() + wait_seconds
    last_nudge = time.time()
    while time.time() < deadline:
        time.sleep(0.5)
        remain = _foreign_chatgpt_window_handles(cmds)
        if not remain:
            print("已关闭普通 Chrome 里的 ChatGPT 窗口，继续打开工具窗口。")
            return True
        if time.time() - last_nudge >= 12.0:
            last_nudge = time.time()
            _post_wm_close(remain)
            print("  （窗口还没关掉；若它正忙，请直接关掉那个 ChatGPT 窗口，程序会自动继续）")
    if strict:
        raise SystemExit("普通 Chrome 里的 ChatGPT 窗口仍然开着，已取消打开，避免打开后又掉登录。请关掉后再试。")
    print("\n普通 Chrome 里的 ChatGPT 窗口仍未关闭，请手动关掉它，否则可能抢占登录会话。")
    return False


def _warn_if_session_expired(target: object, wait_seconds: float = 3.5) -> bool:
    """打开窗口后短暂观察首屏；若立刻显示会话过期，就在终端提醒一次。"""
    deadline = time.time() + wait_seconds
    seen_ws = ""
    while time.time() < deadline:
        ws = _first_chatgpt_ws(target)
        if ws:
            seen_ws = ws
            if _page_has_session_expired(ws):
                return True
            time.sleep(1.5)
            ws2 = _first_chatgpt_ws(target) or seen_ws
            return _page_has_session_expired(ws2)
        time.sleep(0.25)
    return False


def _account_session_token(identity: str) -> str:
    try:
        return str(read_session(load_account(identity, ACCOUNTS))["session_token"])
    except (Exception, SystemExit):
        return ""


def _account_device_id(identity: str) -> str:
    try:
        return str(read_session(load_account(identity, ACCOUNTS)).get("device_id") or "")
    except (Exception, SystemExit):
        return ""


def _repair_runtime_cookies(
    ws_url: str, session_token: str, device_id: str = "", navigate: str = ""
) -> bool:
    """不重启浏览器，就在窗口里把登录分片按精确域级写法重写并刷新页面。

    device_id 有值时同时把设备标识改回会话记录的一致值，避免服务端把它当成换设备。
    """
    try:
        res = _cdp_call(ws_url, [("Storage.getCookies", {})])
        existing = (res[0].get("cookies") if res else None) or []
        commands: list[tuple[str, dict]] = []
        for ck in existing:
            name = str(ck.get("name") or "")
            domain = str(ck.get("domain") or "")
            if domain.lstrip(".").endswith("chatgpt.com") and name == "oai-did" and device_id:
                cmd: dict[str, object] = {"name": name, "path": ck.get("path") or "/"}
                if domain.startswith("."):
                    cmd["domain"] = domain
                else:
                    cmd["url"] = f"https://{domain}/"
                commands.append(("Network.deleteCookies", cmd))
                continue
            if not name.startswith("__Secure-next-auth.session-token"):
                continue
            if not domain.lstrip(".").endswith("chatgpt.com"):
                continue
            cmd = {"name": name, "path": ck.get("path") or "/"}
            if domain.startswith("."):
                cmd["domain"] = domain
            else:
                cmd["url"] = f"https://{domain}/"
            commands.append(("Network.deleteCookies", cmd))
        exp = float(time.time() + COOKIE_TTL_SECONDS)
        for item in session_cookies(session_token):
            commands.append(
                (
                    "Network.setCookie",
                    {
                        "name": item["name"],
                        "value": item["value"],
                        "domain": ".chatgpt.com",
                        "path": "/",
                        "secure": True,
                        "httpOnly": True,
                        "sameSite": "Lax",
                        "expires": exp,
                    },
                )
            )
        _cdp_call(ws_url, commands)
        if device_id:
            _cdp_call(
                ws_url,
                [
                    (
                        "Network.setCookie",
                        {
                            "name": "oai-did",
                            "value": device_id,
                            "domain": ".chatgpt.com",
                            "path": "/",
                            "secure": True,
                            "httpOnly": False,
                            "sameSite": "Lax",
                            "expires": float(time.time() + 365 * 86400),
                        },
                    )
                ],
            )
        if navigate:
            _cdp_call(ws_url, [("Page.navigate", {"url": navigate})])
        else:
            _cdp_call(ws_url, [("Page.reload", {})])
        return True
    except Exception:
        return False


def _sync_session_loop(
    watch_target: object, identity: str, interval: float = 1.0
) -> None:
    """本地 Cookie 回读 + 防登出守护，绝不主动联网换签。

    /api/auth/session 每调一次服务端都会重签登录 Cookie；在页面正用着上一份令牌时再签一次，
    页面重试/校验就会拿旧令牌被判失效并触发登出。所以这里只读本地 Cookie 分片，变化时直接
    拼出令牌写回存档；只有本地彻底读不到登录并连续确认 3 次后，才用存档令牌就地重写，再不行
    才触发窗口内重新授权。同时盯住退出登录跳转并装上页面级防退出网。
    """
    misses = 0
    recovered = 0
    repairs = 0
    had_login = False
    baseline = ""
    guarded_ws: set[str] = set()
    stale_login = False
    recover_attempted = False
    ticks = 0
    while True:
        ticks += 1
        if not _port_alive(watch_target):
            misses += 1
            if misses >= 80:  # 窗口关闭约 80 秒后自动退出
                return
            time.sleep(interval)
            continue

        if ticks % 30 == 0:
            try:
                _clear_foreign_chatgpt_windows(wait_seconds=3.0, strict=False)
            except Exception:
                pass

        targets = _list_page_targets(watch_target)
        payment_pages = [t for t in targets if _is_payment_url(str(t.get("url") or ""))]

        # 页面只要准备去退出登录，立刻先重写存档凭据再拉回首页
        logout_target = next(
            (
                t for t in targets
                if _is_logout_url(str(t.get("url") or "")) and t.get("webSocketDebuggerUrl")
            ),
            None,
        )
        if logout_target:
            token = _account_session_token(identity)
            if token and _repair_runtime_cookies(
                str(logout_target["webSocketDebuggerUrl"]),
                token,
                _account_device_id(identity),
                navigate=CHATGPT,
            ):
                repairs += 1
                _log_sync(identity, "拦下退出登录跳转并拉回首页")
                print(f"\n[{identity}] 检测到页面要退出登录，已拦下并拉回首页。")
            misses = 0
            baseline = ""
            time.sleep(interval)
            continue

        # 给每个页面装上防退出脚本（新标签页或重开的页面会补装）
        for target in targets:
            url = str(target.get("url") or "")
            ws = str(target.get("webSocketDebuggerUrl") or "")
            if _is_payment_url(url):
                continue  # 结算/支付页不注入任何脚本
            if not ws or not ("chatgpt.com" in url or "auth.openai.com" in url):
                continue
            if ws not in guarded_ws and _install_logout_guard(ws):
                guarded_ws.add(ws)
        if len(guarded_ws) > 40:
            guarded_ws.clear()

        ws_url = _first_chatgpt_ws(watch_target)
        if not ws_url:
            # 结算/支付页只做本地只读同步：付款建单会轮换登录令牌，读到变化就写回存档；
            # 不注入脚本、不刷新、不导航、不联网，也不计入掉线或触发自愈。
            if payment_pages:
                pay_ws = next(
                    (
                        str(t.get("webSocketDebuggerUrl") or "")
                        for t in payment_pages
                        if t.get("webSocketDebuggerUrl")
                    ),
                    "",
                )
                if pay_ws:
                    chunks = _token_chunks_from(pay_ws)
                    token_now = _token_from_chunks(chunks)
                    sig = _chunks_signature(chunks)
                    if token_now and sig != baseline:
                        if _merge_cookie_token(identity, token_now):
                            _log_sync(identity, "结算/支付页读取到最新令牌并写回存档")
                        baseline = sig
                time.sleep(interval)
                continue
            # 页面停在登录/授权流程（auth.openai.com 等）时不拉回、不刷新、不重写，
            # 让用户能在窗口内正常完成登录；登录成功后的新 Cookie 会由下面的回读逻辑写回存档。
            time.sleep(interval)
            continue

        chunks = _token_chunks_from(ws_url)
        token_now = _token_from_chunks(chunks)
        local_sig = _chunks_signature(chunks)

        if token_now:
            misses = 0
            had_login = True
            if local_sig != baseline:
                _merge_cookie_token(identity, token_now)
                baseline = local_sig
                if stale_login:
                    stale_login = False
                    recover_attempted = False
                    _log_sync(identity, "窗口已重新登录，新凭据已写回存档")
            # 每 2 秒只读页面文本，识别服务端判定的登录过期；识别到后不再用旧 Cookie 覆盖/刷新
            if ticks % 2 == 0 and not stale_login and _page_has_session_expired(ws_url):
                stale_login = True
                _log_sync(identity, "页面提示登录会话已过期，已停止自动重写旧凭据")
                print(f"\n[{identity}] 检测到登录会话已过期，已停止用旧凭据覆盖，尝试在窗口内重新授权...")
                if not recover_attempted:
                    recover_attempted = True
                    if _recover_session(ws_url):
                        _log_sync(identity, "已触发窗口内重新授权")
        else:
            misses += 1
            baseline = ""
            if ws_url and _page_is_login_screen(ws_url):
                # 页面停在登录页：不用旧 Cookie 覆盖、不刷新，守护继续留着等新 Cookie 回读
                misses = 0
                time.sleep(interval)
                continue

        if misses >= 3 and had_login and not stale_login and ws_url:
            # 写回前再确认一次页面当前 Cookie，避免在令牌刚轮换的瞬间用旧存档令牌覆盖新登录态
            fresh_chunks = _token_chunks_from(ws_url)
            fresh_token = _token_from_chunks(fresh_chunks)
            if fresh_token:
                fresh_sig = _chunks_signature(fresh_chunks)
                if fresh_chunks and fresh_sig != baseline:
                    _merge_cookie_token(identity, fresh_token)
                    _log_sync(identity, "掉登录复查读到最新令牌并写回存档")
                misses = 0
                baseline = fresh_sig
                time.sleep(interval)
                continue
            if repairs < 2:
                token = _account_session_token(identity)
                if token and _repair_runtime_cookies(
                    ws_url, token, _account_device_id(identity), navigate=CHATGPT
                ):
                    repairs += 1
                    _log_sync(identity, "掉登录已就地重写凭据并刷新")
                    print(f"\n[{identity}] 检测到掉登录，已就地重写登录凭据并刷新页面。")
                    misses = 0
                    baseline = ""
                    time.sleep(interval)
                    continue
            if recovered < 2:
                if _recover_session(ws_url):
                    recovered += 1
                    recover_attempted = True
                    _log_sync(identity, "已触发窗口内重新授权")
                    print(f"\n[{identity}] 检测到登录失效，已在窗口内自动重新授权，请稍候...")
                    misses = 0
                    baseline = ""
                    time.sleep(interval)
                    continue
        if misses >= 40:
            return
        time.sleep(interval)


def login_with_chrome(
    session_token: str,
    identity: str,
    device_id: str = "",
    source_file: Path | None = None,
) -> Path:
    profile_dir = account_profile_dir(identity or "default")
    chrome_exe = find_chrome_exe()
    started_saved_token = _account_session_token(identity or "default")
    _clear_foreign_chatgpt_windows()
    _close_other_bit_windows_for_account(identity or "default")
    if _account_chrome_running(profile_dir):
        if _close_account_chrome_window(profile_dir):
            print(f"\n检测到 [{identity}] 的 Chrome 窗口已打开，已先关闭旧窗口再写入最新登录凭据。")
        else:
            raise SystemExit(f"[{identity}] 的 Chrome 窗口正在运行且未能自动关闭，请先手动关闭该窗口后再试。")
    session_token, used_saved = _resolve_token_before_write(
        identity or "default", session_token, started_saved_token, source_file
    )
    if used_saved:
        print(
            f"\n检测到 [{identity}] 传入的登录令牌已不是当前凭据（打开后页面会自动轮换令牌），"
            "已自动改用本机存档里的当前有效凭据，避免用旧令牌覆盖后掉登录。"
        )
    write_cookies_offline(profile_dir, session_token, chrome_exe=chrome_exe, device_id=device_id)
    open_clean_chrome(profile_dir, url=CHATGPT, chrome_exe=chrome_exe, sync_identity=identity)
    port = _load_debug_port(profile_dir)
    if port and _warn_if_session_expired(port):
        print("\n检测到窗口提示登录会话已过期：守护会先尝试自动重新授权；若停在登录页，请在该窗口登录一次，新凭据会自动写回存档。")
    return profile_dir


# ============================ 比特浏览器模式 ============================


def bitbrowser_api_base() -> str:
    env_url = os.environ.get("BITBROWSER_URL", "").strip()
    if env_url:
        return env_url.rstrip("/")
    appdata = os.environ.get("APPDATA", "")
    if appdata:
        cfg_file = Path(appdata) / "BitBrowser" / "config.json"
        if cfg_file.is_file():
            try:
                cfg = json.loads(cfg_file.read_text(encoding="utf-8"))
                addr = str(cfg.get("localServerAddress") or "").strip()
                if addr:
                    return addr.rstrip("/")
            except Exception:
                pass
    return DEFAULT_BIT_API


def find_bitbrowser_exe() -> str:
    env_exe = os.environ.get("BITBROWSER_EXE", "").strip()
    candidates = [
        env_exe,
        DEFAULT_BIT_EXE,
        r"C:\Program Files\BitBrowser\比特浏览器.exe",
        os.path.expandvars(r"%LOCALAPPDATA%\Programs\BitBrowser\比特浏览器.exe"),
    ]
    for item in candidates:
        if item and Path(item).is_file():
            return str(Path(item))
    return ""


def bit_post(path: str, payload: dict, api_base: str | None = None, timeout: float = 25.0) -> object:
    base = (api_base or bitbrowser_api_base()).rstrip("/")
    url = f"{base}{path}"
    body = json.dumps(payload).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    api_key = os.environ.get("BITBROWSER_API_KEY", "").strip()
    if api_key:
        headers["x-api-key"] = api_key
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, ConnectionError, OSError) as exc:
        raise RuntimeError(f"无法连接比特浏览器本地接口（{base}）：{exc}") from exc
    if not isinstance(data, dict) or not data.get("success"):
        msg = data.get("msg") if isinstance(data, dict) else str(data)
        raise SystemExit(f"比特浏览器接口返回错误（{path}）：{msg}")
    return data.get("data")


def ensure_bitbrowser_ready(api_base: str | None = None, auto_launch: bool = True) -> str:
    base = (api_base or bitbrowser_api_base()).rstrip("/")
    try:
        bit_post("/browser/list", {"page": 0, "pageSize": 1}, api_base=base, timeout=1.5)
        return base
    except RuntimeError:
        if not auto_launch:
            raise SystemExit(f"比特浏览器未运行或本地接口未就绪（{base}），请先打开比特浏览器。")

    exe = find_bitbrowser_exe()
    if not exe:
        raise SystemExit(f"未检测到运行中的比特浏览器（{base}），请先手动打开比特浏览器并登录客户端。")

    print(f"检测到比特浏览器尚未运行，正在启动：{exe} ...")
    creationflags = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(
        subprocess, "CREATE_NEW_PROCESS_GROUP", 0
    )
    subprocess.Popen(
        [exe],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        close_fds=True,
        creationflags=creationflags,
    )
    deadline = time.time() + 25.0
    while time.time() < deadline:
        try:
            bit_post("/browser/list", {"page": 0, "pageSize": 1}, api_base=base, timeout=2.0)
            return base
        except RuntimeError:
            time.sleep(1.0)
        except SystemExit:
            return base
    raise SystemExit("已拉起比特浏览器，但本地管理口暂未就绪；请确认比特客户端已登录主界面后再试。")


def list_bit_windows(
    api_base: str | None = None,
    auto_launch: bool = True,
    state_file: Path = BIT_STATE_FILE,
) -> list[dict]:
    base = ensure_bitbrowser_ready(api_base=api_base, auto_launch=auto_launch)
    data = bit_post("/browser/list", {"page": 0, "pageSize": 100}, api_base=base)
    items = (data.get("list") if isinstance(data, dict) else None) or []
    sorted_items = sorted(items, key=lambda w: (int(w.get("seq") or 999999), str(w.get("name") or "")))

    # 用实时窗口备注校准本地状态记录
    synced_state: dict[str, str] = {}
    for win in sorted_items:
        seq = str(win.get("seq") or "").strip()
        rem = str(win.get("remark") or "").strip()
        if seq and rem.startswith(REMARK_PREFIX):
            synced_state[seq] = rem[len(REMARK_PREFIX) :].strip()
    _save_bit_state(synced_state, state_file)
    return sorted_items


def resolve_bit_window(windows: list[dict], choice: str | int) -> dict:
    raw = str(choice).strip()
    if not raw:
        raise SystemExit("未输入比特窗口编号")
    if raw.isdigit():
        num = int(raw)
        for win in windows:
            if int(win.get("seq") or -1) == num:
                return win
        if 1 <= num <= len(windows):
            return windows[num - 1]
    for win in windows:
        if str(win.get("id") or "") == raw or str(win.get("name") or "").strip() == raw:
            return win
    raise SystemExit(f"未找到编号为 [{raw}] 的比特浏览器窗口")


def _inject_live_browser_and_navigate(
    ws_url: str,
    http_addr: str,
    session_token: str,
    switching_account: bool,
    target_url: str = CHATGPT,
    identity: str = "",
    device_id: str = "",
) -> None:
    """对已打开并完成云端同步的比特浏览器内核实时写入分片 Cookie、清旧号冲突字段，再跳转到官网后断开。

    设备标识一律沿用会话记录里的 statsigContext.deviceId；本机已有的 oai-did-first-seen 原样保留，
    登录分片统一写成域级 .chatgpt.com（与服务端下发形态一致），确保各注入环节完全对得上。
    """
    existing = _cdp_call(ws_url, [("Storage.getCookies", {})])[0].get("cookies") or []
    expired_old: list[dict[str, object]] = []
    existing_did = ""
    existing_first_seen = ""
    for ck in existing:
        ck_name = str(ck.get("name") or "")
        ck_domain = str(ck.get("domain") or "").lstrip(".")
        if not ck_domain.endswith("chatgpt.com"):
            continue
        if ck_name == "oai-did" and not existing_did:
            existing_did = str(ck.get("value") or "")
        if ck_name == "oai-did-first-seen":
            existing_first_seen = existing_first_seen or str(ck.get("value") or "")
            if not switching_account:
                continue  # 同一账号保留本机首次出现时间，不重造
        elif ck_name != "oai-did" and not _is_stale_auth_cookie(ck_name, clear_oai_did=False):
            continue
        dom_clean = ck_domain or "chatgpt.com"
        item: dict[str, object] = {
            "name": ck_name,
            "value": "",
            "url": f"https://{dom_clean}/",
            "path": ck.get("path") or "/",
            "secure": bool(ck.get("secure", True)),
            "httpOnly": bool(ck.get("httpOnly", False)),
            "expires": 1.0,
        }
        if str(ck.get("domain") or "").startswith("."):
            item["domain"] = ck["domain"]
        expired_old.append(item)

    device = resolve_device_identity(identity, existing_did, device_id)
    new_cookies = session_cookies(session_token, domain=".chatgpt.com")
    dev_expire = float(time.time() + 365 * 86400)
    new_cookies.append(
        {
            "name": "oai-did",
            "value": device["did"],
            "domain": ".chatgpt.com",
            "path": "/",
            "secure": True,
            "httpOnly": False,
            "sameSite": "Lax",
            "expires": dev_expire,
        }
    )
    if existing_first_seen:
        new_cookies.append(
            {
                "name": "oai-did-first-seen",
                "value": existing_first_seen,
                "domain": ".chatgpt.com",
                "path": "/",
                "secure": True,
                "httpOnly": False,
                "sameSite": "Lax",
                "expires": dev_expire,
            }
        )

    cmds: list[tuple[str, dict]] = []
    if expired_old:
        cmds.append(("Storage.setCookies", {"cookies": expired_old}))
    cmds.append(("Storage.setCookies", {"cookies": new_cookies}))
    _cdp_call(ws_url, cmds)

    # 找到非比特控制台标签页直接清理可能重复的 .chatgpt.com 分片并导航到 https://chatgpt.com/
    if http_addr:
        host_port = http_addr.replace("http://", "").strip("/")
        pages: list[dict] = []
        try:
            with urllib.request.urlopen(f"http://{host_port}/json", timeout=3.0) as resp:
                raw_list = json.loads(resp.read().decode("utf-8"))
                if isinstance(raw_list, list):
                    pages = [
                        t
                        for t in raw_list
                        if isinstance(t, dict)
                        and t.get("type") == "page"
                        and t.get("webSocketDebuggerUrl")
                    ]
        except Exception:
            pages = []

        target_page_ws = ""
        for p in pages:
            u = str(p.get("url") or "")
            if "console.bitbrowser" not in u and "bithelper.bitbrowser" not in u:
                target_page_ws = str(p["webSocketDebuggerUrl"])
                break
        if target_page_ws:
            del_cmds: list[tuple[str, dict]] = []
            for ck in existing:
                ck_name = str(ck.get("name") or "")
                ck_dom = str(ck.get("domain") or "")
                if ck_dom.lstrip(".").endswith("chatgpt.com") and _is_stale_auth_cookie(
                    ck_name, clear_oai_did=switching_account
                ):
                    del_cmds.append(
                        (
                            "Network.deleteCookies",
                            {"name": ck_name, "domain": ck_dom, "path": ck.get("path") or "/"},
                        )
                    )
            if del_cmds:
                _cdp_call(target_page_ws, del_cmds)
                _cdp_call(ws_url, [("Storage.setCookies", {"cookies": new_cookies})])
            _cdp_call(target_page_ws, [("Page.navigate", {"url": target_url})])
        else:
            _cdp_call(ws_url, [("Target.createTarget", {"url": target_url})])
    else:
        _cdp_call(ws_url, [("Target.createTarget", {"url": target_url})])


def _close_other_bit_windows_for_account(
    identity: str, keep_seq: str = "", api_base: str | None = None
) -> None:
    """同一账号只保留一个运行中的比特窗口，避免两边同时使用同一登录会话。"""
    if not identity:
        return
    try:
        data = bit_post("/browser/list", {"page": 0, "pageSize": 100}, api_base=api_base, timeout=1.5)
    except Exception:
        return
    items = (data.get("list") if isinstance(data, dict) else None) or []
    want = f"{REMARK_PREFIX}{identity}".strip().lower()
    for win in items:
        if not isinstance(win, dict):
            continue
        if keep_seq and str(win.get("seq") or "").strip() == keep_seq:
            continue
        if int(win.get("status") or 0) != 1:
            continue
        if str(win.get("remark") or "").strip().lower() != want:
            continue
        bid = str(win.get("id") or "").strip()
        if not bid:
            continue
        try:
            bit_post("/browser/close", {"id": bid}, api_base=api_base, timeout=15.0)
            print(f"\n检测到 [{identity}] 还在比特窗口 #{win.get('seq')} 运行，已自动关闭旧窗口，避免双开抢会话。")
        except Exception:
            pass


def login_with_bitbrowser(
    session_token: str,
    identity: str,
    window: dict,
    api_base: str | None = None,
    state_file: Path = BIT_STATE_FILE,
    device_id: str = "",
    source_file: Path | None = None,
) -> dict:
    base = (api_base or bitbrowser_api_base()).rstrip("/")
    browser_id = str(window.get("id") or "").strip()
    if not browser_id:
        raise SystemExit("比特窗口缺少 id")
    started_saved_token = _account_session_token(identity or "default")
    _clear_foreign_chatgpt_windows()
    local_profile = account_profile_dir(identity or "default")
    if _account_chrome_running(local_profile) and _close_account_chrome_window(local_profile):
        print(f"\n检测到 [{identity}] 的本地 Chrome 窗口正在运行，已自动关闭旧窗口，避免与比特窗口双开。")

    detail = window
    try:
        fetched = bit_post("/browser/detail", {"id": browser_id}, api_base=base, timeout=8.0)
        if isinstance(fetched, dict):
            detail = fetched
    except Exception:
        pass

    old_remark = str(detail.get("remark") or window.get("remark") or "").strip()
    new_remark = f"{REMARK_PREFIX}{identity or 'default'}"
    seq_key = str(window.get("seq") or detail.get("seq") or "").strip()
    # 若之前没有我们的备注、或备注的是另一个账号，均按“切换账号”先彻底清空该窗口旧账号网页存储与旧 Cookie
    switching_account = old_remark.lower() != new_remark.lower()

    if switching_account:
        if int(detail.get("status") or window.get("status") or 0) == 1:
            try:
                bit_post("/browser/close", {"id": browser_id}, api_base=base, timeout=15.0)
            except Exception:
                pass
        try:
            bit_post(
                "/browser/cookies/clear",
                {"browserId": browser_id, "saveSynced": False},
                api_base=base,
            )
        except Exception:
            pass
        try:
            bit_post("/cache/clear/exceptExtensions", {"ids": [browser_id]}, api_base=base)
        except Exception:
            pass

    # 同一账号若还在别的比特窗口运行，先关掉旧窗口，避免双开抢同一登录会话
    _close_other_bit_windows_for_account(identity, seq_key, api_base=base)

    session_token, used_saved = _resolve_token_before_write(
        identity or "default", session_token, started_saved_token, source_file
    )
    if used_saved:
        print(
            f"\n检测到 [{identity}] 传入的登录令牌已不是当前凭据（打开后页面会自动轮换令牌），"
            "已自动改用本机存档里的当前有效凭据，避免用旧令牌覆盖后掉登录。"
        )

    # 1. 更新窗口备注与默认官网网址
    bit_post(
        "/browser/update/partial",
        {
            "ids": [browser_id],
            "url": CHATGPT,
            "remark": new_remark,
            "browserFingerPrint": {},
        },
        api_base=base,
    )

    # 2. 先以空白页打开窗口（让比特先跑完阿里云 OSS 同步覆盖，并返回实时内核连接）
    opened = bit_post(
        "/browser/open",
        {
            "id": browser_id,
            "ignoreDefaultUrls": True,
            "newPageUrl": "about:blank",
        },
        api_base=base,
        timeout=45.0,
    )
    opened_dict = opened if isinstance(opened, dict) else {}
    ws_url = str(opened_dict.get("ws") or "").strip()
    http_addr = str(opened_dict.get("http") or "").strip()

    if ws_url:
        _inject_live_browser_and_navigate(
            ws_url=ws_url,
            http_addr=http_addr,
            session_token=session_token,
            switching_account=switching_account,
            target_url=CHATGPT,
            identity=identity,
            device_id=device_id,
        )
    else:
        # 兜底：若某版本未返回 ws，直接调运行态 /browser/cookies/set
        bit_post(
            "/browser/cookies/set",
            {
                "browserId": browser_id,
                "cookies": bitbrowser_cookies(session_token, device_id=device_id),
            },
            api_base=base,
        )

    if seq_key:
        state = _load_bit_state(state_file)
        for old_seq, acc in list(state.items()):
            if old_seq != seq_key and acc == (identity or "default"):
                del state[old_seq]
        state[seq_key] = identity or "default"
        _save_bit_state(state, state_file)

    # 比特窗口同样挂上独立守护：本地回读凭据写回存档、拦住退出跳转、掉线就地自愈
    if http_addr:
        start_session_sync(http_addr, identity, key=f"bit:{browser_id}")
        if _warn_if_session_expired(http_addr):
            print("\n检测到比特窗口提示登录会话已过期：守护会先尝试自动重新授权；若停在登录页，请在该窗口登录一次，新凭据会自动写回存档。")

    return opened_dict or {"id": browser_id, "seq": window.get("seq")}


def logout_bit_window(
    window: dict,
    api_base: str | None = None,
    state_file: Path = BIT_STATE_FILE,
) -> None:
    base = (api_base or bitbrowser_api_base()).rstrip("/")
    browser_id = str(window.get("id") or "").strip()
    if int(window.get("status") or 0) == 1:
        try:
            bit_post("/browser/close", {"id": browser_id}, api_base=base, timeout=15.0)
        except Exception:
            pass
    bit_post(
        "/browser/cookies/clear",
        {"browserId": browser_id, "saveSynced": False},
        api_base=base,
    )
    try:
        bit_post("/cache/clear/exceptExtensions", {"ids": [browser_id]}, api_base=base)
    except Exception:
        pass
    old_remark = str(window.get("remark") or "").strip()
    if old_remark.startswith(REMARK_PREFIX):
        bit_post("/browser/update/partial", {"ids": [browser_id], "remark": ""}, api_base=base)

    seq_key = str(window.get("seq") or "").strip()
    if seq_key:
        state = _load_bit_state(state_file)
        if seq_key in state:
            del state[seq_key]
            _save_bit_state(state, state_file)


# ============================ 支付链提炼（Plus / Pro 100 / 200 / 500） ============================

# 账单国家必须与当前出口 IP 国家一致，否则官方会拒绝建单；按国家对应常用币种。
_CHECKOUT_CURRENCY = {
    "US": "USD", "GB": "GBP", "CA": "CAD", "AU": "AUD", "NZ": "NZD",
    "JP": "JPY", "KR": "KRW", "IN": "INR", "BR": "BRL", "SG": "SGD",
    "HK": "HKD", "TW": "TWD", "CH": "CHF", "SE": "SEK", "NO": "NOK",
    "DK": "DKK", "PL": "PLN", "ZA": "ZAR", "MX": "MXN", "AE": "AED",
    "TH": "THB", "MY": "MYR", "ID": "IDR", "PH": "PHP", "VN": "VND",
    "TR": "TRY", "IL": "ILS", "SA": "SAR", "AR": "ARS", "CL": "CLP",
    "CO": "COP", "PE": "PEN", "CZ": "CZK", "HU": "HUF", "RO": "RON",
    "NG": "NGN", "KE": "KES", "PK": "PKR", "BD": "BDT", "RU": "RUB",
    "UA": "UAH", "EG": "EGP",
    "DE": "EUR", "FR": "EUR", "NL": "EUR", "IE": "EUR", "ES": "EUR",
    "IT": "EUR", "PT": "EUR", "AT": "EUR", "BE": "EUR", "FI": "EUR",
    "GR": "EUR", "LU": "EUR", "SK": "EUR", "SI": "EUR", "LT": "EUR",
    "LV": "EUR", "EE": "EUR", "MT": "EUR", "CY": "EUR",
}

# 档位 → (内部键, 展示名, 官方 plan_name)
CHECKOUT_TIERS = {
    "1": ("plus", "Plus", "chatgptplusplan"),
    "2": ("pro100", "Pro 100", "chatgptprolite"),
    "3": ("pro200", "Pro 200", "chatgptpro"),
    "4": ("pro500", "Pro 500", "chatgptpromax"),
}

_CAPTURE_SENTINEL_JS = r"""
(() => {
  if (window.__sentinelCap) return 'already';
  window.__sentinelCap = { sentinel: '', done: false };
  const _fetch = window.fetch;
  window.fetch = async function (...args) {
    const url = typeof args[0] === 'string' ? args[0] : (args[0] && args[0].url) || '';
    if (url.split('?')[0].endsWith('/backend-api/payments/checkout')) {
      const h = (args[1] || {}).headers;
      let s = '';
      try {
        if (h instanceof Headers) {
          s = h.get('OpenAI-Sentinel-Token') || h.get('openai-sentinel-token') || '';
        } else if (Array.isArray(h)) {
          for (const pair of h) if (String(pair[0]).toLowerCase() === 'openai-sentinel-token') s = pair[1];
        } else if (h) {
          for (const k in h) if (String(k).toLowerCase() === 'openai-sentinel-token') s = h[k];
        }
      } catch (e) {}
      if (s) { window.__sentinelCap.sentinel = s; window.__sentinelCap.done = true; }
    }
    return _fetch.apply(this, args);
  };
  return 'ok';
})()
"""


def _page_ws(http_addr: str) -> str:
    """从比特窗口的调试端口里取出真正网页标签页的 WebSocket 地址。"""
    if not http_addr:
        return ""
    host = http_addr.replace("http://", "").strip("/")
    try:
        with urllib.request.urlopen(f"http://{host}/json", timeout=3.0) as resp:
            pages = json.loads(resp.read().decode("utf-8"))
    except Exception:
        return ""
    for item in pages if isinstance(pages, list) else []:
        if not isinstance(item, dict) or item.get("type") != "page":
            continue
        url = str(item.get("url") or "")
        if "console.bitbrowser" in url or "bithelper.bitbrowser" in url:
            continue
        ws = str(item.get("webSocketDebuggerUrl") or "")
        if ws:
            return ws
    return ""


def _cdp_eval_in_target(ws_url: str, target_id: str, expression: str):
    res = _cdp_call(
        ws_url,
        [
            ("Target.attachToTarget", {"targetId": target_id, "flatten": True}),
            (
                "Runtime.evaluate",
                {"expression": expression, "returnByValue": True, "awaitPromise": True},
                "$attach",
            ),
        ],
    )
    if len(res) < 2:
        return None
    return (res[1].get("result") or {}).get("value")


def _cdp_eval_in_frame(ws_url: str, frame_url_part: str, expression: str):
    """在跨进程 iframe（如 Stripe 卡表单）内执行脚本。"""
    targets = _cdp_call(ws_url, [("Target.getTargets", {})])
    infos = (targets[0].get("targetInfos") or []) if targets else []
    for info in infos:
        if str(info.get("type") or "") != "iframe":
            continue
        if frame_url_part in str(info.get("url") or ""):
            return _cdp_eval_in_target(ws_url, str(info.get("targetId") or ""), expression)
    return None


def _js_value(ws_url: str, expression: str, await_promise: bool = False):
    if not ws_url:
        return None
    res = _cdp_call(ws_url, [("Runtime.evaluate", {
        "expression": expression, "awaitPromise": await_promise, "returnByValue": True,
    })])
    return (res[0].get("result") or {}).get("value")


def _wait_for_js_value(ws_url: str, expression: str, timeout: float = 12.0, interval: float = 0.5):
    deadline = time.time() + timeout
    while time.time() < deadline:
        value = _js_value(ws_url, expression)
        if value:
            return value
        time.sleep(interval)
    return None


def _build_checkout_links_js(
    sentinel: str,
    tiers: list[tuple[str, str, str]],
    token: str = "",
    account_id: str = "",
) -> str:
    plans = [{"key": k, "label": label, "plan": plan} for k, label, plan in tiers]
    payload = json.dumps(
        {
            "sentinel": sentinel,
            "plans": plans,
            "curMap": _CHECKOUT_CURRENCY,
            "token": token,
            "accountId": account_id,
        },
        ensure_ascii=False,
    )
    return r"""
(async (args) => {
  const { sentinel, plans, curMap } = args;
  let token = args.token || '';
  let accId = args.accountId || '';
  if (!token) {
    const sess = await fetch('/api/auth/session', { credentials: 'include' }).then(r => r.json()).catch(() => ({}));
    token = sess.accessToken || '';
    accId = (sess.account || {}).id || accId;
  }
  if (!token) return { error: '页面没有返回登录令牌，请先确认该账号在窗口内已登录' };
  const trace = await (await fetch('/cdn-cgi/trace')).text();
  const locLine = trace.split('\n').find(l => l.startsWith('loc='));
  const loc = locLine ? locLine.split('=')[1] : 'US';
  const currency = curMap[loc] || 'USD';
  const did = (document.cookie.match(/(?:^|; )oai-did=([^;]+)/) || [])[1] || '';
  const out = { loc, currency, results: [] };
  for (const p of plans) {
    const headers = {
      'Content-Type': 'application/json',
      'Authorization': 'Bearer ' + token,
      'OpenAI-Sentinel-Token': sentinel,
      'oai-did': did,
      'originator': 'Codex Browser',
      'x-openai-web-frontend': 'codex_webview',
      'x-openai-codex-window-type': 'browser',
      'x-openai-checkout-source': 'chatgpt_web_merged',
      'OAI-Language': navigator.language || 'en-US',
    };
    if (accId) headers['ChatGPT-Account-Id'] = accId;
    const body = {
      plan_name: p.plan, checkout_source: 'chatgpt_web_merged',
      entry_point: 'all_plans_pricing_modal',
      billing_details: { country: loc, currency: currency },
      supports_saved_payment_link: true, checkout_ui_mode: 'custom',
      checkout_appearance: 'light', cancel_url: 'https://chatgpt.com/',
      purchase_attempt_id: crypto.randomUUID(),
    };
    try {
      const r = await fetch('/backend-api/payments/checkout', {
        method: 'POST', credentials: 'include', headers, body: JSON.stringify(body),
      });
      const txt = await r.text();
      let j = {};
      try { j = JSON.parse(txt); } catch (e) {}
      if (r.status === 200 && j.checkout_session_id) {
        const entity = j.processor_entity || 'openai_llc';
        out.results.push({ key: p.key, label: p.label, ok: true,
          url: 'https://chatgpt.com/checkout/' + entity + '/' + j.checkout_session_id + '?source=chatgpt_web_merged' });
      } else {
        out.results.push({ key: p.key, label: p.label, ok: false, error: (j.detail || ('HTTP ' + r.status)) });
      }
    } catch (e) {
      out.results.push({ key: p.key, label: p.label, ok: false, error: String(e) });
    }
  }
  return out;
})(PAYLOAD)
""".replace("PAYLOAD", payload)


def generate_checkout_links(
    identity: str,
    tier_keys: list[str],
    window: dict,
    api_base: str | None = None,
) -> dict:
    """在已登录的比特窗口里真实打开订阅弹窗，取页面自带的支付校验令牌，再按档位生成支付链。

    页面点击只用于触发一次真实建单以取得校验令牌，随后脚本自行按目标档位批量建单，
    所以能一次生成 Plus / Pro 100 / Pro 200 / Pro 500 多条链接，而不用逐个手点。
    """
    tiers = [CHECKOUT_TIERS[k] for k in tier_keys if k in CHECKOUT_TIERS]
    if not tiers:
        raise SystemExit("未选择有效档位")

    info = read_session(load_account(identity))
    opened = login_with_bitbrowser(
        info["session_token"], identity, window, api_base=api_base, device_id=info.get("device_id", "")
    )
    http_addr = str(opened.get("http") or "")
    page_ws = _page_ws(http_addr)
    if not page_ws:
        raise SystemExit("无法连接比特窗口页面，请确认窗口已正常打开")

    time.sleep(4)
    # 1) 打开升级套餐弹窗
    _js_value(page_ws, "(()=>{const b=[...document.querySelectorAll('a,button')].find(x=>/升级订阅|Upgrade|View plans/i.test(x.innerText||'')); if(b){b.click();return 1;} return 0;})()")
    time.sleep(4)
    # 2) 展开全部档位
    _js_value(page_ws, "(()=>{const b=[...document.querySelectorAll('button,a')].find(x=>/查看所有套餐|View all plans|See all plans|Compare plans/i.test(x.innerText||'')); if(b){b.click();return 1;} return 0;})()")
    time.sleep(2)
    # 3) 点一次订阅以捕获页面自带的支付校验令牌
    _js_value(page_ws, _CAPTURE_SENTINEL_JS)
    clicked = _js_value(page_ws, "(()=>{const b=[...document.querySelectorAll('button,a')].find(x=>/^(开始订阅|Subscribe|Upgrade|Get started)/i.test((x.innerText||'').trim())); if(b){b.click();return 1;} return 0;})()")
    sentinel = _wait_for_js_value(page_ws, "window.__sentinelCap && window.__sentinelCap.sentinel || ''", timeout=15.0)
    if not sentinel:
        tip = "页面没有弹出订阅套餐（该账号登录态可能已失效，请先重新登录该号）" if not clicked else "未能获取支付校验令牌，请稍后重试"
        raise SystemExit(tip)

    # 4) 回到首页，再按目标档位批量建单
    _js_value(page_ws, "location.href='https://chatgpt.com/'")
    time.sleep(4)
    page_ws = _page_ws(http_addr) or page_ws
    result = _js_value(
        page_ws,
        _build_checkout_links_js(sentinel, tiers, *_page_token(page_ws, identity)),
        await_promise=True,
    )
    if not isinstance(result, dict):
        raise SystemExit("生成支付链失败：页面无响应")
    # 建单过程会让服务端轮换登录令牌，立即按本地 Cookie 写回存档，避免下次打开用旧值
    token_now = _token_from_chunks(_token_chunks_from(page_ws))
    if token_now:
        _merge_cookie_token(identity, token_now)
    return result


# ============================ 银行卡管理（换绑收口） ============================


def _payment_credentials_from_raw(raw: str) -> tuple[str, str]:
    """仅从本地存档取支付接口所需凭据，不调用任何会话接口。"""
    try:
        data = json.loads(raw)
    except ValueError as exc:
        raise SystemExit("账号存档不是合法 JSON") from exc
    if not isinstance(data, dict):
        raise SystemExit("账号存档格式异常")
    session = data.get("session") if isinstance(data.get("session"), dict) else data
    token = str(session.get("accessToken") or session.get("access_token") or "").strip()
    account = session.get("account") if isinstance(session.get("account"), dict) else {}
    account_id = str(account.get("id") or session.get("account_id") or "").strip()
    if not token or not account_id:
        raise SystemExit("账号存档缺少支付凭据，请重新导入该账号的 Session")
    return token, account_id


def _payment_method_delete_block_reason(pm: dict, listing: dict) -> str:
    """与官方账单页一致：默认扣款卡、自动充值卡不允许删除。"""
    pm_id = str(pm.get("id") or "").strip()
    if not pm_id:
        return "缺少支付方式编号"
    defaults = listing.get("default_payment_methods")
    if not isinstance(defaults, dict):
        defaults = {}
    if pm_id == str(listing.get("default_payment_method_id") or "").strip():
        return "当前默认扣款卡"
    for key in ("subscription", "credit_purchase"):
        if pm_id == str(defaults.get(key) or "").strip():
            return "当前订阅/额度扣款在用"
    auto = listing.get("auto_reload")
    if not isinstance(auto, dict):
        auto = {}
    if not auto.get("resolved"):
        return "自动充值状态未取到，暂不确认是否在用"
    if pm_id == str(auto.get("payment_method_id") or "").strip():
        return "自动充值在用"
    return ""


def _build_payment_methods_list_js(account_id: str, token: str = "") -> str:
    payload = json.dumps({"accountId": account_id, "token": token})
    return r"""
(async (args) => {
  try {
    let token = args.token || '';
    let accountId = args.accountId || '';
    if (!token) {
      const sess = await fetch('/api/auth/session', { credentials: 'include', cache: 'no-store' })
        .then((r) => r.json()).catch(() => ({}));
      token = sess.accessToken || '';
      accountId = (sess.account && sess.account.id) || accountId;
    }
    if (!token || !accountId) {
      return { ok: false, status: 0, detail: '页面登录态不可用，请在窗口内重新登录', payment_methods: [] };
    }
    const common = {
      'authorization': 'Bearer ' + token,
      'chatgpt-account-id': accountId,
    };
    const listPath = '/backend-api/payments/payment_methods';
    const r = await fetch(listPath + '?account_id=' + encodeURIComponent(accountId), {
      credentials: 'include', cache: 'no-store',
      headers: { ...common, 'x-openai-target-path': listPath, 'x-openai-target-route': listPath },
    });
    const txt = await r.text();
    let j = {};
    try { j = JSON.parse(txt); } catch (e) {}
    let auto = { resolved: false, is_enabled: false, payment_method_id: '' };
    try {
      const autoPath = '/backend-api/subscriptions/auto_top_up/settings';
      const ar = await fetch(autoPath + '?include_payment_method=true', {
        credentials: 'include', cache: 'no-store',
        headers: { ...common, 'x-openai-target-path': autoPath, 'x-openai-target-route': autoPath },
      });
      let aj = {};
      try { aj = await ar.json(); } catch (e) {}
      if (ar.ok) {
        auto = {
          resolved: true,
          is_enabled: !!aj.is_enabled,
          payment_method_id: (aj.payment_method && aj.payment_method.payment_method_id) || '',
        };
      }
    } catch (e) {}
    const items = (Array.isArray(j.payment_methods) ? j.payment_methods : []).map((pm) => ({
      id: String(pm.id || pm.canonical_payment_method_id || ''),
      canonical_id: String(pm.canonical_payment_method_id || pm.id || ''),
      type: String(pm.type || ''),
      brand: String((pm.card && pm.card.brand) || ''),
      last4: String((pm.card && pm.card.last4) || ''),
      is_default: !!pm.is_default,
    })).filter((x) => x.id);
    // 会话接口会顺手换签 Cookie，等落盘后再回读最新分片
    await new Promise((res) => setTimeout(res, 600));
    return {
      ok: r.ok,
      status: r.status,
      detail: j.detail || (j.error && j.error.message) || '',
      default_payment_method_id: String(j.default_payment_method_id || ''),
      default_payment_methods: j.default_payment_methods || {},
      auto_reload: auto,
      payment_methods: items,
    };
  } catch (e) {
    return { ok: false, status: 0, detail: String(e), payment_methods: [] };
  }
})(PAYLOAD)
""".replace("PAYLOAD", payload)


def _build_payment_method_action_js(account_id: str, action: str, payment_id: str, token: str = "") -> str:
    payload = json.dumps({
        "accountId": account_id, "action": action, "paymentId": payment_id, "token": token,
    })
    return r"""
(async (args) => {
  try {
    let token = args.token || '';
    let accountId = args.accountId || '';
    if (!token) {
      const sess = await fetch('/api/auth/session', { credentials: 'include', cache: 'no-store' })
        .then((r) => r.json()).catch(() => ({}));
      token = sess.accessToken || '';
      accountId = (sess.account && sess.account.id) || accountId;
    }
    if (!token || !accountId) {
      return { ok: false, status: 0, detail: '页面登录态不可用，请在窗口内重新登录', success: false };
    }
    const common = {
      'authorization': 'Bearer ' + token,
      'chatgpt-account-id': accountId,
      'content-type': 'application/json',
    };
    let url = '';
    let target = '';
    let method = 'DELETE';
    if (args.action === 'delete') {
      target = '/backend-api/payments/payment_method/' + encodeURIComponent(args.paymentId);
      url = target + '?account_id=' + encodeURIComponent(accountId);
    } else {
      target = '/backend-api/payments/payment_method/default';
      url = target;
      method = 'POST';
    }
    const send = async (usage) => {
      const r = await fetch(url, {
        method,
        credentials: 'include',
        cache: 'no-store',
        body: args.action === 'delete' ? undefined : JSON.stringify({
          account_id: accountId,
          payment_method_id: args.paymentId,
          intended_usage: usage,
        }),
        headers: { ...common, 'x-openai-target-path': target, 'x-openai-target-route': target },
      });
      const txt = await r.text();
      let j = {};
      try { j = JSON.parse(txt); } catch (e) {}
      return {
        ok: r.ok,
        status: r.status,
        detail: j.detail || (j.error && j.error.message) || '',
        success: j.success !== false,
      };
    };
    if (args.action !== 'delete') {
      // 与官方设默认一致：先设订阅默认，成功后再同步额度扣款默认，否则旧卡会一直被占着删不掉
      const first = await send('subscription');
      if (!first.ok || !first.success) {
        await new Promise((res) => setTimeout(res, 600));
        return { ...first, usage: 'subscription' };
      }
      const second = await send('credit_purchase');
      await new Promise((res) => setTimeout(res, 600));
      return {
        ...second,
        ok: first.ok && second.ok,
        success: first.success !== false && second.success !== false,
        detail: second.detail || first.detail || '',
        usage: 'credit_purchase',
      };
    }
    const res = await send('');
    await new Promise((res) => setTimeout(res, 600));
    return res;
  } catch (e) {
    return { ok: false, status: 0, detail: String(e), success: false };
  }
})(PAYLOAD)
""".replace("PAYLOAD", payload)


_CARD_HOST_ID = "__oai_card_host"


def _build_card_setup_js(account_id: str, pk_map: dict[str, str], token: str = "") -> str:
    """在已登录页面内创建绑卡会话，并挂载 Stripe Elements 卡表单。"""
    payload = json.dumps({
        "accountId": account_id,
        "keys": pk_map,
        "hostId": _CARD_HOST_ID,
        "token": token,
    })
    return r"""
(async (args) => {
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  try {
    let token = args.token || '';
    let accountId = args.accountId || '';
    if (!token) {
      const sess = await fetch('/api/auth/session', { credentials: 'include', cache: 'no-store' })
        .then((r) => r.json()).catch(() => ({}));
      token = sess.accessToken || '';
      accountId = (sess.account && sess.account.id) || accountId;
    }
    if (!token || !accountId) {
      return { ok: false, stage: 'session', detail: '页面登录态不可用，请在窗口内重新登录' };
    }
    const common = {
      'authorization': 'Bearer ' + token,
      'chatgpt-account-id': accountId,
      'content-type': 'application/json',
    };
    const setupPath = '/backend-api/payments/payment_method';
    const sr = await fetch(setupPath, {
      method: 'POST', credentials: 'include', cache: 'no-store',
      headers: { ...common, 'x-openai-target-path': setupPath, 'x-openai-target-route': setupPath },
      body: JSON.stringify({ account_id: accountId, caller_surface: 'plan_management' }),
    });
    let sj = {};
    try { sj = await sr.json(); } catch (e) {}
    const secret = String(sj.client_secret || '');
    if (!secret) {
      return {
        ok: false, stage: 'setup', status: sr.status,
        detail: String(sj.detail || (sj.error && sj.error.message) || '创建绑卡会话失败'),
      };
    }
    let setupId = String(sj.setup_intent_id || '');
    const found = secret.match(/seti_[A-Za-z0-9]+/);
    if (!setupId && found) setupId = found[0];
    let pk = '';
    for (const frag of Object.keys(args.keys)) {
      if (secret.indexOf(frag) !== -1) { pk = args.keys[frag]; break; }
    }
    if (!pk) return { ok: false, stage: 'setup', detail: '没有匹配到支付公钥' };
    if (!window.Stripe) {
      await new Promise((res, rej) => {
        const script = document.createElement('script');
        script.src = 'https://js.stripe.com/v3/';
        script.onload = res;
        script.onerror = () => rej(new Error('stripe.js 加载失败'));
        document.head.appendChild(script);
      });
    }
    if (window.__oaiEl && window.__oaiEl.card) {
      try { window.__oaiEl.card.destroy(); } catch (e) {}
    }
    let host = document.getElementById(args.hostId);
    if (!host) {
      host = document.createElement('div');
      host.id = args.hostId;
      host.style.cssText = 'position:fixed;left:24px;top:120px;width:340px;z-index:2147483647;background:#fff;padding:10px;border:1px solid #ccc;border-radius:6px';
      document.body.appendChild(host);
    }
    host.innerHTML = '';
    const stripe = window.Stripe(pk);
    const elements = stripe.elements();
    const card = elements.create('card', {
      hidePostalCode: true,
      style: { base: { fontSize: '16px', color: '#111' } },
    });
    card.mount('#' + args.hostId);
    window.__oaiEl = { stripe, elements, card, secret, setupId, accountId, token };
    await sleep(1800);
    const iframe = host.querySelector('iframe');
    const rect = iframe ? iframe.getBoundingClientRect() : null;
    return {
      ok: true, stage: 'mounted', hasIframe: !!iframe,
      rect: rect ? { x: rect.x, y: rect.y, w: rect.width, h: rect.height } : null,
    };
  } catch (e) {
    return { ok: false, stage: 'exception', detail: String(e) };
  }
})(PAYLOAD)
""".replace("PAYLOAD", payload)


def _fill_card_element_js(card: dict[str, str]) -> str:
    """把卡信息写进 Stripe 卡表单的输入框。"""
    number = card["number"]
    grouped = " ".join(number[i:i + 4] for i in range(0, len(number), 4))
    payload = json.dumps({
        "number": grouped,
        "expiry": f"{card['exp_month']} / {card['exp_year'][-2:]}",
        "cvc": card["cvc"],
    })
    return r"""
(() => {
  const args = PAYLOAD;
  const setVal = (el, value) => {
    if (!el) return '';
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
    setter.call(el, value);
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
    return el.value;
  };
  const pick = (name) => document.querySelector('input[name="' + name + '"]');
  return {
    number: setVal(pick('cardnumber'), args.number),
    expiry: setVal(pick('exp-date'), args.expiry),
    cvc: setVal(pick('cvc'), args.cvc),
  };
})()
""".replace("PAYLOAD", payload)


def _build_confirm_card_js(billing: dict[str, str]) -> str:
    """提交 Stripe 确认，成功后立即调用官方 finalize 落库。"""
    payload = json.dumps({
        "name": billing.get("name") or "",
        "line1": billing.get("line1") or "",
        "city": billing.get("city") or "",
        "state": billing.get("state") or "",
        "postal_code": billing.get("postal_code") or "",
        "country": billing.get("country") or "",
    })
    return r"""
(async (args) => {
  try {
    const box = window.__oaiEl;
    if (!box || !box.card) return { ok: false, stage: 'element', detail: '卡表单不存在' };
    const res = await box.stripe.confirmCardSetup(box.secret, {
      payment_method: {
        card: box.card,
        billing_details: {
          name: args.name,
          address: {
            line1: args.line1,
            city: args.city,
            state: args.state,
            postal_code: args.postal_code,
            country: args.country,
          },
        },
      },
    });
    if (res.error) {
      return {
        ok: false, stage: 'confirm',
        error: {
          code: String(res.error.code || ''),
          decline_code: String(res.error.decline_code || ''),
          message: String(res.error.message || ''),
          param: String(res.error.param || ''),
        },
      };
    }
    const si = res.setupIntent || {};
    const field = si.payment_method;
    const pmId = typeof field === 'string' ? field : ((field && field.id) || '');
    const state = String(si.status || '');
    if (state !== 'succeeded') {
      return { ok: false, stage: 'confirm', detail: '状态 ' + state };
    }
    let finalized = false;
    if (pmId) {
      let token = box.token || '';
      let accountId = box.accountId || '';
      if (!token || !accountId) {
        const sess = await fetch('/api/auth/session', { credentials: 'include', cache: 'no-store' })
          .then((r) => r.json()).catch(() => ({}));
        token = sess.accessToken || '';
        accountId = (sess.account && sess.account.id) || accountId;
      }
      const path = '/backend-api/payments/payment_method/' + encodeURIComponent(pmId) + '/finalize';
      const fr = await fetch(path, {
        method: 'POST', credentials: 'include', cache: 'no-store',
        headers: {
          'authorization': 'Bearer ' + token,
          'chatgpt-account-id': accountId,
          'content-type': 'application/json',
          'x-openai-target-path': path,
          'x-openai-target-route': path,
        },
        body: JSON.stringify({
          account_id: accountId,
          setup_intent_id: box.setupId || String(si.id || ''),
          caller_surface: 'plan_management',
        }),
      });
      finalized = fr.ok;
    }
    await new Promise((r) => setTimeout(r, 700));
    return {
      ok: true, stage: 'done', finalized,
      payment_method_id: pmId,
      setup_intent_id: box.setupId || String(si.id || ''),
    };
  } catch (e) {
    return { ok: false, stage: 'exception', detail: String(e) };
  }
})(PAYLOAD)
""".replace("PAYLOAD", payload)


def _cleanup_card_host_js() -> str:
    return (
        "(() => { const h = document.getElementById('" + _CARD_HOST_ID + "'); "
        "if (window.__oaiEl && window.__oaiEl.card) { try { window.__oaiEl.card.destroy(); } catch (e) {} } "
        "if (h) h.remove(); window.__oaiEl = null; return true; })()"
    )


def _sync_payment_cookie_token(ws_url: str, identity: str) -> None:
    """操作后按本地 Cookie 回写登录分片，避免服务端换签后旧令牌残留。"""
    token_now = _token_from_chunks(_token_chunks_from(ws_url))
    if token_now:
        _merge_cookie_token(identity, token_now)


_PAGE_TOKEN_CACHE: dict[str, dict[str, str]] = {}


def _jwt_exp(token: str) -> float:
    """读 JWT 的过期时间，解析不了就当已过期。"""
    try:
        body = str(token).split(".")[1]
        body += "=" * (-len(body) % 4)
        data = json.loads(base64.urlsafe_b64decode(body).decode("utf-8"))
        return float(data.get("exp") or 0)
    except Exception:
        return 0.0


def _build_page_token_js() -> str:
    return (
        "(async () => { try {"
        "  const r = await fetch('/api/auth/session', {credentials: 'include', cache: 'no-store'});"
        "  const j = await r.json();"
        "  await new Promise(res => setTimeout(res, 600));"
        "  return { token: String(j.accessToken || ''), accountId: String((j.account && j.account.id) || '') };"
        "} catch (e) { return { token: '', accountId: '' }; } })()"
    )


def _store_access_token(identity: str, token: str) -> None:
    """把页面刚取到的令牌写回存档（只写本地文件，不联网）。"""
    if not identity or not token:
        return
    try:
        old = json.loads(load_account(identity))
    except Exception:
        return
    if not isinstance(old, dict):
        return
    target = old.get("session") if isinstance(old.get("session"), dict) else old
    if str(target.get("accessToken") or target.get("access_token") or "") == token:
        return
    before = json.dumps(old, ensure_ascii=False)
    target["accessToken"] = token
    if json.dumps(old, ensure_ascii=False) != before:
        save_account(json.dumps(old, ensure_ascii=False), identity)


def _page_token(ws_url: str, identity: str = "", account_id: str = "") -> tuple[str, str]:
    """一轮操作只换签一次：令牌还在有效期内就直接复用，不再打会话接口。"""
    cached = _PAGE_TOKEN_CACHE.get(ws_url) or {}
    token = str(cached.get("token") or "")
    if token and _jwt_exp(token) - time.time() > 120:
        return token, str(cached.get("accountId") or account_id)
    res = _js_value(ws_url, _build_page_token_js(), await_promise=True)
    if isinstance(res, dict):
        token = str(res.get("token") or "")
        account_id = str(res.get("accountId") or account_id)
    else:
        token = ""
    _PAGE_TOKEN_CACHE[ws_url] = {"token": token, "accountId": account_id}
    _store_access_token(identity, token)
    return token, account_id


def _drop_page_token(ws_url: str) -> None:
    _PAGE_TOKEN_CACHE.pop(ws_url, None)


def _read_payment_methods(ws_url: str, identity: str) -> dict:
    _, account_id = _payment_credentials_from_raw(load_account(identity))
    token, account_id = _page_token(ws_url, identity, account_id)
    result = _js_value(
        ws_url,
        _build_payment_methods_list_js(account_id, token),
        await_promise=True,
    )
    _sync_payment_cookie_token(ws_url, identity)
    if isinstance(result, dict) and result.get("status") == 401:
        _drop_page_token(ws_url)
        token, account_id = _page_token(ws_url, identity, account_id)
        result = _js_value(
            ws_url,
            _build_payment_methods_list_js(account_id, token),
            await_promise=True,
        )
        _sync_payment_cookie_token(ws_url, identity)
    if not isinstance(result, dict):
        raise SystemExit("读取支付方式失败：页面无响应，请确认窗口内已登录 chatgpt.com")
    if not result.get("ok"):
        detail = result.get("detail") or f"HTTP {result.get('status')}"
        raise SystemExit(f"读取支付方式失败：{detail}")
    return result


def _apply_payment_method_action(ws_url: str, identity: str, action: str, payment_id: str) -> dict:
    _, account_id = _payment_credentials_from_raw(load_account(identity))
    token, account_id = _page_token(ws_url, identity, account_id)
    result = _js_value(
        ws_url,
        _build_payment_method_action_js(account_id, action, payment_id, token),
        await_promise=True,
    )
    _sync_payment_cookie_token(ws_url, identity)
    if not isinstance(result, dict):
        raise SystemExit("操作失败：页面无响应，请确认窗口内已登录 chatgpt.com")
    if result.get("status") == 401:
        _drop_page_token(ws_url)
        token, account_id = _page_token(ws_url, identity, account_id)
        result = _js_value(
            ws_url,
            _build_payment_method_action_js(account_id, action, payment_id, token),
            await_promise=True,
        )
        _sync_payment_cookie_token(ws_url, identity)
    if not isinstance(result, dict):
        raise SystemExit("操作失败：页面无响应，请确认窗口内已登录 chatgpt.com")
    return result


def _payment_default_usages(listing: dict) -> dict:
    usages = listing.get("default_payment_methods")
    return usages if isinstance(usages, dict) else {}


def _unsynced_default_usages(listing: dict) -> list[str]:
    """找出订阅/额度扣款默认里还没指向当前主默认卡的那几项。"""
    baseline = str(listing.get("default_payment_method_id") or "").strip()
    if not baseline:
        return []
    usages = _payment_default_usages(listing)
    return [
        key for key in ("subscription", "credit_purchase")
        if str(usages.get(key) or "").strip() not in ("", baseline)
    ]


def sync_default_payment_methods(ws_url: str, identity: str) -> dict:
    """把订阅/额度扣款默认同步为当前主默认扣款卡，解除旧卡占用。"""
    before = _read_payment_methods(ws_url, identity)
    baseline = str(before.get("default_payment_method_id") or "").strip()
    if not baseline:
        return {"ok": False, "changed": False, "detail": "当前没有主默认扣款卡，无法同步"}
    pending = _unsynced_default_usages(before)
    if not pending:
        return {"ok": True, "changed": False, "detail": "默认卡已经同步，无需修改"}
    res = _apply_payment_method_action(ws_url, identity, "default", baseline)
    _sync_payment_cookie_token(ws_url, identity)
    after = _read_payment_methods(ws_url, identity)
    remaining = _unsynced_default_usages(after)
    ok = bool(res.get("ok")) and res.get("success") is not False and not remaining
    return {
        "ok": ok,
        "changed": True,
        "pending": pending,
        "remaining": remaining,
        "detail": str(res.get("detail") or ""),
        "before": before,
        "after": after,
    }


def _fill_card_frames(ws_url: str, card: dict[str, str]) -> dict:
    """把卡信息写进 Stripe 卡表单；旧表单可能残留，逐个尝试直到填进去。"""
    expression = _fill_card_element_js(card)
    targets = _cdp_call(ws_url, [("Target.getTargets", {})])
    infos = (targets[0].get("targetInfos") or []) if targets else []
    for info in infos:
        if str(info.get("type") or "") != "iframe":
            continue
        if "elements-inner-card" not in str(info.get("url") or ""):
            continue
        result = _cdp_eval_in_target(ws_url, str(info.get("targetId") or ""), expression)
        if isinstance(result, dict) and str(result.get("number") or "").strip():
            return result
    return {}


def _add_payment_method_in_page(
    ws_url: str,
    identity: str,
    card: dict[str, str],
    billing: dict[str, str],
    set_default: bool,
) -> dict:
    """在已登录窗口内用官方 Stripe 卡表单完成绑卡，与网页手动加卡走同一条路。"""
    _, account_id = _payment_credentials_from_raw(load_account(identity))
    token, account_id = _page_token(ws_url, identity, account_id)
    setup = _js_value(
        ws_url,
        _build_card_setup_js(account_id, _PAYMENT_PUBLISHABLE_KEYS, token),
        await_promise=True,
    )
    if not isinstance(setup, dict):
        raise SystemExit("绑卡失败：页面无响应，请确认窗口内已登录 chatgpt.com")
    if not setup.get("ok"):
        return setup
    try:
        filled = _fill_card_frames(ws_url, card)
        if not isinstance(filled, dict) or not str(filled.get("number") or "").strip():
            return {"ok": False, "stage": "element", "detail": "卡表单没有就绪，请重试"}
        result = _js_value(ws_url, _build_confirm_card_js(billing), await_promise=True)
    finally:
        try:
            _js_value(ws_url, _cleanup_card_host_js())
        except Exception:
            pass
        try:
            _sync_payment_cookie_token(ws_url, identity)
        except Exception:
            pass
    if not isinstance(result, dict):
        raise SystemExit("绑卡失败：页面无响应，请确认窗口内已登录 chatgpt.com")
    result["set_default_requested"] = bool(set_default)
    return result


def _print_payment_methods(listing: dict) -> None:
    items = listing.get("payment_methods") or []
    print("\n已绑定的支付方式（仅显示卡组织与后四位）：")
    if not items:
        print("  （当前账号没有已绑定的银行卡）")
        return
    for idx, pm in enumerate(items, 1):
        brand = str(pm.get("brand") or pm.get("type") or "card")
        last4 = str(pm.get("last4") or "****")
        tags = []
        if str(pm.get("id") or "") == str(listing.get("default_payment_method_id") or ""):
            tags.append("默认")
        reason = _payment_method_delete_block_reason(pm, listing)
        if reason:
            tags.append("不可移除：" + reason)
        tag_text = "  [" + " | ".join(tags) + "]" if tags else ""
        print(f"  [{idx}] {brand} ****{last4}{tag_text}")


_STRIPE_VERSION = "2025-03-31.basil"
_PAYMENT_PUBLISHABLE_KEYS = {
    "KslHRdbaPg": "pk_live_51Pj377KslHRdbaPgTJYjThzH3f5dt1N1vK7LUp0qh0yNSarhfZ6nfbG7FFlh8KLxVkvdMWN5o6Mc4Vda6NHaSnaV00C2Sbl8Zs",
    "C6h1nxGoI3": "pk_live_51HOrSwC6h1nxGoI3lTAgRjYVrz4dU3fVOabyCcKR3pbEJguCVAlqCxdxCUvoRh1XWwRacViovU3kLKvpkjh7IqkW00iXQsjo3n",
}


def _luhn_valid(number: str) -> bool:
    digits = [int(ch) for ch in number if ch.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for index, digit in enumerate(reversed(digits)):
        if index % 2 == 1:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


def _normalize_card_input(number: str, expiry: str, cvc: str) -> dict[str, str]:
    """校验并规范化命令行输入的卡信息；返回值只在内存里传给 Stripe。"""
    digits = re.sub(r"\D", "", number or "")
    if not _luhn_valid(digits):
        raise SystemExit("卡号校验未通过，请核对后重试。")
    match = re.fullmatch(r"\s*(\d{1,2})\s*/\s*(\d{2}|\d{4})\s*", expiry or "")
    if not match:
        raise SystemExit("有效期格式应为 MM/YY 或 MM/YYYY。")
    month = int(match.group(1))
    year = int(match.group(2))
    if len(match.group(2)) == 2:
        year += 2000
    if not 1 <= month <= 12:
        raise SystemExit("有效期月份应在 01 到 12 之间。")
    now = time.localtime()
    if (year, month) < (now.tm_year, now.tm_mon):
        raise SystemExit("这张卡已过期，请核对有效期。")
    cvc_digits = re.sub(r"\D", "", cvc or "")
    if len(cvc_digits) not in (3, 4):
        raise SystemExit("CVC 应为 3 或 4 位数字。")
    return {
        "number": digits,
        "exp_month": f"{month:02d}",
        "exp_year": str(year),
        "cvc": cvc_digits,
    }


_EXIT_WORDS = {"q", "quit", "exit"}

_DECLINE_HINTS = {
    "generic_decline": "发卡行拒绝，常见于卡种或地区不支持线上订阅；先在卡 App 里打开线上/境外支付，或换一张卡。",
    "do_not_honor": "发卡行直接拒绝，多数是风控拦截；联系发卡行放行，或换卡。",
    "insufficient_funds": "余额或可用额度不足。",
    "transaction_not_allowed": "这张卡不允许此类线上交易，需要发卡行开通线上支付。",
    "card_not_supported": "卡种不被支持，预付卡、部分虚拟卡会被拒。",
    "fraudulent": "被发卡行或 Stripe 风控判为高风险。",
    "lost_card": "卡状态是挂失，无法使用。",
    "stolen_card": "卡状态是被盗，无法使用。",
    "pickup_card": "发卡行要求收回该卡，无法使用。",
    "restricted_card": "该卡被限制交易。",
    "security_violation": "触发安全规则，通常要联系发卡行。",
    "incorrect_zip": "账单邮编与发卡行记录不一致。",
    "incorrect_cvc": "CVC 与发卡行记录不一致。",
    "incorrect_number": "卡号不正确。",
    "invalid_number": "卡号校验没通过，请核对后重新输入。",
    "expired_card": "卡已过期。",
    "authentication_required": "这张卡强制要求银行验证，建议在官方账单页手动绑一次。",
    "online_or_offline_pin_required": "需要 PIN 验证，订阅类线上支付一般用不了。",
    "card_velocity_exceeded": "短时间尝试次数过多被限流，等几小时或换网络再试。",
    "withdrawal_count_limit_exceeded": "超出发卡行交易次数上限。",
}


def _explain_stripe_error(code: str, decline_code: str = "") -> str:
    """把 Stripe 拒绝码翻成能直接判断原因的中文说明。"""
    for key in (decline_code, code):
        hint = _DECLINE_HINTS.get(str(key or "").strip().lower())
        if hint:
            return hint
    return ""


def _ask(prompt: str, *, allow_empty: bool = False, default: str = "") -> str:
    """单项输入：填错或中断只重问这一项，只有输入 q 才退出本次添加。"""
    while True:
        try:
            raw = input(prompt).strip()
        except KeyboardInterrupt:
            print("\n已中断当前输入，这一项可以重新输入；要退出本次添加请输入 q。")
            continue
        except EOFError:
            raise SystemExit("输入已结束，本次添加停止，没有提交任何卡信息。")
        if raw.lower() in _EXIT_WORDS:
            raise SystemExit("已退出本次添加，没有提交任何卡信息。")
        if raw:
            return raw
        if allow_empty:
            return default
        print("这一项不能为空，请重新输入；要退出本次添加请输入 q。")


def _ask_choice(prompt: str, choices: tuple[str, ...]) -> str:
    while True:
        raw = _ask(prompt).lower()
        if raw in choices:
            return raw
        print(f"只能输入：{'、'.join(choices)}。请重新输入；要退出请输入 q。")


def _ask_card_number() -> str:
    while True:
        raw = _ask("卡号（可带空格，输入 q 退出）：")
        digits = re.sub(r"\D", "", raw)
        if _luhn_valid(digits):
            return digits
        print("卡号没通过校验，请重新输入（空格和横线会自动去掉）。")


def _ask_expiry() -> tuple[str, str]:
    while True:
        raw = _ask("有效期（MM/YY 或 MM/YYYY，输入 q 退出）：")
        match = re.fullmatch(r"(\d{1,2})\s*/\s*(\d{2}|\d{4})", raw)
        if not match:
            print("有效期格式应为 MM/YY 或 MM/YYYY，例如 02/30。请重新输入。")
            continue
        month = int(match.group(1))
        year = int(match.group(2))
        if len(match.group(2)) == 2:
            year += 2000
        if not 1 <= month <= 12:
            print("月份应在 01 到 12 之间，请重新输入。")
            continue
        now = time.localtime()
        if (year, month) < (now.tm_year, now.tm_mon):
            print("这张卡已过期，请核对后重新输入。")
            continue
        return f"{month:02d}", str(year)


def _ask_cvc() -> str:
    while True:
        try:
            raw = getpass.getpass("CVC（输入不回显，输入 q 退出）：").strip()
        except KeyboardInterrupt:
            print("\n已中断当前输入，CVC 可以重新输入；要退出本次添加请输入 q。")
            continue
        except EOFError:
            raise SystemExit("输入已结束，本次添加停止，没有提交任何卡信息。")
        if raw.lower() in _EXIT_WORDS:
            raise SystemExit("已退出本次添加，没有提交任何卡信息。")
        digits = re.sub(r"\D", "", raw)
        if len(digits) in (3, 4):
            return digits
        print("CVC 应为 3 或 4 位数字，请重新输入。")


def _ask_country() -> str:
    while True:
        raw = _ask("账单国家两位字母代码（如 US、GB、JP）：").upper()
        if len(raw) == 2 and raw.isalpha():
            return raw
        print("国家代码应为两位字母，例如 US。请重新输入。")


def _show_card_preview(card: dict[str, str], billing: dict[str, str]) -> None:
    print("\n请核对（卡号只显示后四位）：")
    print(f"  卡号：****{card['number'][-4:]}")
    print(f"  有效期：{card['exp_month']}/{card['exp_year']}")
    print(f"  持卡人：{billing.get('name') or ''}")
    print(f"  国家：{billing.get('country') or ''}")
    for label, key in (("地址", "line1"), ("城市", "city"), ("州/省", "state"), ("邮编", "postal_code")):
        value = str(billing.get(key) or "").strip()
        print(f"  {label}：{value or '（未填）'}")


def prompt_add_payment_method(identity: str, ws_url: str = "") -> None:
    print("\n添加新银行卡（卡信息只在当前进程内存中使用，不写入存档、日志或数据库）")
    print("这一步在已登录窗口内用官方 Stripe 卡表单提交，与网页手动加卡完全一致。")
    print("所有字段都要填；填错只会重问这一项；按 Ctrl+C 也只中断当前输入；只有输入 q 才会退出。")
    if not ws_url:
        ws_url = _ensure_chrome_ws(identity)
    while True:
        number = _ask_card_number()
        exp_month, exp_year = _ask_expiry()
        cvc = _ask_cvc()
        name = _ask("持卡人姓名（与卡面一致，输入 q 退出）：")
        line1 = _ask("账单地址街道（如 123 Main St）：")
        city = _ask("账单城市（如 Dover）：")
        state = _ask("州/省代码（美国填两位，如 DE）：")
        postal_code = _ask("账单邮编：")
        country = _ask_country()
        card = {"number": number, "exp_month": exp_month, "exp_year": exp_year, "cvc": cvc}
        billing = {
            "name": name,
            "line1": line1,
            "city": city,
            "state": state,
            "postal_code": postal_code,
            "country": country,
        }
        _show_card_preview(card, billing)
        print("\n  [1] 确认添加")
        print("  [2] 确认添加，并设为默认扣款卡")
        print("  [3] 重新填写")
        print("  [0] 取消，返回上一页")
        act = _ask_choice("请选择（1/2/3/0）：", ("1", "2", "3", "0"))
        if act == "0":
            print("已取消，没有提交任何卡信息。")
            return
        if act == "3":
            print("重新填写：")
            continue
        set_default = act == "2"
        added = _add_payment_method_in_page(ws_url, identity, card, billing, set_default)
        if not added.get("ok"):
            stage = str(added.get("stage") or "")
            error = added.get("error") if isinstance(added.get("error"), dict) else {}
            if stage == "confirm" and error:
                marks = "/".join(
                    x for x in (error.get("code"), error.get("decline_code")) if x
                )
                line = f"绑卡未完成：{error.get('message') or ''}"
                if marks:
                    line += f"（{marks}）"
                if error.get("param"):
                    line += f" 字段：{error['param']}"
                hint = _explain_stripe_error(
                    str(error.get("code") or ""), str(error.get("decline_code") or "")
                )
                if hint:
                    line += f"\n可能原因：{hint}"
                page_loc = str(added.get("page_loc") or "")
                if page_loc:
                    line += f"\n当前窗口线路国家：{page_loc}"
                    if str(billing.get("country") or "").upper() not in ("", page_loc.upper()):
                        line += "（与账单国家不一致，容易被拒绝）"
                raise SystemExit(line)
            detail = str(added.get("detail") or f"HTTP {added.get('status')}")
            raise SystemExit(f"绑卡未完成：{detail}")
        listing = _read_payment_methods(ws_url, identity)
        match = next(
            (
                pm
                for pm in (listing.get("payment_methods") or [])
                if str(pm.get("last4") or "") == card["number"][-4:]
            ),
            None,
        )
        if match is None:
            for _ in range(3):
                time.sleep(1.5)
                listing = _read_payment_methods(ws_url, identity)
                match = next(
                    (
                        pm
                        for pm in (listing.get("payment_methods") or [])
                        if str(pm.get("last4") or "") == card["number"][-4:]
                    ),
                    None,
                )
                if match is not None:
                    break
        if match is None:
            print("已提交添加，但账号卡列表暂未显示，请稍后在浏览器账单页刷新核对。")
            return
        if set_default:
            canonical = str(match.get("canonical_id") or match.get("id") or "").strip()
            res = _apply_payment_method_action(ws_url, identity, "default", canonical)
            if not res.get("ok") or res.get("success") is False:
                print("新卡已添加，但设为默认没有成功，可在浏览器管理中重试。")
        brand = str(match.get("brand") or match.get("type") or "card")
        print(f"已添加并核对：{brand} ****{match.get('last4') or card['number'][-4:]}。")
        if set_default:
            print("已按你的选择把新卡设为默认扣款卡。")
        return


def manage_payment_methods(identity: str, ws_url: str) -> None:
    print("\n换绑顺序建议：先在绑卡页绑好新卡并设为默认 → 确认新卡生效 → 再回来移除旧卡。")
    while True:
        try:
            listing = _read_payment_methods(ws_url, identity)
        except SystemExit as exc:
            print(f"\n提示：{exc}")
            return
        _print_payment_methods(listing)
        print("\n操作：")
        print("  [1] 设为默认扣款卡")
        print("  [2] 移除已绑定银行卡")
        print("  [3] 添加新银行卡（在当前窗口完成）")
        print("  [4] 同步默认卡（把额度扣款默认同步为当前默认卡）")
        print("  [0] 返回上一页")
        act = input("\n请输入数字选择（0 或回车返回上一页）：").strip()
        if not act or act == "0":
            return
        items = listing.get("payment_methods") or []
        if act == "1":
            if not items:
                print("当前账号没有可设置的银行卡。")
                continue
            pick = input("请输入要设为默认的银行卡序号（0 返回）：").strip()
            if not pick or pick == "0":
                continue
            if not pick.isdigit() or not (1 <= int(pick) <= len(items)):
                print("序号无效。")
                continue
            pm = items[int(pick) - 1]
            pay_id = str(pm.get("canonical_id") or pm.get("id") or "").strip()
            label = f"{pm.get('brand') or pm.get('type') or 'card'} ****{pm.get('last4') or ''}"
            confirm = input(f"确认把 {label} 设为默认扣款卡吗？（输入 y 确认，其他取消）：").strip().lower()
            if confirm not in ("y", "yes"):
                print("已取消。")
                continue
            try:
                res = _apply_payment_method_action(ws_url, identity, "default", pay_id)
            finally:
                _sync_payment_cookie_token(ws_url, identity)
            if res.get("ok"):
                print("已设为默认扣款卡。")
            else:
                print(f"设置失败：{res.get('detail') or ('HTTP ' + str(res.get('status')))}")
            continue
        if act == "2":
            if not items:
                print("当前账号没有已绑定的银行卡。")
                continue
            removable = [
                (i, pm) for i, pm in enumerate(items, 1)
                if not _payment_method_delete_block_reason(pm, listing)
            ]
            print("\n可移除的银行卡：")
            for i, pm in removable:
                brand = pm.get("brand") or pm.get("type") or "card"
                print(f"  [{i}] {brand} ****{pm.get('last4') or ''}")
            if not removable:
                print("  （没有可移除的卡：默认扣款卡、自动充值卡或正在使用的卡受保护）")
                if _unsynced_default_usages(listing):
                    print("  提示：默认卡还没同步，可以先按 [4] 同步默认卡再试。")
                continue
            pick = input("请输入要移除的银行卡序号（0 返回）：").strip()
            if not pick or pick == "0":
                continue
            if not pick.isdigit() or not (1 <= int(pick) <= len(items)):
                print("序号无效。")
                continue
            pm = items[int(pick) - 1]
            reason = _payment_method_delete_block_reason(pm, listing)
            if reason:
                hint = "；如果网页上默认卡已经是另一张，可以先用 [4] 同步默认卡" if "订阅/额度" in reason else ""
                print(f"该卡不可移除：{reason}{hint}。")
                continue
            pay_id = str(pm.get("id") or "").strip()
            label = f"{pm.get('brand') or pm.get('type') or 'card'} ****{pm.get('last4') or ''}"
            confirm = input(
                f"确认移除 {label} 吗？移除后不可撤销（输入 yes 确认，其他取消）："
            ).strip().lower()
            if confirm != "yes":
                print("已取消。")
                continue
            try:
                res = _apply_payment_method_action(ws_url, identity, "delete", pay_id)
            finally:
                _sync_payment_cookie_token(ws_url, identity)
            if not res.get("ok") or res.get("success") is False:
                detail = res.get("detail") or f"HTTP {res.get('status')}"
                print(f"移除失败：{detail}")
                continue
            try:
                after = _read_payment_methods(ws_url, identity)
            except SystemExit as exc:
                print(f"已提交移除，但复核读取失败：{exc}")
                continue
            still_there = any(
                str(x.get("id") or "") == pay_id
                for x in (after.get("payment_methods") or [])
            )
            if still_there:
                print("提交成功但列表里仍看到该卡，请稍后刷新核对。")
            else:
                print("已移除该银行卡，并已刷新核对。")
            continue
        if act == "3":
            try:
                prompt_add_payment_method(identity, ws_url)
            except SystemExit as exc:
                print(f"\n提示：{exc}")
            continue
        if act == "4":
            try:
                synced = sync_default_payment_methods(ws_url, identity)
            except SystemExit as exc:
                print(f"\n同步失败：{exc}")
                continue
            if not synced.get("changed"):
                print(f"\n{synced.get('detail') or '默认卡已经同步，无需修改'}")
                continue
            if synced.get("ok"):
                print("\n已同步默认卡：订阅默认与额度扣款默认都指向当前默认扣款卡。")
            else:
                left = "、".join(synced.get("remaining") or []) or synced.get("detail") or "请稍后重试"
                print(f"\n同步未完成：{left}")
            before_cards = {
                str(x.get("id") or ""): x
                for x in (synced.get("before") or {}).get("payment_methods") or []
            }
            after_listing = synced.get("after") or {}
            for pm in after_listing.get("payment_methods") or []:
                pid = str(pm.get("id") or "")
                old_reason = _payment_method_delete_block_reason(
                    before_cards.get(pid, pm), synced.get("before") or {}
                )
                new_reason = _payment_method_delete_block_reason(pm, after_listing)
                if old_reason and not new_reason:
                    label = f"{pm.get('brand') or pm.get('type') or 'card'} ****{pm.get('last4') or ''}"
                    print(f"  {label} 现在可以移除了。")
            continue
        print("请输入 0、1、2、3 或 4。")


def _ensure_chrome_ws(identity: str) -> str:
    """确保该账号的本地 Chrome 窗口已打开并拿到 chatgpt.com 页面通道。"""
    profile_dir = account_profile_dir(identity)
    port = _load_debug_port(profile_dir)
    if port and _port_alive(port):
        ws = _first_chatgpt_ws(f"http://127.0.0.1:{port}")
        if ws:
            return ws
        page_targets = [
            t for t in _list_page_targets(f"http://127.0.0.1:{port}")
            if "chatgpt.com" in str(t.get("url") or "")
        ]
        if page_targets:
            raise SystemExit("该账号的 Chrome 窗口当前停在支付/退出页面，请先回到 chatgpt.com 首页后再操作")
    info = read_session(load_account(identity))
    login_with_chrome(info["session_token"], identity, info.get("device_id", ""))
    deadline = time.time() + 20.0
    while time.time() < deadline:
        time.sleep(1.0)
        port = _load_debug_port(profile_dir)
        if port and _port_alive(port):
            ws = _first_chatgpt_ws(f"http://127.0.0.1:{port}")
            if ws:
                time.sleep(2.0)
                return _first_chatgpt_ws(f"http://127.0.0.1:{port}") or ws
    raise SystemExit("本地 Chrome 窗口未就绪，请确认该账号窗口已打开并登录后再试")


# ============================ 状态对照与交互菜单 ============================


def _account_bit_seqs(identity: str, bit_map: dict[str, str]) -> list[str]:
    norm = identity.strip().lower()
    return [seq for seq, acc in bit_map.items() if acc.strip().lower() == norm]


def _current_bit_map(api_base: str | None = None, state_file: Path = BIT_STATE_FILE) -> tuple[dict[str, str], bool]:
    """若比特在线则实时读取窗口备注并刷新本地缓存；若未运行则读取上次本地缓存。"""
    try:
        list_bit_windows(api_base=api_base, auto_launch=False, state_file=state_file)
        return _load_bit_state(state_file), True
    except (SystemExit, RuntimeError):
        return _load_bit_state(state_file), False


def _format_account_tags(identity: str, bit_map: dict[str, str], profiles_root: Path = PROFILES) -> str:
    tags: list[str] = []
    if account_profile_dir(identity, profiles_root).exists():
        tags.append("Chrome: 已登录")
    seqs = _account_bit_seqs(identity, bit_map)
    if seqs:
        tags.append("比特: 窗口 #" + ",#".join(seqs))
    return f"[{' | '.join(tags)}]" if tags else "[未在浏览器登录]"


def check_account_alive(raw_json: str) -> tuple[bool, str]:
    """检测账号 Session 里的 accessToken 是否仍有效（离线 JWT 过期检查 + 线上 /backend-api/me 校验）。"""
    try:
        data = json.loads(raw_json)
    except Exception:
        return False, "JSON 损坏"
    session = data.get("session") if isinstance(data.get("session"), dict) else data
    atok = str(session.get("accessToken") or session.get("access_token") or "").strip()
    if not atok:
        return True, "无 accessToken（仅含 sessionToken）"
    if atok.count(".") == 2:
        try:
            seg = atok.split(".")[1]
            seg += "=" * (-len(seg) % 4)
            payload = json.loads(base64.urlsafe_b64decode(seg))
            exp = payload.get("exp")
            if isinstance(exp, (int, float)) and exp < time.time():
                days_ago = round((time.time() - exp) / 86400, 1)
                return False, f"令牌已过期（过期 {days_ago} 天）"
        except Exception:
            pass
    try:
        from curl_cffi import requests as creq  # type: ignore

        resp = creq.get(
            "https://chatgpt.com/backend-api/me",
            headers={"Authorization": f"Bearer {atok}"},
            impersonate="chrome131",
            timeout=10,
        )
        if resp.status_code == 200:
            email = ""
            try:
                email = str((resp.json() or {}).get("email") or "").strip()
            except Exception:
                pass
            if email:
                return True, "有效 (200 OK)"
            return False, "会话已失效（服务端按匿名处理）"
        if resp.status_code in (401, 403):
            code = ""
            try:
                code = str((resp.json().get("error") or {}).get("code") or "")
            except Exception:
                pass
            if resp.status_code == 401:
                return False, f"已失效 ({code or '401'})"
        return True, f"网络拦截/未知 ({resp.status_code})"
    except Exception:
        return True, "未联网校验（离线未过期）"


def check_and_cleanup_dead_accounts() -> None:
    identities = list_accounts()
    if not identities:
        print("\n当前还没有保存过任何账号。")
        return
    print("\n正在逐个检测已保存账号的存活状态...")
    dead: list[str] = []
    for idx, ident in enumerate(identities, 1):
        alive, reason = check_account_alive(load_account(ident))
        mark = "正常" if alive else "失效"
        print(f"  [{idx}] {ident} -> [{mark}] {reason}")
        if not alive:
            dead.append(ident)
    if not dead:
        print("\n全部账号均未检测到失效。")
        return
    ans = input(f"\n共发现 {len(dead)} 个失效死号，是否一键彻底删除这 {len(dead)} 个死号？（输入 y 删除，0 或回车保留返回）：").strip().lower()
    if ans in ("y", "yes"):
        for ident in dead:
            delete_account(ident)
        print(f"已清理全部 {len(dead)} 个失效账号。")
    else:
        print("已保留未删。")


def print_status_overview(api_base: str | None = None) -> None:
    identities = list_accounts()
    bit_map, online = _current_bit_map(api_base=api_base)
    print("\n" + "-" * 58)
    print(f"一、本地已存账号总览（共 {len(identities)} 个）：")
    if not identities:
        print("  （暂无已保存账号）")
    else:
        for idx, name in enumerate(identities, 1):
            print(f"  [{idx}] {name}  {_format_account_tags(name, bit_map)}")

    print("\n二、比特浏览器窗口占用情况" + ("（实时在线）：" if online else "（比特当前未打开，显示上次记录）："))
    if online:
        for win in list_bit_windows(api_base=api_base, auto_launch=False):
            seq = win.get("seq")
            name = str(win.get("name") or f"窗口{seq}").strip()
            rem = str(win.get("remark") or "").strip() or "空闲"
            st = " [运行中]" if int(win.get("status") or 0) == 1 else ""
            print(f"  窗口 #{seq} ({name}) -> {rem}{st}")
    else:
        if not bit_map:
            print("  （暂无比特窗口登录记录；打开比特浏览器后可查看全部 1~10 号窗口实时状态）")
        else:
            for seq, acc in bit_map.items():
                print(f"  窗口 #{seq} -> ChatGPT: {acc}")
    print("-" * 58)


def _pause_back() -> None:
    try:
        input("\n按回车键返回主菜单...")
    except EOFError:
        pass


def _choose_saved_account(prompt_text: str) -> str:
    identities = list_accounts()
    if not identities:
        print("\n当前还没有保存过任何账号。")
        return ""
    bit_map, _ = _current_bit_map()
    while True:
        print("\n已保存的账号列表：")
        for idx, name in enumerate(identities, 1):
            print(f"  [{idx}] {name}  {_format_account_tags(name, bit_map)}")
        print("  [0] 返回上一页")
        choice = input(f"\n{prompt_text}（输入序号/邮箱，0 或直接回车返回上一页）：").strip()
        if not choice or choice == "0":
            return ""
        if choice.isdigit():
            num = int(choice)
            if 1 <= num <= len(identities):
                return identities[num - 1]
            print(f"序号超出范围，请输入 1 ~ {len(identities)}，或输入 0 返回上一页。")
            continue
        for item in identities:
            if item.lower() == choice.lower():
                return item
        print(f"未找到账号 [{choice}]，请重输或输入 0 返回上一页。")


def _choose_bit_window(prompt_text: str, api_base: str | None = None) -> dict | None:
    windows = list_bit_windows(api_base=api_base, auto_launch=True)
    if not windows:
        print("\n比特浏览器中当前没有任何窗口，请先在比特浏览器里新建窗口。")
        return None
    while True:
        print("\n比特浏览器窗口列表：")
        for idx, win in enumerate(windows, 1):
            seq = win.get("seq", idx)
            name = str(win.get("name") or f"窗口{seq}").strip()
            remark = str(win.get("remark") or "").strip() or "空闲"
            state = " [已打开]" if int(win.get("status") or 0) == 1 else ""
            print(f"  [{seq}] 名称: {name} | 当前: {remark}{state}")
        print("  [0] 返回上一页")
        choice = input(f"\n{prompt_text}（输入窗口数字如 1~10，0 或直接回车返回上一页）：").strip()
        if not choice or choice == "0":
            return None
        try:
            return resolve_bit_window(windows, choice)
        except SystemExit as exc:
            print(f"提示：{exc}（输入 0 可返回上一页）")


def interactive_menu(default_session_file: Path) -> None:
    while True:
        accounts = list_accounts()
        legacy_tip = "（含旧版残留可清）" if LEGACY_PROFILE.exists() else ""
        print("\n" + "=" * 60)
        print(f"ChatGPT 纯净登录管理（Chrome + 比特浏览器） | 已存账号：{len(accounts)} 个")
        print("=" * 60)
        print("  [1] 读取 session.json 新号 → 用本地 Chrome 打开")
        print("  [2] 选择已保存账号         → 用本地 Chrome 打开")
        print("  [3] 读取 session.json 新号 → 选比特浏览器窗口(1~10)打开")
        print("  [4] 选择已保存账号         → 选比特浏览器窗口(1~10)打开")
        print("  [5] 查看账号与浏览器占用总览（谁在 Chrome / 谁在比特几号窗）")
        print("  [6] 退出浏览器登录态（账号留着，仅清空某号 Chrome 或某个比特窗口）")
        print("  [7] 删除单个账号（彻底删存档 + 清 Chrome 目录 + 清对应比特窗口）")
        print("  [8] 清空全部历史账号存档与残留目录 " + legacy_tip)
        print("  [9] 检测所有存号是否已过期/失效（支持一键清理失效死号）")
        print("  [10] 生成支付链（Plus / Pro 100 / Pro 200 / Pro 500，点开直达支付页）")
        print("  [11] 管理已绑定银行卡（查看 / 设为默认 / 添加 / 移除旧卡）")
        print("  [0] 关闭本窗口")
        act = input("\n请输入数字选择操作：").strip()

        if act == "0":
            return
        if act == "1":
            try:
                info = read_session(str(default_session_file))
                ident = info["identity"] or "default"
                info, used_saved = _prefer_newer_saved_info(info, default_session_file)
                _clear_foreign_chatgpt_windows()
                alive, why = check_account_alive(info["raw"])
                _log_preopen_check(
                    ident, alive, why,
                    "本机存档" if used_saved else Path(default_session_file).name,
                )
                existing_prof = account_profile_dir(ident)
                if not alive and profile_has_login(existing_prof):
                    open_clean_chrome(existing_prof, url=CHATGPT, sync_identity=ident)
                    print(f"\n该号导入的登录令牌已失效（{why}），但本机该账号已有可用登录态。")
                    print("已直接打开原有窗口，没有用旧会话覆盖它。")
                else:
                    if info["identity"] and not used_saved:
                        save_account(info["raw"], info["identity"])
                    if used_saved:
                        print(
                            "\n检测到 session.json 还是上次粘贴时的令牌（首次打开后已被页面自动轮换）；"
                            "已改用本机存档里的当前有效凭据，避免掉登录。"
                        )
                    if not alive:
                        print(f"\n提醒：该号登录令牌已被服务端判为失效（{why}），打开后可能需要在窗口里重新登录一次。")
                    prof = login_with_chrome(
                        info["session_token"], ident, info.get("device_id", ""), source_file=default_session_file
                    )
                    print(f"\n已拉起纯净 Chrome：{ident}（目录：{prof.name}）")
            except SystemExit as exc:
                print(f"\n提示：{exc}")
            _pause_back()
        elif act == "2":
            ident = _choose_saved_account("选择要用 Chrome 打开的账号")
            if not ident:
                continue
            try:
                raw = load_account(ident)
                info = read_session(raw)
                _clear_foreign_chatgpt_windows()
                alive, why = check_account_alive(raw)
                _log_preopen_check(ident, alive, why, "本机存档")
                existing_prof = account_profile_dir(ident)
                if not alive and profile_has_login(existing_prof):
                    open_clean_chrome(existing_prof, url=CHATGPT, sync_identity=ident)
                    print(f"\n该号存档的登录令牌已失效（{why}），但本机该账号已有可用登录态。")
                    print("已直接打开原有窗口，没有用旧会话覆盖它。")
                else:
                    if not alive:
                        print(f"\n提醒：该号登录令牌已被服务端判为失效（{why}），打开后可能需要在窗口里重新登录一次。")
                    prof = login_with_chrome(info["session_token"], ident, info.get("device_id", ""))
                    print(f"\n已拉起纯净 Chrome：{ident}（目录：{prof.name}）")
            except SystemExit as exc:
                print(f"\n提示：{exc}")
            _pause_back()
        elif act == "3":
            try:
                info = read_session(str(default_session_file))
                ident = info["identity"] or "default"
                info, used_saved = _prefer_newer_saved_info(info, default_session_file)
                _clear_foreign_chatgpt_windows()
                if info["identity"] and not used_saved:
                    save_account(info["raw"], info["identity"])
                if used_saved:
                    print(
                            "\n检测到 session.json 还是上次粘贴时的令牌（首次打开后已被页面自动轮换）；"
                            "已改用本机存档里的当前有效凭据，避免掉登录。"
                        )
                win = _choose_bit_window(f"要把 [{ident}] 登录到第几个比特窗口")
                if not win:
                    continue
                alive, why = check_account_alive(info["raw"])
                _log_preopen_check(
                    ident, alive, why,
                    "本机存档" if used_saved else Path(default_session_file).name,
                )
                if not alive:
                    print(f"\n提醒：该号登录令牌已被服务端判为失效（{why}），打开后可能需要在窗口里重新登录一次。")
                login_with_bitbrowser(
                    info["session_token"], ident, win,
                    device_id=info.get("device_id", ""), source_file=default_session_file,
                )
                print(f"\n已在比特浏览器窗口 [{win.get('seq')}] 打开：{ident}")
            except SystemExit as exc:
                print(f"\n提示：{exc}")
            _pause_back()
        elif act == "4":
            while True:
                ident = _choose_saved_account("选择要用比特浏览器打开的账号")
                if not ident:
                    break
                try:
                    info = read_session(load_account(ident))
                    _clear_foreign_chatgpt_windows()
                    win = _choose_bit_window(f"要把 [{ident}] 登录到第几个比特窗口")
                    if not win:
                        # 在选比特窗口界面按 0 返回上一页 → 回到选账号列表
                        continue
                    alive, why = check_account_alive(info["raw"])
                    _log_preopen_check(ident, alive, why, "本机存档")
                    if not alive:
                        print(f"\n提醒：该号登录令牌已被服务端判为失效（{why}），打开后可能需要在窗口里重新登录一次。")
                    login_with_bitbrowser(info["session_token"], ident, win, device_id=info.get("device_id", ""))
                    print(f"\n已在比特浏览器窗口 [{win.get('seq')}] 打开：{ident}")
                except SystemExit as exc:
                    print(f"\n提示：{exc}")
                _pause_back()
                break
        elif act == "5":
            print_status_overview()
            _pause_back()
        elif act == "6":
            while True:
                print("\n退出浏览器登录态（保留本地存号）：")
                print("  [1] 清空某个账号的本地 Chrome 登录态与缓存")
                print("  [2] 清空某个比特浏览器窗口(1~10)的登录态与缓存")
                print("  [0] 返回上一页")
                sub = input("\n请输入数字选择（0 或回车返回上一页）：").strip()
                if not sub or sub == "0":
                    break
                if sub == "1":
                    ident = _choose_saved_account("选择要退出 Chrome 登录态的账号")
                    if not ident:
                        continue
                    try:
                        if logout_account_profile(ident):
                            print(f"\n已退出 [{ident}] 在本地 Chrome 的登录态与缓存（账号仍在列表中保留）。")
                        else:
                            print(f"\n[{ident}] 当前未在本地 Chrome 登录过。")
                    except SystemExit as exc:
                        print(f"\n提示：{exc}")
                    _pause_back()
                    break
                if sub == "2":
                    try:
                        win = _choose_bit_window("选择要退出并清空登录态的比特窗口")
                        if not win:
                            continue
                        logout_bit_window(win)
                        print(f"\n已退出并清空比特窗口 [{win.get('seq')}] 的登录态与缓存（本地存号不受影响）。")
                    except SystemExit as exc:
                        print(f"\n提示：{exc}")
                    _pause_back()
                    break
                print("请输入 0、1 或 2。")
        elif act == "7":
            ident = _choose_saved_account("选择要彻底删除的账号")
            if not ident:
                continue
            confirm = input(f"确认彻底删除 [{ident}] 吗？（输入 y 确认，0 或回车取消返回）：").strip().lower()
            if confirm not in ("y", "yes"):
                print("已取消删除。")
                continue
            try:
                if delete_account(ident):
                    print(f"\n已彻底删除账号 [{ident}]（已同步清理 Chrome 目录及在线比特对应窗口）。")
                else:
                    print(f"\n未找到账号：{ident}")
            except SystemExit as exc:
                print(f"\n提示：{exc}")
            _pause_back()
        elif act == "8":
            confirm = input("\n确认彻底删除全部已存账号及残留目录吗？（输入 yes 确认，0 或回车返回上一页）：").strip().lower()
            if confirm == "yes":
                try:
                    n = delete_all_accounts()
                    had_legacy = clean_legacy_profile()
                    print(f"\n已清空 {n} 个账号" + ("，并已删除旧版共享 profile 目录。" if had_legacy else "。"))
                except SystemExit as exc:
                    print(f"\n提示：{exc}")
                _pause_back()
            else:
                print("已取消并返回主菜单。")
        elif act == "9":
            check_and_cleanup_dead_accounts()
            _pause_back()
        elif act == "10":
            while True:
                ident = _choose_saved_account("选择要生成支付链的账号")
                if not ident:
                    break
                try:
                    win = _choose_bit_window(f"要在第几个比特窗口生成 [{ident}] 的支付链")
                    if not win:
                        continue
                    print("\n选择档位：")
                    print("  [1] Plus")
                    print("  [2] Pro 100")
                    print("  [3] Pro 200")
                    print("  [4] Pro 500")
                    print("  [5] 全部档位都生成")
                    print("  [0] 返回上一页")
                    pick = input("\n请输入数字选择（0 或回车返回上一页）：").strip()
                    if not pick or pick == "0":
                        break
                    if pick == "5":
                        keys = ["1", "2", "3", "4"]
                    elif pick in CHECKOUT_TIERS:
                        keys = [pick]
                    else:
                        print("请输入 0 ~ 5 之间的数字。")
                        continue
                    result = generate_checkout_links(ident, keys, win)
                    if result.get("error"):
                        print(f"\n提示：{result['error']}")
                    else:
                        print(f"\n当前出口国家：{result.get('loc')}（币种 {result.get('currency')}）")
                        for item in result.get("results", []):
                            if item.get("ok"):
                                print(f"  {item.get('label')}：{item.get('url')}")
                            else:
                                print(f"  {item.get('label')}：生成失败（{item.get('error')}）")
                        print("\n复制上面的链接，直接在浏览器打开即可进入对应支付页。")
                except SystemExit as exc:
                    print(f"\n提示：{exc}")
                _pause_back()
                break
        elif act == "11":
            ident = _choose_saved_account("选择要管理银行卡的账号")
            if not ident:
                continue
            try:
                info = read_session(load_account(ident))
                _payment_credentials_from_raw(info["raw"])
            except SystemExit as exc:
                print(f"\n提示：{exc}")
                _pause_back()
                continue
            while True:
                print(f"\n账号 [{ident}] 银行卡管理，选择操作方式：")
                print("  [1] 本地 Chrome（查看 / 设为默认 / 移除）")
                print("  [2] 比特浏览器窗口(1~10)（查看 / 设为默认 / 移除）")
                print("  [3] 添加新银行卡（可选本地 Chrome 或比特窗口）")
                print("  [0] 返回上一页")
                b = input("\n请输入数字选择（0 或回车返回上一页）：").strip()
                if not b or b == "0":
                    break
                if b == "3":
                    print("\n用哪个窗口完成绑卡？")
                    print("  [1] 本地 Chrome")
                    print("  [2] 比特浏览器窗口(1~10)")
                    print("  [0] 返回上一页")
                    pick = input("\n请输入数字选择（0 或回车返回上一页）：").strip()
                    if not pick or pick == "0":
                        continue
                    if pick == "1":
                        try:
                            ws = _ensure_chrome_ws(ident)
                        except SystemExit as exc:
                            print(f"\n提示：{exc}")
                            continue
                        try:
                            prompt_add_payment_method(ident, ws)
                        except SystemExit as exc:
                            print(f"\n提示：{exc}")
                        continue
                    if pick == "2":
                        win = _choose_bit_window(f"选择 [{ident}] 所在的比特窗口")
                        if not win:
                            continue
                        try:
                            opened = login_with_bitbrowser(
                                info["session_token"], ident, win, device_id=info.get("device_id", "")
                            )
                            http_addr = str(opened.get("http") or "")
                            ws = _page_ws(http_addr)
                            if not ws:
                                print("无法连接比特窗口页面，请确认窗口已正常打开。")
                                continue
                            time.sleep(3)
                            ws = _page_ws(http_addr) or ws
                        except SystemExit as exc:
                            print(f"\n提示：{exc}")
                            continue
                        try:
                            prompt_add_payment_method(ident, ws)
                        except SystemExit as exc:
                            print(f"\n提示：{exc}")
                        continue
                    print("请输入 0、1 或 2。")
                    continue
                if b == "1":
                    try:
                        ws = _ensure_chrome_ws(ident)
                    except SystemExit as exc:
                        print(f"\n提示：{exc}")
                        continue
                    manage_payment_methods(ident, ws)
                    continue
                if b == "2":
                    win = _choose_bit_window(f"选择 [{ident}] 所在的比特窗口")
                    if not win:
                        continue
                    try:
                        opened = login_with_bitbrowser(
                            info["session_token"], ident, win, device_id=info.get("device_id", "")
                        )
                        http_addr = str(opened.get("http") or "")
                        ws = _page_ws(http_addr)
                        if not ws:
                            print("无法连接比特窗口页面，请确认窗口已正常打开。")
                            continue
                        time.sleep(3)
                        ws = _page_ws(http_addr) or ws
                    except SystemExit as exc:
                        print(f"\n提示：{exc}")
                        continue
                    manage_payment_methods(ident, ws)
                    continue
                print("请输入 0、1、2 或 3。")
        else:
            print("请输入 0 ~ 11 之间的数字。")


def main() -> None:
    parser = argparse.ArgumentParser(description="纯原生 Chrome / 比特浏览器 Session 登录与账号管理")
    parser.add_argument("--session", default="", help="直接指定 Session JSON 文件路径或内容登录")
    parser.add_argument("--browser", choices=["chrome", "bit"], default="chrome", help="指定打开的浏览器类型")
    parser.add_argument("--bit-seq", default="", help="比特浏览器窗口序号（如 1~10）")
    parser.add_argument("--bit-list", action="store_true", help="列出比特浏览器所有窗口")
    parser.add_argument("--bit-logout", default="", metavar="SEQ", help="退出并清空指定序号比特窗口的登录态")
    parser.add_argument("--status", action="store_true", help="查看所有账号与双浏览器占用对照总览")
    parser.add_argument("--pick", action="store_true", help="从已保存账号中选择并打开浏览器")
    parser.add_argument("--list", action="store_true", help="列出所有已保存账号")
    parser.add_argument("--logout", default="", metavar="ACCOUNT", help="退出清空指定账号的 Chrome 目录")
    parser.add_argument("--delete", default="", metavar="ACCOUNT", help="彻底删除指定账号存档及双端状态")
    parser.add_argument("--clean-legacy", action="store_true", help="删除旧版混用的 profile 残留目录")
    parser.add_argument("--watch-session", nargs=2, metavar=("TARGET", "IDENTITY"), default=None, help=argparse.SUPPRESS)
    args = parser.parse_args()

    if args.watch_session:
        target_text = str(args.watch_session[0]).strip()
        if not target_text:
            return
        watch_target: object = int(target_text) if target_text.isdigit() else target_text
        _sync_session_loop(watch_target, args.watch_session[1])
        return

    if args.clean_legacy:
        if clean_legacy_profile():
            print("已清理旧版共享 profile 目录。")
        else:
            print("旧版共享 profile 目录不存在，无需清理。")
        return

    if args.status:
        print_status_overview()
        return

    if args.list:
        names = list_accounts()
        if not names:
            print("暂无已保存账号")
        else:
            bit_map, _ = _current_bit_map()
            for name in names:
                print(f"{name}  {_format_account_tags(name, bit_map)}")
        return

    if args.bit_list:
        for win in list_bit_windows(auto_launch=True):
            print(f"[{win.get('seq')}] {win.get('name')} | {win.get('remark') or '空闲'}")
        return

    if args.bit_logout:
        windows = list_bit_windows(auto_launch=True)
        win = resolve_bit_window(windows, args.bit_logout)
        logout_bit_window(win)
        print(f"已退出并清空比特窗口 [{win.get('seq')}]。")
        return

    if args.logout:
        if logout_account_profile(args.logout):
            print(f"已退出并清空 Chrome 目录：{args.logout}")
        else:
            print(f"该账号尚无 Chrome 目录：{args.logout}")
        return

    if args.delete:
        if delete_account(args.delete):
            print(f"已删除账号：{args.delete}")
        else:
            print(f"未找到账号：{args.delete}")
        return

    if args.pick:
        ident = _choose_saved_account("选择要登录的账号")
        if not ident:
            raise SystemExit("未选择账号")
        info = read_session(load_account(ident))
        if args.browser == "bit" or args.bit_seq:
            if args.bit_seq:
                win = resolve_bit_window(list_bit_windows(auto_launch=True), args.bit_seq)
            else:
                win = _choose_bit_window(f"要把 [{ident}] 登录到第几个比特窗口")
                if not win:
                    raise SystemExit("未选择比特窗口")
            login_with_bitbrowser(info["session_token"], ident, win, device_id=info.get("device_id", ""))
            print(f"已在比特浏览器窗口 [{win.get('seq')}] 打开：{ident}")
        else:
            prof = login_with_chrome(info["session_token"], ident, info.get("device_id", ""))
            print(f"已拉起纯净 Chrome：{ident}（目录：{prof.name}）")
        return

    if args.session:
        info = read_session(args.session)
        source_file: Path | None = None
        try:
            candidate = Path(args.session)
            if candidate.is_file():
                source_file = candidate
        except (OSError, ValueError):
            source_file = None
        info, used_saved = _prefer_newer_saved_info(info, source_file)
        ident = info["identity"] or "default"
        if info["identity"] and not used_saved:
            save_account(info["raw"], info["identity"])
            print(f"已保存账号：{info['identity']}（共 {len(list_accounts())} 个）")
        elif used_saved:
            print(
                "\n检测到该 Session 文件还是上次粘贴时的令牌（首次打开后已被页面自动轮换）；"
                "已改用本机存档里的当前有效凭据，避免掉登录。"
            )
        alive, why = check_account_alive(info["raw"])
        _log_preopen_check(
            ident, alive, why,
            "本机存档" if used_saved else (source_file.name if source_file else "Session 参数"),
        )
        if not alive:
            print(f"\n提醒：该号登录令牌已被服务端判为失效（{why}），打开后可能需要在窗口里重新登录一次。")
        if args.browser == "bit" or args.bit_seq:
            if args.bit_seq:
                win = resolve_bit_window(list_bit_windows(auto_launch=True), args.bit_seq)
            else:
                win = _choose_bit_window(f"要把 [{ident}] 登录到第几个比特窗口")
                if not win:
                    raise SystemExit("未选择比特窗口")
            login_with_bitbrowser(
                info["session_token"], ident, win,
                device_id=info.get("device_id", ""), source_file=source_file,
            )
            print(f"已在比特浏览器窗口 [{win.get('seq')}] 打开：{ident}")
        else:
            prof = login_with_chrome(
                info["session_token"], ident, info.get("device_id", ""), source_file=source_file
            )
            print(f"已拉起纯净 Chrome：{ident}（目录：{prof.name}）")
        return

    interactive_menu(HERE / "session.json")


if __name__ == "__main__":
    main()
