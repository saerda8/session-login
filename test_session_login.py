from __future__ import annotations

import json
import os
import sys
import time
import urllib.request
import subprocess
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import session_login


@pytest.fixture(autouse=True)
def _isolate_browser_window_hooks(monkeypatch, tmp_path):
    # 单元测试绝不枚举或关闭本机真实的 Chrome/比特浏览器窗口，也不碰真实 session.json
    monkeypatch.setattr(session_login, "_chrome_root_commandlines", lambda: {})
    monkeypatch.setattr(session_login, "_warn_if_session_expired", lambda *a, **k: False)
    monkeypatch.setattr(session_login, "_account_chrome_running", lambda d: False)
    monkeypatch.setattr(session_login, "_FOREIGN_CLEAR_AT", 0.0)
    monkeypatch.setattr(session_login, "DEFAULT_SESSION_FILE", tmp_path / "no-default-session.json")


def test_read_session_accepts_nested_and_flat(tmp_path):
    nested = {"session": {"sessionToken": "tok_nested", "user": {"email": "a@b.test"}}}
    p = tmp_path / "s.json"
    p.write_text(json.dumps(nested), encoding="utf-8")
    info = session_login.read_session(str(p))
    assert info["session_token"] == "tok_nested"
    assert info["email"] == "a@b.test"


def test_read_session_rejects_missing_token(tmp_path):
    p = tmp_path / "s.json"
    p.write_text(json.dumps({"accessToken": "x"}), encoding="utf-8")
    try:
        session_login.read_session(str(p))
    except SystemExit:
        return
    raise AssertionError("expected SystemExit when sessionToken missing")


def test_read_session_rejects_empty_file(tmp_path):
    p = tmp_path / "session.json"
    p.write_text("", encoding="utf-8")
    try:
        session_login.read_session(str(p))
    except SystemExit:
        return
    raise AssertionError("expected SystemExit for empty session file")


def test_session_cookies_chunk_large_tokens():
    token = "A" * 4372
    cookies = session_login.session_cookies(token)
    assert [c["name"] for c in cookies] == [
        "__Secure-next-auth.session-token.0",
        "__Secure-next-auth.session-token.1",
    ]
    assert "".join(c["value"] for c in cookies) == token
    assert all(len(c["value"]) <= 4096 for c in cookies)
    assert all(isinstance(c["expires"], float) and c["expires"] > time.time() for c in cookies)


def test_session_cookies_single_when_small():
    cookies = session_login.session_cookies("short-token")
    assert len(cookies) == 1
    assert cookies[0]["name"] == "__Secure-next-auth.session-token"


def test_session_identity_prefers_email():
    assert session_login.session_identity(
        {"session": {"account": {"id": "acc-1"}, "user": {"email": "A@b.test"}}}
    ) == "a@b.test"
    assert session_login.session_identity({"session": {"account": {"id": "acc-1"}}}) == "acc-1"


def test_save_load_logout_and_delete_account(tmp_path):
    accounts_dir = tmp_path / "accounts"
    profiles_dir = tmp_path / "profiles"
    raw = '{"session": {"account": {"id": "acc-1"}, "user": {"email": "a@b.test"}}}'
    assert session_login.save_account(raw, "a@b.test", accounts_dir) == "a@b.test"
    assert session_login.load_account("a@b.test", accounts_dir) == raw
    assert session_login.list_accounts(accounts_dir) == ["a@b.test"]

    prof = session_login.account_profile_dir("a@b.test", profiles_dir)
    prof.mkdir(parents=True)
    (prof / "dummy.txt").write_text("x", encoding="utf-8")

    # 退出仅清浏览器目录，保留账号存档
    assert session_login.logout_account_profile("a@b.test", profiles_dir) is True
    assert not prof.exists()
    assert session_login.list_accounts(accounts_dir) == ["a@b.test"]

    # 删除同时移除存档与目录
    prof.mkdir(parents=True)
    assert session_login.delete_account("a@b.test", accounts_dir, profiles_dir) is True
    assert not prof.exists()
    assert session_login.list_accounts(accounts_dir) == []


def test_save_account_overwrites_same_account(tmp_path):
    directory = tmp_path / "accounts"
    session_login.save_account('{"n": 1}', "acc-1", directory)
    session_login.save_account('{"n": 2}', "acc-1", directory)
    assert session_login.load_account("acc-1", directory) == '{"n": 2}'
    assert session_login.list_accounts(directory) == ["acc-1"]


def test_read_session_returns_raw_and_identity(tmp_path):
    raw = json.dumps({"session": {"sessionToken": "tok", "user": {"email": "a@b.test"}, "account": {"id": "acc-9"}}})
    p = tmp_path / "s.json"
    p.write_text(raw, encoding="utf-8")
    info = session_login.read_session(str(p))
    assert info["identity"] == "a@b.test"
    assert info["raw"] == raw


def test_write_cookies_offline_replaces_old_chunks_and_keeps_clearance(tmp_path):
    prof = tmp_path / "prof_a"
    long_tok = "X" * 4200
    session_login.write_cookies_offline(prof, long_tok)

    # 模拟该目录里已有放行 Cookie，然后换短 token 重新写入，验证旧分片删除且放行 Cookie 保留
    exe = session_login.find_chrome_exe()
    port = session_login._free_port()
    proc = subprocess.Popen(
        [exe, f"--user-data-dir={prof}", "--headless=new", "--no-first-run", f"--remote-debugging-port={port}", "about:blank"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        ws = ""
        for _ in range(50):
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/json/version", timeout=0.5) as r:
                    ws = json.loads(r.read().decode("utf-8"))["webSocketDebuggerUrl"]
                    break
            except Exception:
                time.sleep(0.1)
        assert ws
        session_login._cdp_call(
            ws,
            [
                (
                    "Storage.setCookies",
                    {
                        "cookies": [
                            {
                                "name": "cf_clearance",
                                "value": "keep_me_123",
                                "url": "https://chatgpt.com/",
                                "secure": True,
                                "httpOnly": True,
                                "expires": time.time() + 3600,
                            }
                        ]
                    },
                ),
                ("Browser.close", {}),
            ],
        )
        proc.wait(timeout=8)
    finally:
        if proc.poll() is None:
            proc.kill()

    # 第二次写入短 token：旧的 .0 / .1 应被清掉，而 cf_clearance 必须保留
    session_login.write_cookies_offline(prof, "short_new_tok")

    port2 = session_login._free_port()
    proc2 = subprocess.Popen(
        [exe, f"--user-data-dir={prof}", "--headless=new", "--no-first-run", f"--remote-debugging-port={port2}", "about:blank"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        ws2 = ""
        for _ in range(50):
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port2}/json/version", timeout=0.5) as r:
                    ws2 = json.loads(r.read().decode("utf-8"))["webSocketDebuggerUrl"]
                    break
            except Exception:
                time.sleep(0.1)
        assert ws2
        res = session_login._cdp_call(ws2, [("Storage.getCookies", {}), ("Browser.close", {})])
        proc2.wait(timeout=8)
        by_name = {c["name"]: c["value"] for c in res[0].get("cookies", [])}
        assert by_name.get("__Secure-next-auth.session-token") == "short_new_tok"
        assert "__Secure-next-auth.session-token.0" not in by_name
        assert "__Secure-next-auth.session-token.1" not in by_name
        assert by_name.get("cf_clearance") == "keep_me_123"
    finally:
        if proc2.poll() is None:
            proc2.kill()


def test_bitbrowser_window_select_login_switch_and_logout(tmp_path):
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    state_file = tmp_path / "bit_state.json"
    accounts_dir = tmp_path / "accounts"
    profiles_dir = tmp_path / "profiles"

    state = {
        "windows": [
            {
                "id": f"bit_id_{i:026d}",
                "seq": i,
                "name": f"窗口{i}",
                "remark": "",
                "status": 0,
                "cookie": "",
            }
            for i in range(1, 11)
        ],
        "calls": [],
    }
    # 预设 3 号窗口之前已登 a@b.test 且留有 cf_clearance
    state["windows"][2]["remark"] = "ChatGPT: a@b.test"
    state["windows"][2]["cookie"] = json.dumps(
        [
            {"name": "cf_clearance", "value": "cf_ok_3", "domain": "chatgpt.com", "path": "/"},
            {"name": "__Secure-next-auth.session-token.0", "value": "old0", "domain": "chatgpt.com", "path": "/"},
        ]
    )

    class MockBitHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def do_POST(self):
            ln = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(ln).decode("utf-8")) if ln else {}
            state["calls"].append((self.path, body))
            if self.path == "/browser/list":
                # 真实比特 /browser/list 分页查询省略大字段 cookie，仅返回摘要字段
                slim = [{k: v for k, v in w.items() if k != "cookie"} for w in state["windows"]]
                resp = {"success": True, "data": {"list": slim}}
            elif self.path == "/browser/detail":
                bid = body["id"]
                found = next((w for w in state["windows"] if w["id"] == bid), {})
                resp = {"success": True, "data": found}
            elif self.path == "/browser/update/partial":
                bid = body["ids"][0]
                for w in state["windows"]:
                    if w["id"] == bid:
                        if "cookie" in body:
                            w["cookie"] = body["cookie"]
                        if "remark" in body:
                            w["remark"] = body["remark"]
                        if "url" in body:
                            w["url"] = body["url"]
                resp = {"success": True, "data": {}}
            elif self.path == "/browser/cookies/clear":
                bid = body["browserId"]
                for w in state["windows"]:
                    if w["id"] == bid:
                        w["cookie"] = ""
                resp = {"success": True, "data": {}}
            elif self.path == "/browser/cookies/set":
                bid = body["browserId"]
                for w in state["windows"]:
                    if w["id"] == bid:
                        w["cookie"] = json.dumps(body["cookies"])
                resp = {"success": True, "data": {}}
            elif self.path in ("/browser/open", "/browser/close", "/cache/clear/exceptExtensions"):
                resp = {"success": True, "data": {"id": body.get("id")}}
            else:
                resp = {"success": False, "msg": f"unknown {self.path}"}
            raw = json.dumps(resp).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    srv = HTTPServer(("127.0.0.1", 0), MockBitHandler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    api = f"http://127.0.0.1:{srv.server_port}"
    try:
        wins = session_login.list_bit_windows(api_base=api, auto_launch=False, state_file=state_file)
        assert len(wins) == 10
        w3 = session_login.resolve_bit_window(wins, "3")
        assert w3["seq"] == 3
        assert "cookie" not in w3  # 列表项不含 cookie

        # 1) 登录 3 号窗口：验证写入长分片与设置默认官网地址
        session_login.login_with_bitbrowser("B" * 4100, "a@b.test", w3, api_base=api, state_file=state_file)
        saved_ck = json.loads(state["windows"][2]["cookie"])
        names = {c["name"]: c["value"] for c in saved_ck}
        assert "__Secure-next-auth.session-token.0" in names
        assert "__Secure-next-auth.session-token.1" in names
        assert state["windows"][2].get("url") == "https://chatgpt.com/"

        # 双端状态标签校验
        session_login.save_account('{"x":1}', "a@b.test", accounts_dir)
        session_login.account_profile_dir("a@b.test", profiles_dir).mkdir(parents=True)
        bit_map, online = session_login._current_bit_map(api_base=api, state_file=state_file)
        assert online is True
        tag = session_login._format_account_tags("a@b.test", bit_map, profiles_root=profiles_dir)
        assert tag == "[Chrome: 已登录 | 比特: 窗口 #3]"

        # 2) 换不同账号 new@b.test 登录 3 号窗口：应自动先调 /browser/cookies/clear
        w3_latest = session_login.resolve_bit_window(
            session_login.list_bit_windows(api_base=api, auto_launch=False, state_file=state_file), 3
        )
        session_login.login_with_bitbrowser("short_tok", "new@b.test", w3_latest, api_base=api, state_file=state_file)
        paths_called = [p for p, _ in state["calls"]]
        assert "/browser/cookies/clear" in paths_called
        assert state["windows"][2]["remark"] == "ChatGPT: new@b.test"

        # 3) 删号联动：删除 new@b.test 时，3 号比特窗口的登录态和备注应同步清空
        session_login.save_account('{"x":2}', "new@b.test", accounts_dir)
        assert session_login.delete_account(
            "new@b.test",
            directory=accounts_dir,
            profiles_root=profiles_dir,
            api_base=api,
            state_file=state_file,
        ) is True
        assert state["windows"][2]["cookie"] == ""
        assert state["windows"][2]["remark"] == ""
    finally:
        srv.shutdown()


def test_session_cookies_domain_form_has_no_url():
    cookies = session_login.session_cookies("short-token", domain=".chatgpt.com")
    assert cookies[0]["domain"] == ".chatgpt.com"
    assert cookies[0]["path"] == "/"
    assert "url" not in cookies[0]


def test_bitbrowser_cookies_align_device_and_domain():
    cookies = session_login.bitbrowser_cookies("tok", device_id="did-from-session")
    names = {c["name"] for c in cookies}
    assert "__Secure-next-auth.session-token" in names
    assert "oai-did" in names
    assert all(c["domain"] == ".chatgpt.com" and c["hostOnly"] is False for c in cookies)
    did = next(c for c in cookies if c["name"] == "oai-did")
    assert did["value"] == "did-from-session"


def test_resolve_device_identity_prefers_session_device_id(tmp_path):
    state = tmp_path / "devices.json"
    first = session_login.resolve_device_identity("a@b.test", "browser-did", "session-did", state)
    assert first["did"] == "session-did"
    again = session_login.resolve_device_identity("a@b.test", "browser-did", "session-did", state)
    assert again == first
    stored = json.loads(state.read_text(encoding="utf-8"))
    assert stored["a@b.test"]["did"] == "session-did"


def test_resolve_device_identity_keeps_stored_when_no_session_id(tmp_path):
    state = tmp_path / "devices.json"
    first = session_login.resolve_device_identity("a@b.test", "browser-did", "", state)
    assert first["did"] == "browser-did"
    again = session_login.resolve_device_identity("a@b.test", "other-did", "", state)
    assert again["did"] == "browser-did"


def test_merge_live_session_writes_new_tokens(tmp_path, monkeypatch):
    accounts = tmp_path / "accounts"
    accounts.mkdir()
    path = accounts / "a@b.test.json"
    path.write_text(
        json.dumps({"session": {"sessionToken": "old-st", "accessToken": "old-at"}}),
        encoding="utf-8",
    )
    monkeypatch.setattr(
        session_login, "load_account", lambda ident, directory=accounts: path.read_text(encoding="utf-8-sig")
    )
    monkeypatch.setattr(
        session_login,
        "save_account",
        lambda raw, ident, directory=accounts: str(path.write_text(raw, encoding="utf-8")),
    )
    session_login._merge_live_session(
        {"accessToken": "new-at", "user": {"email": "a@b.test"}, "_sessionToken": "new-st"}, "a@b.test"
    )
    saved = json.loads(path.read_text(encoding="utf-8"))
    nested = saved["session"]
    assert nested["sessionToken"] == "new-st"
    assert nested["accessToken"] == "new-at"
    assert nested["user"]["email"] == "a@b.test"


def test_token_chunks_prefers_domain_cookie_and_rebuilds_in_order(monkeypatch):
    head = "h" * 30
    tail = "t" * 30

    def fake_cdp(ws, commands):
        return [
            {
                "cookies": [
                    {"name": "__Secure-next-auth.session-token.1", "value": "x" * 30, "domain": "chatgpt.com"},
                    {"name": "__Secure-next-auth.session-token.1", "value": tail, "domain": ".chatgpt.com"},
                    {"name": "__Secure-next-auth.session-token.0", "value": head, "domain": ".chatgpt.com"},
                ]
            }
        ]

    monkeypatch.setattr(session_login, "_cdp_call", fake_cdp)
    chunks = session_login._token_chunks_from("ws://x")
    assert chunks["__Secure-next-auth.session-token.1"] == tail
    assert session_login._token_from_chunks(chunks) == head + tail


def test_token_from_chunks_rejects_incomplete_chunks():
    incomplete = {"__Secure-next-auth.session-token.1": "t" * 50}
    assert session_login._token_from_chunks(incomplete) == ""
    whole = {"__Secure-next-auth.session-token": "w" * 50}
    assert session_login._token_from_chunks(whole) == "w" * 50


def test_watch_target_accepts_port_or_http_addr():
    assert session_login._watch_base(61986) == "http://127.0.0.1:61986"
    assert session_login._watch_base("61986") == "http://127.0.0.1:61986"
    assert session_login._watch_base("http://127.0.0.1:7777/") == "http://127.0.0.1:7777"


def test_start_session_sync_keeps_chrome_and_bit_watchers_apart(tmp_path, monkeypatch):
    monkeypatch.setattr(session_login, "account_profile_dir", lambda ident: tmp_path)
    monkeypatch.setattr(session_login, "_log_sync", lambda ident, msg: None)
    pids = iter([111, 222, 333])
    spawned = []

    class FakeProc:
        def __init__(self):
            self.pid = next(pids)

    def fake_popen(cmd, **kwargs):
        spawned.append(cmd)
        return FakeProc()

    killed = []
    monkeypatch.setattr(session_login.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(
        session_login.subprocess, "run", lambda cmd, **kw: killed.append(cmd) or None
    )
    session_login.start_session_sync(60625, "a@b.test")
    session_login.start_session_sync("http://127.0.0.1:7777", "a@b.test", key="bit:abc")
    saved = session_login._load_watch_pids(tmp_path)
    assert saved == {"chrome:60625": 111, "bit:abc": 222}
    session_login.start_session_sync(60625, "a@b.test")
    assert any("111" in cmd for cmd in killed)
    assert session_login._load_watch_pids(tmp_path) == {"bit:abc": 222, "chrome:60625": 333}
    assert len(spawned) == 3


def test_sync_loop_never_calls_live_session_and_merges_local_token(monkeypatch):
    calls = {"alive": 0, "merged": []}

    def fake_alive(port):
        calls["alive"] += 1
        return calls["alive"] == 1

    def fake_targets(port):
        return [{"type": "page", "url": "https://chatgpt.com/", "webSocketDebuggerUrl": "ws://x/1"}]

    def fake_chunks(ws):
        return {
            "__Secure-next-auth.session-token.0": "a" * 30,
            "__Secure-next-auth.session-token.1": "b" * 30,
        }

    def boom(port):
        raise AssertionError("守护不应再调用 /api/auth/session 触发换签")

    monkeypatch.setattr(session_login, "_port_alive", fake_alive)
    monkeypatch.setattr(session_login, "_list_page_targets", fake_targets)
    monkeypatch.setattr(session_login, "_token_chunks_from", fake_chunks)
    monkeypatch.setattr(session_login, "_install_logout_guard", lambda ws: True)
    monkeypatch.setattr(session_login, "_read_live_session", boom)
    monkeypatch.setattr(
        session_login,
        "_merge_cookie_token",
        lambda ident, tok: calls["merged"].append(tok) or True,
    )
    monkeypatch.setattr(session_login.time, "sleep", lambda _s: None)
    session_login._sync_session_loop(1234, "a@b.test")
    assert calls["merged"] == ["a" * 30 + "b" * 30]


def test_sync_loop_intercepts_logout_navigation_and_returns_home(monkeypatch):
    calls = {"alive": 0, "navigate": None}

    def fake_alive(port):
        calls["alive"] += 1
        return calls["alive"] == 1

    def fake_targets(port):
        return [
            {
                "type": "page",
                "url": "https://chatgpt.com/auth/logout?logout_navigation=abc",
                "webSocketDebuggerUrl": "ws://x/1",
            }
        ]

    def fake_repair(ws, token, device_id="", navigate=""):
        calls["navigate"] = navigate
        return True

    monkeypatch.setattr(session_login, "_port_alive", fake_alive)
    monkeypatch.setattr(session_login, "_list_page_targets", fake_targets)
    monkeypatch.setattr(session_login, "_account_session_token", lambda ident: "saved-token")
    monkeypatch.setattr(session_login, "_account_device_id", lambda ident: "did")
    monkeypatch.setattr(session_login, "_repair_runtime_cookies", fake_repair)
    monkeypatch.setattr(session_login, "_log_sync", lambda ident, msg: None)
    monkeypatch.setattr(session_login.time, "sleep", lambda _s: None)
    session_login._sync_session_loop(1234, "a@b.test")
    assert calls["navigate"] == session_login.CHATGPT


def test_sync_loop_payment_page_syncs_local_token_read_only(monkeypatch):
    calls = {"alive": 0, "merged": [], "guard": [], "repair": 0, "recover": 0, "chunk_ws": []}

    def fake_alive(port):
        calls["alive"] += 1
        return calls["alive"] == 1

    def fake_chunks(ws):
        calls["chunk_ws"].append(ws)
        return {
            "__Secure-next-auth.session-token.0": "p" * 30,
            "__Secure-next-auth.session-token.1": "q" * 30,
        }

    def no_session_api(*args, **kwargs):
        raise AssertionError("付款页守护不应调用会话接口")

    monkeypatch.setattr(session_login, "_port_alive", fake_alive)
    monkeypatch.setattr(
        session_login,
        "_list_page_targets",
        lambda port: [
            {
                "type": "page",
                "url": "https://chatgpt.com/checkout/openai_llc/cs_test_1",
                "webSocketDebuggerUrl": "ws://pay/1",
            }
        ],
    )
    monkeypatch.setattr(session_login, "_token_chunks_from", fake_chunks)
    monkeypatch.setattr(
        session_login, "_merge_cookie_token",
        lambda ident, tok: calls["merged"].append(tok) or True,
    )
    monkeypatch.setattr(
        session_login, "_install_logout_guard",
        lambda ws: calls["guard"].append(ws) or True,
    )
    monkeypatch.setattr(
        session_login, "_repair_runtime_cookies",
        lambda *a, **k: calls.__setitem__("repair", calls["repair"] + 1) or True,
    )
    monkeypatch.setattr(
        session_login, "_recover_session",
        lambda ws: calls.__setitem__("recover", calls["recover"] + 1) or True,
    )
    monkeypatch.setattr(session_login, "_read_live_session", no_session_api)
    monkeypatch.setattr(session_login, "_log_sync", lambda ident, msg: None)
    monkeypatch.setattr(session_login.time, "sleep", lambda _s: None)
    session_login._sync_session_loop(1234, "a@b.test")
    assert calls["chunk_ws"] and set(calls["chunk_ws"]) == {"ws://pay/1"}
    assert calls["merged"] == ["p" * 30 + "q" * 30]
    assert calls["guard"] == []
    assert calls["repair"] == 0
    assert calls["recover"] == 0


def test_sync_loop_skips_logout_guard_on_payment_page(monkeypatch):
    calls = {"alive": 0, "guard": [], "merged": []}

    def fake_alive(port):
        calls["alive"] += 1
        return calls["alive"] == 1

    def fake_targets(port):
        return [
            {
                "type": "page",
                "url": "https://chatgpt.com/checkout/openai_llc/cs_1",
                "webSocketDebuggerUrl": "ws://pay/1",
            },
            {"type": "page", "url": "https://chatgpt.com/", "webSocketDebuggerUrl": "ws://home/1"},
        ]

    def fake_chunks(ws):
        return {
            "__Secure-next-auth.session-token.0": "r" * 30,
            "__Secure-next-auth.session-token.1": "s" * 30,
        }

    monkeypatch.setattr(session_login, "_port_alive", fake_alive)
    monkeypatch.setattr(session_login, "_list_page_targets", fake_targets)
    monkeypatch.setattr(session_login, "_token_chunks_from", fake_chunks)
    monkeypatch.setattr(
        session_login, "_merge_cookie_token",
        lambda ident, tok: calls["merged"].append(tok) or True,
    )
    monkeypatch.setattr(
        session_login, "_install_logout_guard",
        lambda ws: calls["guard"].append(ws) or True,
    )
    monkeypatch.setattr(session_login, "_log_sync", lambda ident, msg: None)
    monkeypatch.setattr(session_login.time, "sleep", lambda _s: None)
    session_login._sync_session_loop(1234, "a@b.test")
    assert calls["guard"] == ["ws://home/1"]
    assert calls["merged"] == ["r" * 30 + "s" * 30]


def test_sync_loop_does_not_pull_auth_page_during_payment(monkeypatch):
    calls = {"alive": 0, "repair": 0}

    def fake_alive(port):
        calls["alive"] += 1
        return calls["alive"] == 1

    def fake_targets(port):
        return [
            {
                "type": "page",
                "url": "https://chatgpt.com/checkout/openai_llc/cs_1",
                "webSocketDebuggerUrl": "ws://pay/1",
            },
            {
                "type": "page",
                "url": "https://auth.openai.com/consent",
                "webSocketDebuggerUrl": "ws://auth/1",
            },
        ]

    monkeypatch.setattr(session_login, "_port_alive", fake_alive)
    monkeypatch.setattr(session_login, "_list_page_targets", fake_targets)
    monkeypatch.setattr(
        session_login, "_token_chunks_from",
        lambda ws: {"__Secure-next-auth.session-token.0": "x" * 40},
    )
    monkeypatch.setattr(session_login, "_merge_cookie_token", lambda ident, tok: True)
    monkeypatch.setattr(session_login, "_install_logout_guard", lambda ws: True)
    monkeypatch.setattr(
        session_login, "_repair_runtime_cookies",
        lambda *a, **k: calls.__setitem__("repair", calls["repair"] + 1) or True,
    )
    monkeypatch.setattr(session_login, "_log_sync", lambda ident, msg: None)
    monkeypatch.setattr(session_login.time, "sleep", lambda _s: None)
    session_login._sync_session_loop(1234, "a@b.test")
    assert calls["repair"] == 0


def test_payment_credentials_from_raw_supports_flat_and_nested():
    flat = json.dumps({"accessToken": "tok", "account": {"id": "acc-1"}})
    assert session_login._payment_credentials_from_raw(flat) == ("tok", "acc-1")
    nested = json.dumps({"session": {"accessToken": "tok2", "account": {"id": "acc-2"}}})
    assert session_login._payment_credentials_from_raw(nested) == ("tok2", "acc-2")


def test_payment_credentials_from_raw_rejects_missing_fields():
    try:
        session_login._payment_credentials_from_raw(json.dumps({"accessToken": "tok"}))
    except SystemExit:
        return
    raise AssertionError("expected SystemExit when account id missing")


def test_payment_method_delete_block_reason_matches_official_guards():
    listing = {
        "default_payment_method_id": "pm_default",
        "default_payment_methods": {"subscription": "pm_default", "credit_purchase": "pm_credit"},
        "auto_reload": {"resolved": True, "payment_method_id": "pm_auto"},
    }
    pm = lambda i: {"id": i}
    assert session_login._payment_method_delete_block_reason(pm("pm_default"), listing) == "当前默认扣款卡"
    assert session_login._payment_method_delete_block_reason(pm("pm_credit"), listing) == "当前订阅/额度扣款在用"
    assert session_login._payment_method_delete_block_reason(pm("pm_auto"), listing) == "自动充值在用"
    assert session_login._payment_method_delete_block_reason(pm("pm_old"), listing) == ""
    unresolved = {**listing, "auto_reload": {"resolved": False}}
    assert "自动充值" in session_login._payment_method_delete_block_reason(pm("pm_old"), unresolved)


def test_payment_action_js_uses_official_delete_endpoint_and_page_local_session():
    js = session_login._build_payment_method_action_js("acc-1", "delete", "pm-old")
    assert "/backend-api/payments/payment_method/' + encodeURIComponent(args.paymentId)" in js
    assert "method" in js and "DELETE" in js
    assert "x-openai-target-path" in js and "x-openai-target-route" in js
    assert "/api/auth/session" in js
    assert "Bearer ' + token" in js
    assert "tok-" not in js
    assert "https://" not in js

    default_js = session_login._build_payment_method_action_js("acc-1", "default", "pm-new")
    assert "/backend-api/payments/payment_method/default" in default_js
    assert "intended_usage: usage" in default_js
    assert "send('subscription')" in default_js
    assert "send('credit_purchase')" in default_js
    assert default_js.index("send('subscription')") < default_js.index("send('credit_purchase')")
    assert "tok-" not in default_js


def test_payment_methods_list_js_reads_auto_top_up_and_gets_page_token():
    js = session_login._build_payment_methods_list_js("acc-1")
    assert "/backend-api/payments/payment_methods?account_id=" in js or "/backend-api/payments/payment_methods" in js
    assert "/backend-api/subscriptions/auto_top_up/settings" in js
    assert "default_payment_methods" in js
    assert "/api/auth/session" in js
    assert "Bearer ' + token" in js
    assert "last4" in js and "card" in js


def test_payment_action_uses_saved_account_id_without_exposing_token(monkeypatch):
    captured = {}

    def fake_js_value(ws, expression, await_promise=False):
        captured.update(ws=ws, expression=expression, await_promise=await_promise)
        return {"ok": True, "status": 200, "success": True}

    monkeypatch.setattr(session_login, "_js_value", fake_js_value)
    monkeypatch.setattr(
        session_login, "load_account",
        lambda ident: json.dumps({"accessToken": "tok-x", "account": {"id": "acc-9"}}),
    )
    res = session_login._apply_payment_method_action("ws://local/1", "a@b.test", "delete", "pm-1")
    assert res["ok"] is True
    assert captured["await_promise"] is True
    assert "acc-9" in captured["expression"]
    assert "tok-x" not in captured["expression"]
    assert "/api/auth/session" in captured["expression"]


def test_menu_has_payment_method_entry_with_back_option():
    source = (Path(__file__).resolve().parent / "session_login.py").read_text(encoding="utf-8")
    assert '[11] 管理已绑定银行卡' in source
    assert '[3] 添加新银行卡' in source
    assert "返回上一页" in source
    assert "请输入 0 ~ 11 之间的数字" in source


def test_normalize_card_input_accepts_valid_card():
    card = session_login._normalize_card_input("4242 4242 4242 4242", "12/30", "123")
    assert card == {
        "number": "4242424242424242",
        "exp_month": "12",
        "exp_year": "2030",
        "cvc": "123",
    }


def test_normalize_card_input_rejects_bad_number_and_expiry():
    for args in (("4242424242424241", "12/30", "123"), ("4242424242424242", "13/30", "123"), ("4242424242424242", "12/20", "123")):
        try:
            session_login._normalize_card_input(*args)
        except SystemExit:
            continue
        raise AssertionError(f"expected SystemExit for {args}")


def test_add_card_never_inlines_raw_card_in_requests():
    source = (Path(__file__).resolve().parent / "session_login.py").read_text(encoding="utf-8")
    assert "payment_method_data[card]" not in source
    assert "set_as_default_payment_method" not in source
    assert "confirmCardSetup" in source
    assert "hidePostalCode" in source


def test_confirm_card_js_reuses_page_token_before_refetch():
    js = session_login._build_confirm_card_js(
        {
            "name": "Alan",
            "line1": "1 Main St",
            "city": "Dover",
            "state": "DE",
            "postal_code": "19901",
            "country": "US",
        }
    )
    assert "box.token" in js
    assert js.index("box.token") < js.index("/api/auth/session")
    assert "billing_details" in js
    assert "postal_code" in js


def test_add_card_syncs_cookie_token_after_operation():
    source = (Path(__file__).resolve().parent / "session_login.py").read_text(encoding="utf-8")
    start = source.index("def _add_payment_method_in_page(")
    end = source.index("def _print_payment_methods(")
    body = source[start:end]
    assert "_sync_payment_cookie_token(ws_url, identity)" in body
    assert "finally:" in body


def test_decline_codes_map_to_chinese_hint():
    assert "发卡行" in session_login._explain_stripe_error("card_declined", "generic_decline")
    assert "卡号" in session_login._explain_stripe_error("incorrect_number", "")
    assert session_login._explain_stripe_error("", "") == ""


def test_add_card_prompt_asks_for_billing_address():
    source = (Path(__file__).resolve().parent / "session_login.py").read_text(encoding="utf-8")
    assert "账单地址街道" in source
    assert "账单城市" in source
    assert "decline_code" in source

def _feed(monkeypatch, answers):
    seq = iter(answers)

    def fake_input(prompt=""):
        try:
            return next(seq)
        except StopIteration:
            raise AssertionError("输入次数超出预期")

    monkeypatch.setattr("builtins.input", fake_input)


def test_ask_retries_after_empty_and_ctrl_c(monkeypatch, capsys):
    calls = {"n": 0}

    def fake_input(prompt=""):
        calls["n"] += 1
        if calls["n"] == 1:
            return ""
        if calls["n"] == 2:
            raise KeyboardInterrupt
        return "ok"

    monkeypatch.setattr("builtins.input", fake_input)
    assert session_login._ask("x") == "ok"
    out = capsys.readouterr().out
    assert "不能为空" in out
    assert "已中断当前输入" in out


def test_ask_card_number_reprompts_on_bad_number(monkeypatch):
    _feed(monkeypatch, ["4242424242424241", "4242 4242 4242 4242"])
    assert session_login._ask_card_number() == "4242424242424242"


def test_ask_expiry_reprompts_until_valid(monkeypatch):
    _feed(monkeypatch, ["13/30", "02/2030"])
    assert session_login._ask_expiry() == ("02", "2030")


def test_ask_choice_rejects_unknown_then_accepts(monkeypatch):
    _feed(monkeypatch, ["yes", "2"])
    assert session_login._ask_choice("p", ("1", "2", "3", "0")) == "2"


def test_ask_q_exits_current_add(monkeypatch):
    _feed(monkeypatch, ["q"])
    try:
        session_login._ask("x")
    except SystemExit as exc:
        assert "退出" in str(exc)
    else:
        raise AssertionError("expected SystemExit")


def test_prompt_add_card_accepts_single_choice_and_adds(monkeypatch):
    captured = {}

    def fake_add(ws, identity, card, billing, set_default):
        captured.update(ws=ws, identity=identity, card=card, billing=billing, set_default=set_default)
        return {"ok": True, "payment_method_id": "pm_1", "finalized": True}

    monkeypatch.setattr(session_login, "_add_payment_method_in_page", fake_add)
    monkeypatch.setattr(
        session_login, "_read_payment_methods",
        lambda ws, ident: {
            "payment_methods": [
                {"id": "pm_1", "canonical_id": "pm_1", "last4": "4242", "brand": "visa"}
            ]
        },
    )
    monkeypatch.setattr(session_login.getpass, "getpass", lambda prompt="": "321")
    _feed(monkeypatch, [
        "4242 4242 4242 4242", "02/30",
        "Alan", "123 Main St", "Dover", "DE", "19901", "US",
        "1",
    ])
    session_login.prompt_add_payment_method("a@b.test", "ws://local/1")
    assert captured["ws"] == "ws://local/1"
    assert captured["set_default"] is False
    assert captured["card"]["number"] == "4242424242424242"
    assert captured["billing"]["line1"] == "123 Main St"
    assert captured["billing"]["state"] == "DE"


def test_add_card_js_mounts_elements_and_fills_fields():
    setup_js = session_login._build_card_setup_js("acc-1", {"KslHRdbaPg": "pk_live_x"})
    assert "stripe.elements()" in setup_js
    assert "hidePostalCode: true" in setup_js
    assert "/backend-api/payments/payment_method'" in setup_js
    assert "__oai_card_host" in setup_js

    fill_js = session_login._fill_card_element_js(
        {"number": "4242424242424242", "exp_month": "02", "exp_year": "2030", "cvc": "321"}
    )
    assert "cardnumber" in fill_js
    assert "exp-date" in fill_js
    assert "cvc" in fill_js
    assert "4242 4242 4242 4242" in fill_js
    assert "02 / 30" in fill_js

    confirm_js = session_login._build_confirm_card_js(
        {
            "name": "Alan",
            "line1": "1 Main St",
            "city": "Dover",
            "state": "DE",
            "postal_code": "19901",
            "country": "US",
        }
    )
    assert "confirmCardSetup" in confirm_js
    assert "finalize" in confirm_js
    assert "decline_code" in confirm_js
    assert "billing_details" in confirm_js
    assert "postal_code" in confirm_js


def test_add_card_prompt_requires_full_address_and_uses_page_flow():
    source = (Path(__file__).resolve().parent / "session_login.py").read_text(encoding="utf-8")
    assert "可留空" not in source
    assert "所有字段都要填" in source
    assert "_add_payment_method_in_page" in source

def test_add_card_menu_offers_chrome_and_bit_window():
    source = (Path(__file__).resolve().parent / "session_login.py").read_text(encoding="utf-8")
    assert "用哪个窗口完成绑卡" in source
    assert "比特浏览器窗口(1~10)" in source
    assert "prompt_add_payment_method(ident, ws)" in source

def _fake_jwt(exp_offset=3600):
    import base64 as _b64, json as _json, time as _time
    body = _b64.urlsafe_b64encode(_json.dumps({"exp": int(_time.time()) + exp_offset}).encode()).decode().rstrip("=")
    return "h." + body + ".s"


def test_page_token_is_cached_within_one_run(monkeypatch):
    calls = {"js": 0}
    token = _fake_jwt(3600)

    def fake_js(ws, expr, await_promise=False):
        calls["js"] += 1
        return {"token": token, "accountId": "acc-1"}

    monkeypatch.setattr(session_login, "_js_value", fake_js)
    session_login._PAGE_TOKEN_CACHE.clear()
    first = session_login._page_token("ws://cached/1", "", "acc-1")
    second = session_login._page_token("ws://cached/1", "", "acc-1")
    assert first == second == (token, "acc-1")
    assert calls["js"] == 1
    session_login._PAGE_TOKEN_CACHE.clear()


def test_page_token_refreshes_when_expired(monkeypatch):
    calls = {"js": 0}
    token = _fake_jwt(-10)

    def fake_js(ws, expr, await_promise=False):
        calls["js"] += 1
        return {"token": token, "accountId": "acc-1"}

    monkeypatch.setattr(session_login, "_js_value", fake_js)
    session_login._PAGE_TOKEN_CACHE.clear()
    session_login._page_token("ws://expired/1", "", "acc-1")
    session_login._page_token("ws://expired/1", "", "acc-1")
    assert calls["js"] == 2
    session_login._PAGE_TOKEN_CACHE.clear()


def test_card_management_js_reuses_passed_token_before_fetching_session():
    list_js = session_login._build_payment_methods_list_js("acc-1", "tok-1")
    action_js = session_login._build_payment_method_action_js("acc-1", "delete", "pm_1", "tok-1")
    setup_js = session_login._build_card_setup_js("acc-1", {"KslHRdbaPg": "pk"}, "tok-1")
    for js in (list_js, action_js, setup_js):
        assert "tok-1" in js
        assert js.index("args.token") < js.index("/api/auth/session")


def test_apply_payment_action_syncs_cookie_token(monkeypatch):
    synced = []
    monkeypatch.setattr(session_login, "load_account", lambda ident: {"raw": {}})
    monkeypatch.setattr(session_login, "_payment_credentials_from_raw", lambda raw: ("", "acc-1"))
    monkeypatch.setattr(session_login, "_page_token", lambda ws, ident="", acc="": ("tok", "acc-1"))
    monkeypatch.setattr(session_login, "_js_value", lambda ws, js, await_promise=False: {"ok": True, "status": 200})
    monkeypatch.setattr(session_login, "_sync_payment_cookie_token", lambda ws, ident: synced.append(ident))
    result = session_login._apply_payment_method_action("ws://local/1", "a@b.test", "delete", "pm_1")
    assert result["ok"] is True
    assert synced == ["a@b.test"]


def test_sync_default_usages_detects_mismatch():
    listing = {
        "default_payment_method_id": "pm-b",
        "default_payment_methods": {"subscription": "pm-b", "credit_purchase": "pm-a"},
    }
    assert session_login._unsynced_default_usages(listing) == ["credit_purchase"]
    ok_listing = {
        "default_payment_method_id": "pm-b",
        "default_payment_methods": {"subscription": "pm-b", "credit_purchase": "pm-b"},
    }
    assert session_login._unsynced_default_usages(ok_listing) == []
    assert session_login._unsynced_default_usages({"default_payment_method_id": ""}) == []


def test_sync_default_payment_methods_calls_action_and_verifies(monkeypatch):
    before = {
        "default_payment_method_id": "pm-b",
        "default_payment_methods": {"subscription": "pm-b", "credit_purchase": "pm-a"},
        "payment_methods": [],
    }
    after = {
        "default_payment_method_id": "pm-b",
        "default_payment_methods": {"subscription": "pm-b", "credit_purchase": "pm-b"},
        "payment_methods": [],
    }
    seq = iter([before, after])
    calls = {}
    monkeypatch.setattr(session_login, "_read_payment_methods", lambda ws, ident: next(seq))
    monkeypatch.setattr(
        session_login, "_apply_payment_method_action",
        lambda ws, ident, action, pid: calls.update(action=action, pid=pid) or {"ok": True, "success": True},
    )
    monkeypatch.setattr(session_login, "_sync_payment_cookie_token", lambda ws, ident: None)
    res = session_login.sync_default_payment_methods("ws://local/1", "a@b.test")
    assert res["ok"] is True and res["changed"] is True
    assert calls == {"action": "default", "pid": "pm-b"}
    assert res["pending"] == ["credit_purchase"]
    assert res["remaining"] == []


def test_sync_default_payment_methods_noop_when_synced(monkeypatch):
    listing = {
        "default_payment_method_id": "pm-b",
        "default_payment_methods": {"subscription": "pm-b", "credit_purchase": "pm-b"},
        "payment_methods": [],
    }
    monkeypatch.setattr(session_login, "_read_payment_methods", lambda ws, ident: listing)
    monkeypatch.setattr(
        session_login, "_apply_payment_method_action",
        lambda *a, **k: (_ for _ in ()).throw(AssertionError("已同步时不应调用设置接口")),
    )
    res = session_login.sync_default_payment_methods("ws://local/1", "a@b.test")
    assert res["ok"] is True and res["changed"] is False


def test_sync_default_payment_methods_reports_failure(monkeypatch):
    before = {
        "default_payment_method_id": "pm-b",
        "default_payment_methods": {"subscription": "pm-b", "credit_purchase": "pm-a"},
        "payment_methods": [],
    }
    seq = iter([before, before])
    monkeypatch.setattr(session_login, "_read_payment_methods", lambda ws, ident: next(seq))
    monkeypatch.setattr(
        session_login, "_apply_payment_method_action",
        lambda ws, ident, action, pid: {"ok": True, "success": True},
    )
    monkeypatch.setattr(session_login, "_sync_payment_cookie_token", lambda ws, ident: None)
    res = session_login.sync_default_payment_methods("ws://local/1", "a@b.test")
    assert res["ok"] is False
    assert res["remaining"] == ["credit_purchase"]


def test_bank_card_menu_has_sync_default_entry():
    source = (Path(__file__).resolve().parent / "session_login.py").read_text(encoding="utf-8")
    assert "[4] 同步默认卡" in source
    assert "sync_default_payment_methods(ws_url, identity)" in source
    assert "可以先用 [4] 同步默认卡" in source


def _unsynced_sample():
    return {
        "default_payment_method_id": "pm-b",
        "default_payment_methods": {"subscription": "pm-b", "credit_purchase": "pm-a"},
        "auto_reload": {"resolved": True, "is_enabled": False, "payment_method_id": ""},
        "payment_methods": [
            {"id": "pm-a", "brand": "mastercard", "last4": "1111", "is_default": False},
            {"id": "pm-b", "brand": "visa", "last4": "2222", "is_default": False},
        ],
    }


def test_manage_menu_sync_option_reports_unlocked_card(monkeypatch, capsys):
    before = _unsynced_sample()
    after = {
        "default_payment_method_id": "pm-b",
        "default_payment_methods": {"subscription": "pm-b", "credit_purchase": "pm-b"},
        "auto_reload": {"resolved": True, "is_enabled": False, "payment_method_id": ""},
        "payment_methods": before["payment_methods"],
    }
    monkeypatch.setattr(session_login, "_read_payment_methods", lambda ws, ident: before)
    monkeypatch.setattr(
        session_login, "sync_default_payment_methods",
        lambda ws, ident: {"ok": True, "changed": True, "remaining": [], "detail": "", "before": before, "after": after},
    )
    answers = iter(["4", "0"])
    monkeypatch.setattr("builtins.input", lambda prompt="": next(answers))
    session_login.manage_payment_methods("a@b.test", "ws://local/1")
    out = capsys.readouterr().out
    assert "[4] 同步默认卡" in out
    assert "已同步默认卡" in out
    assert "1111 现在可以移除了" in out


def test_manage_menu_remove_hints_sync_when_defaults_drifted(monkeypatch, capsys):
    listing = _unsynced_sample()
    # 把主默认也指向 pm-a，使唯一的卡成为受保护的默认卡，没有可移除项
    listing["default_payment_method_id"] = "pm-a"
    listing["payment_methods"] = [
        {"id": "pm-a", "brand": "mastercard", "last4": "1111", "is_default": False},
    ]
    listing["default_payment_methods"] = {"subscription": "pm-b", "credit_purchase": "pm-a"}
    monkeypatch.setattr(session_login, "_read_payment_methods", lambda ws, ident: listing)
    answers = iter(["2", "0"])
    monkeypatch.setattr("builtins.input", lambda prompt="": next(answers))
    session_login.manage_payment_methods("a@b.test", "ws://local/1")
    out = capsys.readouterr().out
    assert "没有可移除的卡" in out
    assert "可以先按 [4] 同步默认卡" in out


def test_default_action_js_aborts_credit_purchase_step_when_subscription_fails():
    js = session_login._build_payment_method_action_js("acc-1", "default", "pm-b", "tok-1")
    assert "if (!first.ok || !first.success)" in js
    assert js.index("const first = await send('subscription')") < js.index("const second = await send('credit_purchase')")
    assert js.index("if (!first.ok || !first.success)") < js.index("const second = await send('credit_purchase')")


def test_sync_loop_expired_page_avoids_overwriting_old_cookie(monkeypatch):
    state = {"alive": 0, "repairs": 0, "recover": 0, "expired": 0}

    def fake_alive(port):
        state["alive"] += 1
        return state["alive"] <= 2

    def fake_repair(*args, **kwargs):
        state["repairs"] += 1
        return True

    def fake_recover(ws):
        state["recover"] += 1
        return True

    def fake_expired(ws):
        state["expired"] += 1
        return state["expired"] == 1

    monkeypatch.setattr(session_login, "_port_alive", fake_alive)
    monkeypatch.setattr(
        session_login, "_list_page_targets",
        lambda port: [{"type": "page", "url": "https://chatgpt.com/", "webSocketDebuggerUrl": "ws://127.0.0.1:9/1"}],
    )
    monkeypatch.setattr(session_login, "_first_chatgpt_ws", lambda port: "ws://127.0.0.1:9/1")
    monkeypatch.setattr(
        session_login, "_token_chunks_from",
        lambda ws: {"__Secure-next-auth.session-token.0": "a" * 30, "__Secure-next-auth.session-token.1": "b" * 30},
    )
    monkeypatch.setattr(session_login, "_install_logout_guard", lambda ws: True)
    monkeypatch.setattr(session_login, "_merge_cookie_token", lambda ident, tok: True)
    monkeypatch.setattr(session_login, "_page_has_session_expired", fake_expired)
    monkeypatch.setattr(session_login, "_page_is_login_screen", lambda ws: False)
    monkeypatch.setattr(session_login, "_repair_runtime_cookies", fake_repair)
    monkeypatch.setattr(session_login, "_recover_session", fake_recover)
    monkeypatch.setattr(session_login, "_log_sync", lambda ident, msg: None)
    monkeypatch.setattr(session_login, "_account_session_token", lambda ident: "saved-token")
    monkeypatch.setattr(session_login, "_account_device_id", lambda ident: "did")
    monkeypatch.setattr(session_login.time, "sleep", lambda _s: None)
    session_login._sync_session_loop(1234, "a@b.test")
    assert state["expired"] >= 1
    assert state["recover"] == 1
    assert state["repairs"] == 0


def test_sync_loop_login_page_waits_without_rewrite(monkeypatch):
    state = {"alive": 0, "repairs": 0, "recover": 0, "login_page": 0}

    def fake_alive(port):
        state["alive"] += 1
        return state["alive"] == 1

    def fake_login_page(ws):
        state["login_page"] += 1
        return True

    monkeypatch.setattr(session_login, "_port_alive", fake_alive)
    monkeypatch.setattr(
        session_login, "_list_page_targets",
        lambda port: [{"type": "page", "url": "https://chatgpt.com/auth/login", "webSocketDebuggerUrl": "ws://127.0.0.1:9/1"}],
    )
    monkeypatch.setattr(session_login, "_first_chatgpt_ws", lambda port: "ws://127.0.0.1:9/1")
    monkeypatch.setattr(session_login, "_token_chunks_from", lambda ws: {})
    monkeypatch.setattr(session_login, "_install_logout_guard", lambda ws: True)
    monkeypatch.setattr(session_login, "_page_is_login_screen", fake_login_page)
    monkeypatch.setattr(session_login, "_page_has_session_expired", lambda ws: False)
    monkeypatch.setattr(
        session_login, "_repair_runtime_cookies",
        lambda *a, **k: state.__setitem__("repairs", state["repairs"] + 1) or True,
    )
    monkeypatch.setattr(
        session_login, "_recover_session",
        lambda ws: state.__setitem__("recover", state["recover"] + 1) or True,
    )
    monkeypatch.setattr(session_login, "_log_sync", lambda ident, msg: None)
    monkeypatch.setattr(session_login.time, "sleep", lambda _s: None)
    session_login._sync_session_loop(1234, "a@b.test")
    assert state["login_page"] >= 1
    assert state["repairs"] == 0
    assert state["recover"] == 0


def test_foreign_chatgpt_window_filter_excludes_tool_and_other_windows(monkeypatch):
    tool_cmd = f"chrome.exe --user-data-dir={session_login.HERE}\\profiles\\a@b.test"
    monkeypatch.setattr(
        session_login, "_chrome_root_commandlines",
        lambda: {100: "chrome.exe --restart", 200: tool_cmd, 300: "chrome.exe --other"},
    )
    monkeypatch.setattr(
        session_login, "_enum_visible_windows",
        lambda: [
            (11, 100, "ChatGPT - Google Chrome"),
            (22, 200, "ChatGPT - Google Chrome"),
            (33, 300, "Muse - Google Chrome"),
        ],
    )
    entries = session_login._foreign_chatgpt_window_handles()
    assert entries == [(11, "ChatGPT - Google Chrome")]


def test_clear_foreign_windows_posts_close_and_waits_until_gone(monkeypatch):
    monkeypatch.setattr(session_login, "_FOREIGN_CLEAR_AT", 0.0)
    scanned = {"n": 0}
    posted = []
    monkeypatch.setattr(session_login, "_chrome_root_commandlines", lambda: {100: "chrome.exe --restart"})

    def fake_handles(cmds=None):
        scanned["n"] += 1
        return [(11, "ChatGPT - Google Chrome")] if scanned["n"] == 1 else []

    monkeypatch.setattr(session_login, "_foreign_chatgpt_window_handles", fake_handles)
    monkeypatch.setattr(session_login, "_post_wm_close", lambda entries: posted.extend(h for h, _ in entries))
    session_login._clear_foreign_chatgpt_windows(wait_seconds=1.0)
    assert posted == [11]


def test_login_with_chrome_closes_existing_window_before_writing(tmp_path, monkeypatch):
    order = []
    prof_dir = tmp_path / "prof"
    monkeypatch.setattr(session_login, "account_profile_dir", lambda ident, *a, **k: prof_dir)
    monkeypatch.setattr(session_login, "find_chrome_exe", lambda: "chrome.exe")
    monkeypatch.setattr(session_login, "_clear_foreign_chatgpt_windows", lambda *a, **k: order.append("clear_foreign") or True)
    monkeypatch.setattr(
        session_login, "_close_other_bit_windows_for_account",
        lambda *a, **k: order.append("close_bit"),
    )
    monkeypatch.setattr(session_login, "_account_chrome_running", lambda d: True)
    monkeypatch.setattr(
        session_login, "_close_account_chrome_window", lambda d: order.append("close_old") or True
    )
    monkeypatch.setattr(session_login, "write_cookies_offline", lambda *a, **k: order.append("write"))
    monkeypatch.setattr(session_login, "open_clean_chrome", lambda *a, **k: order.append("open"))
    monkeypatch.setattr(session_login, "_load_debug_port", lambda d: 0)
    session_login.login_with_chrome("tok", "a@b.test")
    assert order == ["clear_foreign", "close_bit", "close_old", "write", "open"]


def test_close_other_bit_windows_for_same_account(monkeypatch):
    calls = []

    def fake_post(path, payload, **kwargs):
        calls.append((path, payload))
        if path == "/browser/list":
            return {"list": [
                {"id": "old", "seq": 1, "remark": "ChatGPT: a@b.test", "status": 1},
                {"id": "keep", "seq": 2, "remark": "ChatGPT: a@b.test", "status": 1},
                {"id": "other", "seq": 3, "remark": "ChatGPT: x@y.test", "status": 1},
                {"id": "stopped", "seq": 4, "remark": "ChatGPT: a@b.test", "status": 0},
            ]}
        return {}

    monkeypatch.setattr(session_login, "bit_post", fake_post)
    session_login._close_other_bit_windows_for_account("a@b.test", "2", api_base="http://local")
    closes = [payload["id"] for path, payload in calls if path == "/browser/close"]
    assert closes == ["old"]


def _write_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")


def test_prefer_newer_saved_info_prefers_rotated_archive(tmp_path, monkeypatch):
    accounts = tmp_path / "accounts"
    sf = tmp_path / "session.json"
    monkeypatch.setattr(session_login, "ACCOUNTS", accounts)
    ident = "a@b.test"
    acct = accounts / f"{ident}.json"
    _write_json(sf, {"sessionToken": "old-tok", "user": {"email": ident}})
    _write_json(acct, {"sessionToken": "new-tok", "user": {"email": ident}})
    os.utime(sf, (1000, 1000))
    os.utime(acct, (2000, 2000))
    info = session_login.read_session(sf.read_text(encoding="utf-8"))
    chosen, used = session_login._prefer_newer_saved_info(info, sf)
    assert used is True
    assert chosen["session_token"] == "new-tok"


def test_prefer_newer_saved_info_uses_freshly_pasted_session(tmp_path, monkeypatch):
    accounts = tmp_path / "accounts"
    sf = tmp_path / "session.json"
    monkeypatch.setattr(session_login, "ACCOUNTS", accounts)
    ident = "a@b.test"
    acct = accounts / f"{ident}.json"
    _write_json(acct, {"sessionToken": "old-saved", "user": {"email": ident}})
    _write_json(sf, {"sessionToken": "fresh-pasted", "user": {"email": ident}})
    os.utime(acct, (1000, 1000))
    os.utime(sf, (2000, 2000))
    info = session_login.read_session(sf.read_text(encoding="utf-8"))
    chosen, used = session_login._prefer_newer_saved_info(info, sf)
    assert used is False
    assert chosen["session_token"] == "fresh-pasted"


def test_resolve_token_before_write_uses_saved_after_window_closed(tmp_path, monkeypatch):
    accounts = tmp_path / "accounts"
    monkeypatch.setattr(session_login, "ACCOUNTS", accounts)
    ident = "a@b.test"
    _write_json(accounts / f"{ident}.json", {"sessionToken": "fresh-from-window", "user": {"email": ident}})
    token, used = session_login._resolve_token_before_write(ident, "old-before-close", "old-before-close")
    assert used is True
    assert token == "fresh-from-window"


def test_login_with_chrome_uses_newer_saved_token_not_old_session_file(tmp_path, monkeypatch):
    accounts = tmp_path / "accounts"
    sf = tmp_path / "session.json"
    monkeypatch.setattr(session_login, "ACCOUNTS", accounts)
    monkeypatch.setattr(session_login, "DEFAULT_SESSION_FILE", sf)
    ident = "a@b.test"
    acct = accounts / f"{ident}.json"
    _write_json(sf, {"sessionToken": "old-tok", "user": {"email": ident}})
    _write_json(acct, {"sessionToken": "new-tok", "user": {"email": ident}})
    os.utime(sf, (1000, 1000))
    os.utime(acct, (2000, 2000))
    written = []
    prof = tmp_path / "prof"
    monkeypatch.setattr(session_login, "account_profile_dir", lambda *a, **k: prof)
    monkeypatch.setattr(session_login, "find_chrome_exe", lambda: "chrome.exe")
    monkeypatch.setattr(session_login, "_clear_foreign_chatgpt_windows", lambda *a, **k: True)
    monkeypatch.setattr(session_login, "_close_other_bit_windows_for_account", lambda *a, **k: None)
    monkeypatch.setattr(session_login, "write_cookies_offline", lambda d, tok, **k: written.append(tok))
    monkeypatch.setattr(session_login, "open_clean_chrome", lambda *a, **k: None)
    monkeypatch.setattr(session_login, "_load_debug_port", lambda d: 0)
    session_login.login_with_chrome("old-tok", ident, source_file=sf)
    assert written == ["new-tok"]


def test_sync_loop_rechecks_cookie_before_healing_with_old_token(monkeypatch):
    state = {"chunk_calls": 0, "repairs": 0, "merged": [], "target_calls": 0}
    first_chunks = {
        "__Secure-next-auth.session-token.0": "a" * 30,
        "__Secure-next-auth.session-token.1": "b" * 30,
    }
    rotated_chunks = {
        "__Secure-next-auth.session-token.0": "c" * 30,
        "__Secure-next-auth.session-token.1": "d" * 30,
    }

    def fake_chunks(ws):
        state["chunk_calls"] += 1
        n = state["chunk_calls"]
        if n == 1:
            return dict(first_chunks)
        if n in (2, 3, 4):
            return {}
        if n == 5:
            return dict(rotated_chunks)
        return {}

    def fake_targets(port):
        state["target_calls"] += 1
        if state["target_calls"] > 8:
            return []
        return [{"type": "page", "url": "https://chatgpt.com/", "webSocketDebuggerUrl": "ws://x/1"}]

    def fake_repair(*args, **kwargs):
        state["repairs"] += 1
        return True

    monkeypatch.setattr(session_login, "_port_alive", lambda port: state["target_calls"] <= 8)
    monkeypatch.setattr(session_login, "_list_page_targets", fake_targets)
    monkeypatch.setattr(session_login, "_token_chunks_from", fake_chunks)
    monkeypatch.setattr(session_login, "_install_logout_guard", lambda ws: True)
    monkeypatch.setattr(session_login, "_merge_cookie_token", lambda ident, tok: state["merged"].append(tok) or True)
    monkeypatch.setattr(session_login, "_repair_runtime_cookies", fake_repair)
    monkeypatch.setattr(session_login, "_recover_session", lambda ws: True)
    monkeypatch.setattr(session_login, "_page_has_session_expired", lambda ws: False)
    monkeypatch.setattr(session_login, "_page_is_login_screen", lambda ws: False)
    monkeypatch.setattr(session_login, "_log_sync", lambda ident, msg: None)
    monkeypatch.setattr(session_login, "_account_session_token", lambda ident: "old-saved")
    monkeypatch.setattr(session_login, "_account_device_id", lambda ident: "did")
    monkeypatch.setattr(session_login.time, "sleep", lambda _s: None)
    session_login._sync_session_loop(1234, "a@b.test")
    assert state["repairs"] == 0
    assert state["merged"] == ["a" * 30 + "b" * 30, "c" * 30 + "d" * 30]


def test_merge_cookie_token_records_retired_fingerprint_without_plaintext(tmp_path, monkeypatch):
    accounts = tmp_path / "accounts"
    monkeypatch.setattr(session_login, "ACCOUNTS", accounts)
    ident = "a@b.test"
    _write_json(accounts / f"{ident}.json", {"sessionToken": "old-tok-123", "user": {"email": ident}})
    assert session_login._merge_cookie_token(ident, "new-tok-456") is True
    history = (accounts / ".token_history").read_text(encoding="utf-8")
    assert "old-tok-123" not in history
    assert "new-tok-456" not in history
    assert session_login._is_retired_token(ident, "old-tok-123") is True
    assert session_login._is_retired_token(ident, "new-tok-456") is False
    assert session_login._is_retired_token("other@b.test", "old-tok-123") is False
    assert session_login.list_accounts(accounts) == ["a@b.test"]


def test_prefer_newer_saved_info_blocks_retired_token_rewritten_with_newer_mtime(tmp_path, monkeypatch):
    accounts = tmp_path / "accounts"
    sf = tmp_path / "session.json"
    monkeypatch.setattr(session_login, "ACCOUNTS", accounts)
    ident = "a@b.test"
    acct = accounts / f"{ident}.json"
    _write_json(sf, {"sessionToken": "old-tok", "user": {"email": ident}})
    _write_json(acct, {"sessionToken": "rotated-tok", "user": {"email": ident}})
    # 升级前的状态：文件时间较旧时先按时间判断并记下作废令牌
    os.utime(sf, (1000, 1000))
    os.utime(acct, (2000, 2000))
    chosen, used = session_login._prefer_newer_saved_info(
        session_login.read_session(sf.read_text(encoding="utf-8")), sf
    )
    assert used is True and chosen["session_token"] == "rotated-tok"
    # 之后把旧内容重新保存成更新的文件时间，也不能覆盖当前登录态
    os.utime(sf, (3000, 3000))
    chosen, used = session_login._prefer_newer_saved_info(
        session_login.read_session(sf.read_text(encoding="utf-8")), sf
    )
    assert used is True and chosen["session_token"] == "rotated-tok"


def test_prefer_newer_saved_info_accepts_unseen_token_even_with_older_mtime(tmp_path, monkeypatch):
    accounts = tmp_path / "accounts"
    sf = tmp_path / "session.json"
    monkeypatch.setattr(session_login, "ACCOUNTS", accounts)
    ident = "a@b.test"
    acct = accounts / f"{ident}.json"
    _write_json(sf, {"sessionToken": "fresh-login-tok", "user": {"email": ident}})
    _write_json(acct, {"sessionToken": "previous-tok", "user": {"email": ident}})
    session_login._remember_retired_tokens(ident, "older-tok")
    os.utime(sf, (1000, 1000))
    os.utime(acct, (2000, 2000))
    chosen, used = session_login._prefer_newer_saved_info(
        session_login.read_session(sf.read_text(encoding="utf-8")), sf
    )
    assert used is False and chosen["session_token"] == "fresh-login-tok"


def test_resolve_token_before_write_blocks_retired_token_with_newer_session_file(tmp_path, monkeypatch):
    accounts = tmp_path / "accounts"
    sf = tmp_path / "session.json"
    monkeypatch.setattr(session_login, "ACCOUNTS", accounts)
    ident = "a@b.test"
    acct = accounts / f"{ident}.json"
    _write_json(acct, {"sessionToken": "rotated-tok", "user": {"email": ident}})
    _write_json(sf, {"sessionToken": "old-tok", "user": {"email": ident}})
    os.utime(acct, (1000, 1000))
    os.utime(sf, (3000, 3000))
    session_login._remember_retired_tokens(ident, "old-tok")
    token, used = session_login._resolve_token_before_write(
        ident, "old-tok", "old-tok", source_file=sf
    )
    assert used is True and token == "rotated-tok"


def test_log_preopen_check_records_result_without_token(tmp_path, monkeypatch):
    prof = tmp_path / "prof-a"
    monkeypatch.setattr(session_login, "account_profile_dir", lambda *a, **k: prof)
    session_login._log_preopen_check("a@b.test", False, "已失效 (token_revoked)", "session.json")
    session_login._log_preopen_check("a@b.test", True, "有效 (200 OK)", "本机存档")
    text = (prof / ".sync.log").read_text(encoding="utf-8")
    assert "打开前只读校验 accessToken（session.json）：失效 - 已失效 (token_revoked)" in text
    assert "打开前只读校验 accessToken（本机存档）：有效 - 有效 (200 OK)" in text
    assert len(text.splitlines()) == 2
