# session-login

把 ChatGPT 网页登录态（Session JSON）注入本地 Chrome 或比特浏览器，免账号密码直接进入已登录页面；同时提供银行卡管理、账号存档与令牌守护。

[English](#english) | 简体中文

---

## 这个工具是干什么的

- **Session 注入登录**：读取 `session.json` 里的 `sessionToken`，在本地 Chrome 的独立配置文件目录或比特浏览器指定窗口中写入登录 Cookie，打开 `chatgpt.com` 即为登录状态。
- **多账号隔离**：每个账号一个独立浏览器目录 / 比特窗口，可并存、可切换、可单独退出或删除。
- **设备身份一致**：使用 Session 里的 `statsigContext.deviceId`，不会随机生成新的 `oai-did`。
- **令牌守护**：只读本地 Cookie 回读最新令牌并写回账号存档，连续读不到登录时尝试自愈；不会调用 `/api/auth/session`，绕开结算页和支付页。
- **银行卡管理**：在已登录页面内列出银行卡、添加新卡、设为默认扣款卡、同步默认卡、移除旧卡。
- **掉登录保护**：改名、删卡、设默认等操作后重新同步 Cookie 令牌，降低登录态失效风险。

> 本仓库只包含程序代码与一个空的模板文件。真实账号存档、浏览器目录、Session 令牌、银行卡信息都不会进入版本库。

---

## 目录说明

| 文件 | 说明 |
| --- | --- |
| `session_login.py` | 主程序：登录注入、菜单、账号管理、银行卡管理、令牌守护 |
| `test_session_login.py` | 自动化测试 |
| `start.bat` | Windows 启动入口（打开交互菜单） |
| `login_as.bat` | 从已保存账号里选一个登录 |
| `session.example.json` | **空模板**，展示 Session JSON 的字段结构 |
| `.gitignore` | 排除账号存档、`session.json`、浏览器目录、设备状态等本地数据 |

---

## 安装环境

- Windows 10/11，Python 3.10+
- 本地已安装 Google Chrome
- 可选：[比特浏览器](https://www.bitbrowser.cn/)（使用 `[3]`、`[4]` 注入窗口时需要）
- Python 依赖：`pip install curl_cffi`

---

## 快速开始

1. 克隆仓库：

   ```bat
   git clone https://github.com/saerda8/session-login.git
   cd session-login
   ```

2. 准备 Session 文件：

   ```bat
   copy session.example.json session.json
   ```

   用文本编辑器打开 `session.json`，把从浏览器里拿到的完整 Session JSON 粘贴进去。至少需要：
   - `sessionToken`：会话令牌（必填）
   - `statsigContext.deviceId`：设备 ID，保持与获取 Session 的浏览器一致
   - `user.email`：账号邮箱，用来生成存档名

   > 注意：`session.json` 已被 `.gitignore` 排除，粘贴真实令牌后不要提交、不要上传。

3. 双击 `start.bat` 打开交互菜单，或使用下面命令行方式。

---

## 命令行参数

```bat
py -3 session_login.py [选项]
```

| 参数 | 说明 |
| --- | --- |
| `--session PATH_OR_JSON` | 指定 Session JSON 文件路径或内容直接登录 |
| `--pick` | 从已保存账号中选择并打开浏览器 |
| `--browser chrome\|bit` | 指定浏览器类型，默认 `chrome` |
| `--bit-seq N` | 指定比特浏览器窗口序号（1~10） |
| `--status` | 查看所有账号及 Chrome / 比特窗口占用总览 |
| `--list` | 列出所有已保存账号 |
| `--bit-list` | 列出比特浏览器所有窗口 |
| `--logout ACCOUNT` | 退出并清空指定账号的 Chrome 目录登录态 |
| `--bit-logout N` | 退出并清空指定序号的比特窗口登录态 |
| `--delete ACCOUNT` | 彻底删除指定账号存档及双端状态 |
| `--clean-legacy` | 删除旧版混用的 profile 残留目录 |

---

## 交互菜单

| 选项 | 作用 |
| --- | --- |
| `[1]` | 读取 `session.json` 登录 → 用本地 Chrome |
| `[2]` | 选择已保存账号 → 用本地 Chrome |
| `[3]` | 读取 `session.json` 登录 → 选择比特浏览器窗口（1~10） |
| `[4]` | 选择已保存账号 → 选择比特浏览器窗口（1~10） |
| `[5]` | 查看账号、浏览器占用对照 |
| `[6]` | 退出登录态（Chrome 或比特窗口） |
| `[7]` | 删除已保存账号（存档 + Chrome 目录 + 对应比特窗口） |
| `[8]` | 清理全部旧版存档 |
| `[9]` | 批量检查令牌是否过期 / 失效 |
| `[10]` | 额度用完后直接打开官方套餐支付页 |
| `[11]` | 银行卡管理：查看 / 设默认 / 移除 / 添加新卡 / 同步默认卡 |
| `[0]` | 关闭本工具 |

子菜单都有「返回上一页」，只有主菜单的 `[0]` 才退出。

### 银行卡管理（`[11]`）

- `[1]` 设为默认扣款卡：与官方一致，先设置订阅扣款默认卡，再设置额度扣款默认卡。
- `[2]` 移除旧卡：先按官方规则判断该卡是否受保护（主默认卡、订阅默认卡、额度扣款默认卡、自动充值卡不可移除），再二次确认。
- `[3]` 添加新银行卡：先选择本地 Chrome 或比特窗口，再逐项输入卡号、有效期、CVC、账单地址；卡信息只填入本地浏览器，不出现在界面回显、日志或存档中。
- `[4]` 同步默认卡：当主默认卡与订阅 / 额度扣款的默认卡不一致时，把它们对齐到主默认卡，解除旧卡的占用状态。

---

## 安全与隐私

- 账号存档保存在本机 `accounts/`，Chrome 配置目录保存在 `profiles/`，设备映射保存在 `devices.json`、`session.json`，均被 `.gitignore` 排除。
- 卡号、CVC 等敏感信息不写入日志、存档、浏览器本地存储，也不通过公开接口传输；界面只显示卡组织与后四位。
- 守护只读本地 Cookie 分片，不调用登录态接口，不触碰结算页和支付页。
- 公开仓库中的测试数据只使用 Stripe 官方测试卡号和占位符，不包含真实账号、真实卡号或令牌。

---

## 免责声明

本工具仅用于管理你自己的账号与浏览器环境。请遵守 ChatGPT / Stripe 的服务条款及所在地法律法规；因使用不当造成的账号或资金问题由使用者自行承担。

---

<a id="english"></a>

## English

### What this project does

`session-login` injects a ChatGPT web session (`sessionToken` from a Session JSON file) into a local Chrome profile or a BitBrowser window, so you can open `chatgpt.com` already signed in without typing an account or password. It also provides multi-account storage, a cookie-based token keeper, and a payment-method manager.

### Features

- **Session injection login**: reads `sessionToken` from `session.json` and writes the login cookies into an isolated Chrome profile or a selected BitBrowser window.
- **Multi-account isolation**: each account gets its own browser profile / BitBrowser window; accounts can coexist, be switched, logged out, or deleted individually.
- **Stable device identity**: reuses `statsigContext.deviceId` from the Session instead of generating a random `oai-did`.
- **Token keeper**: reads token chunks from local cookies and writes refreshed tokens back to the saved account; attempts self-healing when login disappears. It never calls the session API and never touches checkout or payment pages.
- **Payment method manager**: list cards, add a new card, set the default payment method, sync default usages, and remove old cards inside the logged-in page.
- **Login-loss protection**: after card removal or default changes, the latest cookie token is synced back to the saved session to reduce the chance of being logged out.

> This repository contains only code and an empty template. Real account archives, browser profiles, session tokens, and card data are never committed.

### Files

| File | Purpose |
| --- | --- |
| `session_login.py` | Main program: login injection, interactive menu, account and payment-method management, token keeper |
| `test_session_login.py` | Automated tests |
| `start.bat` | Windows launcher for the interactive menu |
| `login_as.bat` | Pick a saved account and open it |
| `session.example.json` | **Empty template** showing the Session JSON structure |
| `.gitignore` | Excludes account archives, `session.json`, browser profiles and device state |

### Requirements

- Windows 10/11, Python 3.10+
- Google Chrome installed locally
- Optional: [BitBrowser](https://www.bitbrowser.cn/) for injecting into BitBrowser windows (`[3]`, `[4]`)
- Python package: `pip install curl_cffi`

### Quick start

1. Clone the repository:

   ```bat
   git clone https://github.com/saerda8/session-login.git
   cd session-login
   ```

2. Create your own Session file from the template:

   ```bat
   copy session.example.json session.json
   ```

   Open `session.json` in a text editor and paste the full Session JSON exported from your browser. Required fields:
   - `sessionToken`: the session token (required)
   - `statsigContext.deviceId`: device ID, keep it equal to the browser that produced the Session
   - `user.email`: account email, used as the archive name

   > `session.json` is listed in `.gitignore`. After pasting a real token, do not commit or upload it.

3. Double-click `start.bat` to open the interactive menu, or use the CLI options below.

### Command line

```bat
py -3 session_login.py [options]
```

| Option | Description |
| --- | --- |
| `--session PATH_OR_JSON` | Login with the given Session JSON file path or raw JSON |
| `--pick` | Choose a saved account and open the browser |
| `--browser chrome\|bit` | Browser type, default `chrome` |
| `--bit-seq N` | BitBrowser window index (1~10) |
| `--status` | Show all accounts and Chrome / BitBrowser occupancy |
| `--list` | List saved accounts |
| `--bit-list` | List all BitBrowser windows |
| `--logout ACCOUNT` | Log out and clear the Chrome profile of an account |
| `--bit-logout N` | Log out and clear the BitBrowser window with index N |
| `--delete ACCOUNT` | Delete an account archive and its browser state |
| `--clean-legacy` | Remove leftover legacy profile directories |

### Interactive menu

| Option | Action |
| --- | --- |
| `[1]` | Read `session.json` and log in with local Chrome |
| `[2]` | Pick a saved account and log in with local Chrome |
| `[3]` | Read `session.json` and log in with a BitBrowser window (1~10) |
| `[4]` | Pick a saved account and log in with a BitBrowser window (1~10) |
| `[5]` | View accounts and browser occupancy |
| `[6]` | Log out from Chrome or a BitBrowser window |
| `[7]` | Delete a saved account (archive + Chrome profile + BitBrowser window) |
| `[8]` | Clean up all legacy archives |
| `[9]` | Batch-check whether tokens are expired or invalid |
| `[10]` | Open the official plan checkout page directly |
| `[11]` | Payment methods: list / set default / remove / add card / sync defaults |
| `[0]` | Exit the tool |

Every submenu has a "back" option; only `[0]` on the main menu exits.

### Payment method manager (`[11]`)

- `[1]` Set default card: mirrors the official flow — first sets the subscription default, then the credit-purchase default.
- `[2]` Remove an old card: follows the official protection rules (primary default, subscription default, credit-purchase default, and auto-reload card cannot be removed) and asks for confirmation.
- `[3]` Add a new card: first choose local Chrome or a BitBrowser window, then enter card number, expiry, CVC and billing address item by item. Card data is filled into the local browser only and is never echoed, logged, or archived.
- `[4]` Sync defaults: when the primary default and the subscription / credit-purchase defaults differ, aligns them to the primary default so the old card is no longer occupied.

### Security & privacy

- Account archives live in `accounts/`, Chrome profiles in `profiles/`, device state in `devices.json` and `session.json`; all are excluded by `.gitignore`.
- Card numbers, CVC and other sensitive values are never written to logs, archives, or browser local storage, and never sent through public APIs; the UI only shows brand and last four digits.
- The keeper only reads local cookie chunks and never calls the session endpoint, checkout, or payment pages.
- Public test data uses only Stripe's official test card number and placeholders; no real accounts, card numbers, or tokens are included.

### Disclaimer

This tool is for managing your own accounts and browser environments. You are responsible for complying with ChatGPT / Stripe terms of service and applicable laws. Use at your own risk.
