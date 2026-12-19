# session-login

把 ChatGPT 网页登录态（Session JSON）注入本地 Chrome 或比特浏览器，免账号密码直接进入已登录页面；同时提供账号存档、令牌守护、支付链生成和银行卡管理。

[简体中文](#chinese) | [English](#english)

---

<a id="chinese"></a>

## 一、这个工具是干什么的

- **Session 注入登录**：读取 `session.json` 里的 `sessionToken`，写入本地 Chrome 的独立配置目录或比特浏览器指定窗口，打开 `chatgpt.com` 即为登录状态。
- **多账号隔离**：每个账号一个独立 Chrome 目录 / 比特窗口，可并存、可切换、可单独退出或删除。
- **设备身份一致**：沿用 Session 里的 `statsigContext.deviceId`，不会生成新的 `oai-did`。
- **令牌守护**：窗口打开期间后台持续回读本地 Cookie 中的最新令牌并写回账号存档，遇到掉登录先就地恢复；同时拦住退出登录跳转。
- **银行卡管理**：在已登录页面内查看银行卡、添加新卡、设为默认扣款卡、同步默认卡、移除旧卡。
- **支付链生成**：在比特窗口里按 Plus / Pro 100 / Pro 200 / Pro 500 生成官方支付页链接。
- **账号体检**：批量检查已存账号令牌是否过期或失效，支持一键清理失效号。

> 本仓库只包含程序代码和一个空模板。真实账号存档、浏览器目录、Session 令牌、银行卡信息都只留在你自己的电脑上。

---

## 二、工作原理（简述）

- **Chrome 模式**：先在本地离线写入加密的登录 Cookie（保留已有放行凭证），再以普通方式拉起真实 Chrome，使用独立配置目录。不使用 Playwright 等自动化框架。
- **比特浏览器模式**：通过比特浏览器的本地管理接口（默认 `http://127.0.0.1:54345`）列出窗口，按窗口序号（1~10）写入 Cookie 分片并打开官网。
- **守护进程**：每次打开窗口都会自动启动一个独立后台守护（默认开启，没有菜单开关）。关掉命令行窗口后守护仍继续，窗口关闭后自动退出。
  - 只读本地 Cookie 分片，检测到令牌变化就拼好写回账号存档。
  - 连续 3 次读不到登录时，先用存档令牌在窗口内就地重写凭据并刷新；仍失败则在窗口内重新授权。
  - 拦截退出登录接口请求；页面跳到 logout 路由时立刻拉回首页。
  - 页面提示“登录会话已过期”时，停止用旧 Cookie 覆盖并改为窗口内重新授权；停在登录页时不刷新、不拉回，登录成功后的新 Cookie 自动写回存档。
  - 全程不调用 `/api/auth/session`；结算页和支付页（`/checkout`、`/payments`、`pay.openai.com`）只做本地 Cookie 只读同步，不刷新、不注入脚本、不导航。
- **防双开保护**：打开窗口前自动关闭普通 Chrome 里标题含 ChatGPT/OpenAI 的窗口；同账号旧工具窗口、其它已运行的比特窗口也会先关闭，运行期间持续巡看，避免两边同时使用同一份会话导致令牌轮换掉登录。
- **令牌复用**：每轮操作只取一次 accessToken 缓存复用，遇到 401 才丢弃重取；每次页面内操作后从 Cookie 回写存档，避免旧令牌导致掉登录。

---

## 三、文件说明

### 仓库里的文件

| 文件 | 说明 |
| --- | --- |
| `session_login.py` | 主程序：登录注入、菜单、账号管理、银行卡管理、令牌守护、支付链 |
| `test_session_login.py` | 自动化测试 |
| `start.bat` | Windows 启动入口，双击打开交互菜单 |
| `login_as.bat` | 从已保存账号里选一个直接登录 |
| `session.example.json` | **空模板**，展示 Session JSON 的字段结构 |
| `README.md` | 本说明 |
| `.gitignore` | 排除账号存档、`session.json`、浏览器目录、设备状态等本地数据 |

### 运行后在本机生成的数据（不会上传）

| 路径 | 内容 |
| --- | --- |
| `session.json` | 你粘贴的 Session 文件，默认读取的文件 |
| `accounts/<邮箱>.json` | 每个账号的 Session 存档 |
| `profiles/<邮箱>/` | 该账号的 Chrome 独立配置目录；`.sync.log` 是守护事件日志，`.watch_pid` 记录守护进程号 |
| `devices.json` | 账号与设备 ID 的对应记录 |
| `bit_state.json` | 比特浏览器窗口与账号的占用记录 |

---

## 四、环境要求

- Windows 10/11，Python 3.10+
- 本地已安装 Google Chrome
- 可选：[比特浏览器](https://www.bitbrowser.cn/)（使用 `[3]`、`[4]`、`[10]` 和比特窗口银行卡管理时需要）
- Python 依赖：`pip install curl_cffi`

### 可选环境变量

| 变量 | 用途 | 默认值 |
| --- | --- | --- |
| `CHROME_PATH` | 指定 `chrome.exe` 的完整路径 | 自动查找系统默认安装位置 |
| `BITBROWSER_URL` | 比特浏览器本地接口地址 | 读取比特客户端配置，否则 `http://127.0.0.1:54345` |
| `BITBROWSER_EXE` | 比特浏览器主程序路径（未运行时用于自动拉起） | 自动查找常见安装位置 |
| `BITBROWSER_API_KEY` | 比特浏览器本地接口的 API Key（如已开启） | 空 |

---

## 五、快速开始

1. 克隆仓库：

   ```bat
   git clone https://github.com/saerda8/session-login.git
   cd session-login
   ```

2. 把 `session.example.json` 改名成 `session.json`，用记事本打开，把 GPT 的 Session 完整复制粘贴进去，保存即可。

3. 双击 `start.bat` 打开菜单：
   - 用本地 Chrome 登录：选 `[1]`
   - 用比特浏览器窗口登录：选 `[3]`，再输入窗口序号 1~10

之后再登录其它账号，重复第 2 步再选 `[1]`（或 `[3]`）即可，每个账号会自动存一份存档。

> `session.json` 已列入 `.gitignore`，粘贴真实令牌后请留在本地，不要提交或上传。

---

## 六、命令行用法

```bat
py -3 session_login.py [选项]
```

| 参数 | 说明 |
| --- | --- |
| `--session 路径或内容` | 用指定 Session JSON 文件或直接粘贴的内容登录 |
| `--pick` | 从已保存账号中选择一个并打开浏览器 |
| `--browser chrome\|bit` | 浏览器类型，默认 `chrome` |
| `--bit-seq N` | 比特浏览器窗口序号（1~10） |
| `--status` | 查看所有账号及 Chrome / 比特窗口占用总览 |
| `--list` | 列出所有已保存账号 |
| `--bit-list` | 列出比特浏览器所有窗口 |
| `--logout 账号` | 退出并清空该账号的本地 Chrome 登录态（保留存档） |
| `--bit-logout N` | 退出并清空指定序号的比特窗口登录态 |
| `--delete 账号` | 彻底删除该账号存档、Chrome 目录及对应比特窗口状态 |
| `--clean-legacy` | 删除旧版混用的 profile 残留目录 |

常用示例：

```bat
rem 用 session.json 在本地 Chrome 登录
py -3 session_login.py --session session.json

rem 用 session.json 在比特浏览器 3 号窗口登录
py -3 session_login.py --session session.json --browser bit --bit-seq 3

rem 选择已保存账号，在比特浏览器 2 号窗口打开
py -3 session_login.py --pick --browser bit --bit-seq 2

rem 查看账号与占用总览
py -3 session_login.py --status

rem 退出 / 删除指定账号
py -3 session_login.py --logout user@example.com
py -3 session_login.py --delete user@example.com
```

说明：带 `--browser bit` 但没有给 `--bit-seq` 时，会在命令行里列出比特窗口让你输入序号选择。

---

## 七、交互菜单说明

| 选项 | 作用 |
| --- | --- |
| `[1]` | 读取 `session.json` → 用本地 Chrome 打开；若存档令牌已失效但本机该账号已有可用登录态，会直接打开原有窗口 |
| `[2]` | 选择已保存账号 → 用本地 Chrome 打开 |
| `[3]` | 读取 `session.json` → 选择比特浏览器窗口（1~10）打开 |
| `[4]` | 选择已保存账号 → 选择比特浏览器窗口（1~10）打开 |
| `[5]` | 查看账号与占用总览：已存账号列表、每个账号的 Chrome / 比特占用标签、比特窗口实时状态 |
| `[6]` | 只清空登录态与缓存（选 `[1]` 清 Chrome 某账号，选 `[2]` 清某个比特窗口），账号存档保留 |
| `[7]` | 彻底删除单个账号（存档 + Chrome 目录 + 对应比特窗口状态），输入 `y` 确认 |
| `[8]` | 清空全部已存账号与残留目录，输入 `yes` 确认 |
| `[9]` | 逐个检测已存账号令牌是否过期或失效；发现失效号时可选择一键删除 |
| `[10]` | 生成支付链：选账号 → 选比特窗口 → 选档位（Plus / Pro 100 / Pro 200 / Pro 500 / 全部），输出官方支付页链接 |
| `[11]` | 银行卡管理：查看 / 设为默认 / 添加新卡 / 同步默认卡 / 移除旧卡 |
| `[0]` | 关闭本工具 |

- 所有子界面都支持输入 `0` 或直接回车返回上一页；只有主菜单 `[0]` 才退出程序。
- 选择账号时既可输入列表序号，也可直接输入账号邮箱。

---

## 八、银行卡管理详解（`[11]`）

先选要管理的账号，再进入：

- `[1]` 本地 Chrome 管理（查看 / 设为默认 / 移除 / 添加新卡）
- `[2]` 比特浏览器窗口管理（同上，先选窗口序号）
- `[3]` 添加新银行卡（可选本地 Chrome 或比特窗口）
- `[0]` 返回上一页

### 1. 查看银行卡

进入后先列出账号已绑定的银行卡，显示卡组织、后四位、是否为默认卡，以及不可移除的原因（如受保护的默认卡或自动充值卡）。

### 2. 设为默认扣款卡（`[1]`）

输入卡序号 → 输入 `y` 确认。与官方流程一致，分两步提交：先设置订阅扣款的默认卡，成功后再设置额度扣款的默认卡；第一步失败会中止第二步。操作后自动同步 Cookie 令牌到存档。

### 3. 移除旧卡（`[2]`）

先按官方规则筛出可移除的卡，再输入序号并二次确认，删除后回读列表核对。以下卡受保护，不会出现在可移除列表中：

- 主默认卡
- 订阅扣款默认卡（`default_payment_methods.subscription`）
- 额度扣款默认卡（`default_payment_methods.credit_purchase`）
- 自动充值卡（自动充值状态尚未解析时同样暂不提供移除）

如果页面提示「没有可移除的卡」且默认卡尚未同步，先用 `[4]` 同步默认卡再试。

### 4. 添加新银行卡（`[3]` 或管理页内的 `[3]`）

先选择在本地 Chrome 还是某个比特窗口里完成，然后在当前已登录页面挂载官方 Stripe 卡表单，逐项输入：

| 字段 | 输入说明 |
| --- | --- |
| 卡号 | 可带空格或横线，自动去掉并做校验 |
| 有效期 | `MM/YY` 或 `MM/YYYY`，例如 `02/30` |
| CVC | 3 或 4 位数字，输入时不回显 |
| 持卡人姓名 | 与卡面一致 |
| 账单街道 | 例如 `123 Main St` |
| 账单城市 | 例如 `Dover` |
| 州/省代码 | 美国填两位代码，例如 `DE` |
| 账单邮编 | 例如 `19801` |
| 账单国家 | 两位字母代码，例如 `US`、`GB`、`JP` |

输入规则：

- 所有字段必填；填错只会重问当前这一项。
- 按 `Ctrl+C` 只中断当前输入，可以重新输入该项；输入 `q` 才退出本次添加。
- 填完后显示核对信息（卡号只显示后四位），再选择：`[1]` 确认添加、`[2]` 确认添加并设为默认扣款卡、`[3]` 重新填写、`[0]` 取消。
- 提交后自动回读卡列表，按新卡后四位核对是否出现；失败时显示错误码、涉及字段，以及当前窗口线路国家与账单国家是否一致。

卡信息只在当前进程内存和本地浏览器页面中使用，不写入日志、存档或浏览器本地存储。

### 5. 同步默认卡（`[4]`）

作用：把订阅扣款和额度扣款的默认卡，对齐到当前的主默认卡。

常见场景：网页上主默认卡已经是新卡 B，但订阅或额度扣款的默认仍指向旧卡 A，导致 A 受保护删不掉。按 `[4]` 后只对不一致的用途补发设置请求，完成后重新核对并提示哪些卡已可移除。

### 6. 推荐换绑顺序

1. 先绑好新卡，确认添加并设为默认（或添加后再按 `[1]` 设默认）。
2. 确认新卡已生效为主默认卡。
3. 如某张旧卡仍受保护，按 `[4]` 同步默认卡。
4. 回到 `[2]` 移除旧卡。

---

## 九、令牌守护与掉登录保护

- **默认开启**：每次通过本工具打开 Chrome 或比特窗口，都会自动为这个账号启动独立后台守护，无需设置。
- **本地回读**：只从本地 Cookie 分片读取登录令牌，检测到变化就写回 `accounts/<邮箱>.json`，确保存档里始终是最新令牌。
- **付款页只读同步**：窗口停在结算/支付页（`/checkout`、`/payments`、`pay.openai.com`）时，只从本地 Cookie 读取最新令牌并写回存档，不注入脚本、不刷新、不导航、不联网、不计入掉线。付款建单轮换令牌后存档也能跟上，下次打开不会用旧令牌覆盖新 Cookie。
- **掉登录恢复**：此前读到过登录、随后连续 3 次读不到时，先用存档令牌在窗口内就地重写凭据并刷新页面；仍失败则在窗口内触发重新授权。整个窗口期内最多尝试两次。
- **防退出拦截**：在页面脚本运行前装上防退出脚本，拦截注销接口请求；检测到页面要跳到注销路由时，先回写存档凭据再拉回首页。
- **防双开保护**：打开窗口前自动关闭普通 Chrome 里标题含 ChatGPT/OpenAI 的窗口；同一账号的旧工具窗口、其它运行中的比特窗口会先关闭，本地 Chrome 与比特窗口也不会同时占用同一账号。守护运行期间每 30 秒巡看一次，发现外部 ChatGPT 窗口会自动关闭，避免两边同时使用同一份会话导致令牌轮换掉登录。
- **防旧令牌覆盖**：ChatGPT 页面加载时会轮换 `sessionToken`；程序会以指纹形式记录已被页面轮换作废的旧令牌。重复打开同一账号时，即使旧内容被重新保存成更新时间更晚的文件，也会自动优先使用本机存档里的当前有效凭据；如果粘贴的是从未见过的新 Session（例如重新登录后拿到的新令牌），则优先用 Session 文件里的新令牌，不再把旧令牌写回浏览器，避免出现 `token_revoked` 掉登录。守护在自愈前也会再次确认页面当前 Cookie，避免拿旧令牌覆盖刚轮换的新登录态。
- **登录页与过期保护**：页面提示登录会话已过期时，停止用旧 Cookie 覆盖，改为在窗口内重新授权；页面停在登录页时不刷新、不拉回、不覆盖，登录成功后的新 Cookie 自动写回存档。
- **不惹事**：守护不调用 `/api/auth/session`（该接口每次调用都会重签 Cookie，可能导致正在使用的旧令牌失效），不给结算页和支付页注入脚本，窗口里有付款页时也不会把 `auth.openai.com` 页面强行拉回首页。
- **令牌缓存**：一轮操作只取一次 accessToken（JWT 剩余有效期大于 120 秒时复用），遇到 401 才丢弃重取；每次页面内操作后回写 Cookie 令牌。
- **查看日志**：守护事件与打开前只读校验结果（有效/失效及原因）、打开后首次过期时间都记录在 `profiles/<邮箱>/.sync.log`，不包含令牌和卡信息，可据此区分是 Session 本身失效还是打开后失效。

如果窗口里已经彻底掉登录、存档令牌也失效，工具会提示你在窗口里手动重新登录一次；重新登录后再次用本工具打开，归档与守护会接着工作。

---

## 十、安全与隐私

- 账号存档在 `accounts/`，Chrome 配置目录在 `profiles/`，设备映射在 `devices.json`，窗口占用在 `bit_state.json`，默认 Session 在 `session.json`，全部已被 `.gitignore` 排除。
- 卡号、CVC 不写入日志、存档、浏览器本地存储，也不出现在界面回显里（界面只显示卡组织和后四位；CVC 输入时不回显）。
- 支付相关数据只在本机已登录页面内通过官方接口提交。
- 公开仓库里的测试数据只使用 Stripe 官方测试卡号（`4242…`）和占位卡后四位，不包含真实账号、真实卡号或令牌。

---

## 十一、常见问题

**Q：提示未找到本地 Google Chrome？**
装好 Chrome，或设置环境变量 `CHROME_PATH` 指向 `chrome.exe` 完整路径。

**Q：比特浏览器相关操作提示未运行或本地接口未就绪？**
先手动打开比特浏览器并登录客户端；本地接口默认是 `http://127.0.0.1:54345`，如改过端口，在比特客户端设置里能看到，工具会优先读客户端配置，也可用环境变量 `BITBROWSER_URL` 指定。

**Q：选 `[1]` 后提示 Session 为空或没有 sessionToken？**
确认 `session.json` 与 `session_login.py` 在同一目录，文件里粘贴的是完整的 Session JSON，而不是空模板或缺少 `sessionToken` 的内容。

**Q：某张旧卡不在可移除列表里？**
它仍是某个用途的默认卡或自动充值卡，受官方规则保护。先设新卡为默认，再按 `[4]` 同步默认卡，然后回来移除。

**Q：添加银行卡失败怎么排查？**
界面会给出错误码、字段和当前线路国家。常见情况是账单国家与当前窗口线路国家不一致，或卡信息与发卡行登记不一致，按提示核对后重新添加。

**Q：关掉命令行窗口后守护还在吗？**
在。守护是独立后台进程，窗口关闭约 80 秒后自动退出；下次用本工具打开同一账号会替换旧守护。

**Q：换电脑或重装后还能用吗？**
把 `session.json`（或 `accounts/` 里的存档）复制到新电脑同一目录即可；Chrome 目录 `profiles/` 与 `devices.json` 留在原机，重新导入会重新建立。

**Q：这个工具会把我的数据传到网上吗？**
不会。所有账号存档、令牌、卡信息都在本机；只有登录、银行卡管理、支付链这些操作本身会访问对应网页。

---

## 十二、免责声明

本工具用于管理你自己的账号与本地浏览器环境。请遵守 ChatGPT、Stripe 的服务条款及所在地法律法规；因使用不当造成的账号或资金问题由使用者自行承担。

---

<a id="english"></a>

## English

### 1. What this project does

`session-login` injects a ChatGPT web session (`sessionToken` from a Session JSON file) into a local Chrome profile or a BitBrowser window, so you can open `chatgpt.com` already signed in without typing an account or password. It also provides account archives, a token keeper, checkout link generation, and payment-method management.

- **Session injection**: reads `sessionToken` from `session.json` and writes the login cookies into an isolated Chrome profile or a selected BitBrowser window.
- **Multi-account isolation**: each account gets its own Chrome profile / BitBrowser window; accounts can coexist, be switched, logged out, or deleted individually.
- **Stable device identity**: reuses `statsigContext.deviceId` from the Session instead of generating a random `oai-did`.
- **Token keeper**: reads the latest token from local cookies while the window is open and writes it back to the account archive; attempts in-window recovery when login disappears; blocks logout redirects.
- **Payment method manager**: list cards, add a new card, set the default payment method, sync default usages, and remove old cards inside the logged-in page.
- **Checkout links**: generate official checkout URLs for Plus / Pro 100 / Pro 200 / Pro 500 inside a BitBrowser window.
- **Account health check**: batch-check whether saved tokens are expired or invalid, with optional one-click cleanup.

> This repository contains only code and an empty template. Real account archives, browser profiles, session tokens, and card data stay on your own machine.

### 2. How it works

- **Chrome mode**: writes encrypted login cookies offline (keeping existing clearance cookies), then launches a real Chrome window with an isolated profile directory. No Playwright or similar automation frameworks.
- **BitBrowser mode**: talks to the local BitBrowser API (default `http://127.0.0.1:54345`), lists windows, writes cookie chunks into the chosen window (index 1~10), and opens the site.
- **Keeper process**: every window opened through this tool automatically starts an independent background keeper (always on, no menu switch). It keeps running after you close the CLI window and exits about 80 seconds after the browser window closes.
  - Reads only local cookie chunks; when the token changes, it writes the refreshed token back to the account archive.
  - After 3 consecutive misses (previously seen as logged in), rewrites credentials in place with the archived token and reloads; if that fails, triggers in-window re-authorization.
  - Blocks logout API requests and redirects logout routes back to the homepage.
  - Stops rewriting old cookies when the page says the session has expired and switches to in-window re-authorization; when the page is on a login screen it does not reload, redirect, or overwrite, and writes the newly obtained cookies back to the archive.
  - Never calls `/api/auth/session`; checkout and payment pages (`/checkout`, `/payments`, `pay.openai.com`) get local read-only cookie sync only — no reload, script injection, or navigation.
- **Anti-double-open protection**: before opening a window, automatically closes plain Chrome windows whose title contains ChatGPT/OpenAI, any old tool window for the same account, and any other running BitBrowser window for that account. While the keeper runs, it checks every 30 seconds and closes external ChatGPT windows, preventing two browsers from consuming the same session and rotating tokens.
- **Stale-token protection**: ChatGPT rotates `sessionToken` on page load. The tool records fingerprints of rotated-out tokens. When reopening an account with an older `session.json`—even if the stale content is re-saved with a newer file timestamp—it automatically uses the current valid credentials in the local archive. A never-seen Session (for example a fresh token after logging in again) takes precedence from the session file. Old tokens are never written back to the browser, preventing `token_revoked` logouts. Before self-healing, the keeper also re-checks the current page cookie so an old token never overwrites a freshly rotated login state.
- **No-login-screen overwrite**: when a login screen or expiry prompt appears, the keeper waits for the new cookies instead of overwriting them; once login succeeds, the new cookies are written back to the archive automatically.
- **Token reuse**: caches the access token per operation round (reused while JWT remaining lifetime exceeds 120 seconds) and refreshes once on 401; writes updated cookie tokens back to the archive after every in-page action.

### 3. Files

Repository files:

| File | Purpose |
| --- | --- |
| `session_login.py` | Main program: login injection, menu, account and payment-method management, token keeper, checkout links |
| `test_session_login.py` | Automated tests |
| `start.bat` | Windows launcher for the interactive menu |
| `login_as.bat` | Pick a saved account and open it |
| `session.example.json` | **Empty template** showing the Session JSON structure |
| `README.md` | This document |
| `.gitignore` | Excludes account archives, `session.json`, browser profiles and device state |

Local data created at runtime (never uploaded):

| Path | Contents |
| --- | --- |
| `session.json` | Your pasted Session file, read by default |
| `accounts/<email>.json` | Saved Session archive for each account |
| `profiles/<email>/` | Chrome profile for that account; `.sync.log` holds keeper events, `.watch_pid` records keeper PIDs |
| `devices.json` | Account-to-device-ID mapping |
| `bit_state.json` | BitBrowser window occupancy records |

### 4. Requirements

- Windows 10/11, Python 3.10+
- Google Chrome installed locally
- Optional: [BitBrowser](https://www.bitbrowser.cn/) for options `[3]`, `[4]`, `[10]` and BitBrowser payment management
- Python package: `pip install curl_cffi`

Optional environment variables:

| Variable | Purpose | Default |
| --- | --- | --- |
| `CHROME_PATH` | Full path to `chrome.exe` | Auto-detected from common install locations |
| `BITBROWSER_URL` | BitBrowser local API base URL | Read from BitBrowser config, else `http://127.0.0.1:54345` |
| `BITBROWSER_EXE` | BitBrowser executable path for auto-launch | Auto-detected from common install locations |
| `BITBROWSER_API_KEY` | API key for the local BitBrowser API (if enabled) | Empty |

### 5. Quick start

1. Clone the repository:

   ```bat
   git clone https://github.com/saerda8/session-login.git
   cd session-login
   ```

2. Rename `session.example.json` to `session.json`, open it with Notepad, paste the full GPT Session JSON into it, and save.

3. Double-click `start.bat`:
   - Log in with local Chrome: choose `[1]`
   - Log in with a BitBrowser window: choose `[3]`, then enter window index 1~10

To add more accounts later, repeat step 2 and choose `[1]` (or `[3]`); each account is archived automatically.

> `session.json` is listed in `.gitignore`. Keep it local after pasting a real token; do not commit or upload it.

### 6. Command line

```bat
py -3 session_login.py [options]
```

| Option | Description |
| --- | --- |
| `--session PATH_OR_JSON` | Login with a Session JSON file path or raw JSON |
| `--pick` | Choose a saved account and open the browser |
| `--browser chrome\|bit` | Browser type, default `chrome` |
| `--bit-seq N` | BitBrowser window index (1~10) |
| `--status` | Show all accounts and Chrome / BitBrowser occupancy |
| `--list` | List saved accounts |
| `--bit-list` | List all BitBrowser windows |
| `--logout ACCOUNT` | Log out and clear the Chrome profile of an account (archive kept) |
| `--bit-logout N` | Log out and clear the BitBrowser window with index N |
| `--delete ACCOUNT` | Delete an account archive, Chrome profile and related BitBrowser state |
| `--clean-legacy` | Remove leftover legacy profile directories |

Examples:

```bat
rem Log in with session.json in local Chrome
py -3 session_login.py --session session.json

rem Log in with session.json in BitBrowser window 3
py -3 session_login.py --session session.json --browser bit --bit-seq 3

rem Pick a saved account and open it in BitBrowser window 2
py -3 session_login.py --pick --browser bit --bit-seq 2

rem Show accounts and occupancy
py -3 session_login.py --status

rem Log out / delete an account
py -3 session_login.py --logout user@example.com
py -3 session_login.py --delete user@example.com
```

With `--browser bit` and no `--bit-seq`, the tool lists BitBrowser windows and asks for an index interactively.

### 7. Interactive menu

| Option | Action |
| --- | --- |
| `[1]` | Read `session.json` → open in local Chrome; if the archived token is expired but this machine already has a valid login for that account, the existing window is opened instead |
| `[2]` | Pick a saved account → open in local Chrome |
| `[3]` | Read `session.json` → pick a BitBrowser window (1~10) and open |
| `[4]` | Pick a saved account → pick a BitBrowser window (1~10) and open |
| `[5]` | Overview: saved accounts, Chrome / BitBrowser occupancy tags, live BitBrowser window status |
| `[6]` | Clear login state and cache only (`[1]` for a Chrome profile, `[2]` for a BitBrowser window); archives are kept |
| `[7]` | Permanently delete one account (archive + Chrome profile + related BitBrowser state); type `y` to confirm |
| `[8]` | Delete all saved accounts and legacy leftovers; type `yes` to confirm |
| `[9]` | Check every saved account's token for expiry or invalidity; optionally delete invalid accounts in one step |
| `[10]` | Generate checkout links: pick account → BitBrowser window → tier (Plus / Pro 100 / Pro 200 / Pro 500 / all), prints official checkout URLs |
| `[11]` | Payment methods: list / set default / add card / sync defaults / remove card |
| `[0]` | Exit the tool |

- Every submenu returns to the previous page on `0` or empty Enter; only `[0]` on the main menu exits.
- When choosing an account, you can enter either the list index or the account email.

### 8. Payment methods (`[11]`)

First choose the account, then:

- `[1]` Manage via local Chrome (list / set default / remove / add card)
- `[2]` Manage via a BitBrowser window (same, choose the window index first)
- `[3]` Add a new card (choose local Chrome or a BitBrowser window)
- `[0]` Back

**List cards** — shows brand, last four digits, whether the card is the default, and the reason a card is protected from removal (for example a protected default card or the auto-reload card).

**Set default card (`[1]`)** — enter the card index and confirm with `y`. Mirrors the official flow in two steps: sets the subscription default first, then the credit-purchase default only if the first step succeeded. Cookie tokens are synced back to the archive afterwards.

**Remove a card (`[2]`)** — only cards allowed by the official rules are listed; enter the index and confirm. The removal is verified by re-reading the list. Protected cards:

- Primary default card
- Subscription default (`default_payment_methods.subscription`)
- Credit-purchase default (`default_payment_methods.credit_purchase`)
- Auto-reload card (also protected while auto-reload state is unresolved)

If the message says there is no removable card and defaults are out of sync, run `[4]` first.

**Add a card (`[3]`)** — choose local Chrome or a BitBrowser window, then fill the official Stripe card form mounted inside the logged-in page:

| Field | Input |
| --- | --- |
| Card number | Spaces or dashes are stripped automatically; validated before continuing |
| Expiry | `MM/YY` or `MM/YYYY`, e.g. `02/30` |
| CVC | 3 or 4 digits; input is hidden |
| Cardholder name | As printed on the card |
| Billing street | e.g. `123 Main St` |
| Billing city | e.g. `Dover` |
| State / province | Two-letter code for US, e.g. `DE` |
| Postal code | e.g. `19801` |
| Country | Two-letter code, e.g. `US`, `GB`, `JP` |

Input rules:

- All fields are required; a wrong value only re-asks that one field.
- `Ctrl+C` interrupts only the current input; type `q` to exit the add-card flow.
- A review screen shows only the last four digits, then offers: `[1]` add, `[2]` add and set as default, `[3]` re-enter, `[0]` cancel.
- After submission, the card list is re-read up to three times to confirm the new card's last four digits. On failure, the tool shows the Stripe error code, the related field, and whether the current window route country differs from the billing country.

Card data is only used in process memory and the local browser page; it is never written to logs, archives, or browser local storage.

**Sync defaults (`[4]`)** — aligns the subscription and credit-purchase defaults to the current primary default card. Requests are only sent for usages that differ; afterwards the list is re-checked and newly unlocked cards are reported.

**Recommended card replacement order**

1. Add the new card and set it as default (either during add or via `[1]`).
2. Confirm the new card is the primary default.
3. If an old card is still protected, run `[4]` to sync defaults.
4. Go back to `[2]` and remove the old card.

### 9. Token keeper and login-loss protection

- **Always on**: opening a Chrome profile or BitBrowser window through this tool starts an independent background keeper for that account.
- **Local read-back**: reads the token from local cookie chunks only and writes changes back to `accounts/<email>.json`.
- **Read-only sync on payment pages**: while a window sits on `/checkout`, `/payments`, or `pay.openai.com`, the keeper only reads the latest token from local cookies and writes it to the archive — no script injection, reload, navigation, network call, or miss counting. Tokens rotated when an order is created stay in sync, so reopening never overwrites fresh cookies with an old token.
- **Recovery**: after a previously detected login disappears 3 times in a row, it rewrites credentials in place using the archived token and reloads; if that fails, it triggers in-window re-authorization. At most two attempts each per window session.
- **Logout guard**: injects a page script that blocks logout API calls and redirects logout routes back to the homepage after saving the current token.
- **Non-intrusive**: never calls `/api/auth/session` (each call re-signs the session cookie and can invalidate a token in active use), never injects scripts into checkout or payment pages, and never pulls an `auth.openai.com` page back to the homepage while a payment page is open in the window.
- **Token cache**: one access token per operation round, reused while the JWT has more than 120 seconds left, refreshed once on 401; cookie tokens are written back after every in-page action.
- **Logs**: keeper events, the pre-open read-only validation result (valid/invalid with reason), and the first post-open expiry timestamp are written to `profiles/<email>/.sync.log` with no tokens or card data, so you can tell whether the Session was already invalid before opening.

If login is completely lost and the archived token is also invalid, the tool asks you to sign in manually once in the window; reopen the account with this tool afterwards and archiving plus the keeper continue as before.

### 10. Security & privacy

- Account archives live in `accounts/`, Chrome profiles in `profiles/`, device mappings in `devices.json`, window records in `bit_state.json`, and the default Session in `session.json`; all are excluded by `.gitignore`.
- Card numbers and CVC are never written to logs, archives, or browser local storage and are not echoed in the UI (only brand and last four digits are shown; CVC input is hidden).
- Payment data is submitted only from the local logged-in page through the official endpoints.
- Public test data uses only Stripe's official test card number (`4242…`) and placeholder last-four values; no real accounts, card numbers, or tokens are included.

### 11. FAQ

**Chrome not found?**
Install Chrome, or set `CHROME_PATH` to the full path of `chrome.exe`.

**BitBrowser not running or local API not ready?**
Open BitBrowser and sign in to the client first. The local API defaults to `http://127.0.0.1:54345`; if the port was changed in BitBrowser settings, the tool reads the client config first. You can also set `BITBROWSER_URL`.

**Option `[1]` says the Session is empty or has no sessionToken?**
Make sure `session.json` sits next to `session_login.py` and contains the full Session JSON, not the empty template or a file missing `sessionToken`.

**An old card is not listed as removable?**
It is still the default for some usage, or it is the auto-reload card, which is protected by the official rules. Set a new card as default, run `[4]` to sync defaults, then remove the old card.

**Card addition failed — what to check?**
The output shows the error code, the related field, and the current route country. A common cause is a billing country that differs from the window's route country, or card details that differ from the issuer's records. Fix and retry.

**Does the keeper stay alive after closing the CLI window?**
Yes. It runs as an independent background process, exits about 80 seconds after the browser window closes, and is replaced the next time the same account is opened with this tool.

**Moving to another computer or reinstalling?**
Copy `session.json` (or the files in `accounts/`) to the same folder on the new machine. The `profiles/` directory and `devices.json` stay on the old machine; re-importing rebuilds them.

**Does this tool upload my data anywhere?**
No. Account archives, tokens, and card data stay on your machine. Only the login, payment-method, and checkout-link operations themselves contact the corresponding websites.

### 12. Disclaimer

This tool is for managing your own accounts and local browser environments. You are responsible for complying with ChatGPT / Stripe terms of service and applicable laws. Use at your own risk.
