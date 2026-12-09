# 登录密码加密检测工具（等保测评辅助）

用于等保测评中检查 **HTTP/HTTPS 网页登录密码是否加密传输**。
输入登录页面地址，点击开始后会打开真实 Chrome 浏览器；测试人员输入测试账号密码登录后，
工具会抓取真实的登录数据包，并结合页面 JS 代码判定密码使用的加密方式，输出可直接引用的测评报告。

## 一、启动

### Windows（推荐）

**方式 A —— 直接用 Python 运行：**
1. 安装 Python 3.8+（安装时勾选 "Add Python to PATH"）。
2. 双击 **`启动工具.bat`**。首次运行会自动创建 `.venv_win` 并安装依赖（走清华镜像），稍等片刻即可。

**方式 B —— 打包成 exe（目标电脑不用装 Python）：**
1. 在 Windows 上双击 **`打包Windows.bat`**，等待打包完成。
2. 把生成的 `dist\登录加密检测工具\` **整个文件夹**拷到其它 Windows 电脑，运行里面的 `登录加密检测工具.exe` 即可。

### macOS

双击 **`启动工具.command`**（首次可能需要右键 → 打开）。首次运行会自动创建 `.venv` 并安装依赖。

### 通用命令

```bash
cd 登录加密检测工具
python gui.py          # 需先安装 websocket-client：pip install -r requirements.txt
```

浏览器使用本机已安装的 **Google Chrome 或 Microsoft Edge**，无需 ChromeDriver / Selenium。
工具会自动在 Windows 的 `C:\Program Files\Google\Chrome\Application\chrome.exe`、
`C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe` 等常见位置查找。

## 二、使用步骤

1. 在「① 目标页面」输入登录地址，例如 `https://example.com/login`。
2. 点击 **【开始抓取】**，工具会自动打开 Chrome 并加载该页面。
3. 在弹出的 Chrome 窗口中，输入 **测试账号/密码**（不要用生产密码），点击登录。
4. 回到本工具，点击 **【完成并分析】**。
5. 查看结论摘要与详细报告，点击 **【导出报告 (.txt)】** 保存。

> 若登录页在 iframe、弹出窗口，或登录请求由复杂前端框架发出，可在 Chrome 中多操作几次
> （重新登录一次），再点【完成并分析】。工具捕获的是整个浏览器标签页的所有请求。

## 三、能识别的加密方式

**数据包证据（看密码字段的值）：**

| 特征 | 判定 |
|---|---|
| 可读短文本 | 明文（未加密）—— 高风险 |
| 32 位十六进制 | MD5 |
| 40 位十六进制 | SHA-1 |
| 64 位十六进制 | SHA-256 / 国密 SM3 |
| 128 位十六进制 | SHA-512 |
| Base64 解码后是明文 | Base64 编码（等同于明文） |
| Base64 解码后 128/256 字节 | RSA-1024/2048 公钥加密 |
| Base64 解码后为 16 字节倍数、高熵 | AES/分组加密 |
| `$2a$...` 格式 | bcrypt |

**代码证据（扫描页面 JS）：**

- CryptoJS.AES / DES / MD5 / SHA256
- JSEncrypt / setPublicKey（RSA）
- 国密 SM2（非对称加密）/ SM3（摘要）/ SM4（对称加密）—— 分别精确命名
- btoa / Base64
- 前端硬编码密钥（额外风险提示）

**关于 SM3 与 SHA-256 的区分**：两者输出都是 64 位十六进制，仅凭密码值本身**无法区分**。
工具会先标记为"SHA-256 或 SM3"，再通过扫描页面 JS 中的 `sm3()`/`SM3()` 等国密调用来确认，
并在报告中注明"代码确认"。若页面 JS 被压缩混淆未能识别，会保留模糊表述，
此时建议人工抓包结合代码审计复核。

## 四、输出内容

报告包含：

- 检测页面、传输方式（HTTP/HTTPS）
- 最终结论、风险等级（高/中高/中/低/未知）与风险说明
- 识别到的加密方式列表
- 捕获的登录请求（URL、密码字段及值）
- 证据明细（分类：transport / packet / code，含置信度）
- 测评建议 / 整改建议

可直接将报告内容贴入等保测评记录（如「安全计算环境 → 身份鉴别 → 密码传输加密」项）。

## 五、注意事项与局限

- 本工具仅用于**授权范围内的等保测评/安全测试**，请勿用于未授权系统。
- 使用**测试账号**，避免泄露真实生产口令。
- 部分系统会用自定义混淆/加盐，仅凭值无法 100% 确定算法，工具会标注置信度，
  必要时请结合人工抓包（Burp/Fiddler）与代码审计复核。
- 一次会话只跟踪一个标签页；若需要多标签页，请重新抓取。
- 工具不会把数据发送到任何外部服务器，所有分析均在本机完成。

## 六、文件结构

```
登录加密检测工具/
├── 启动工具.bat         # Windows 双击启动（自动建 venv + 装依赖）
├── 启动工具.command     # macOS 双击启动（自动建 venv + 装依赖）
├── 打包Windows.bat      # Windows 下打包成独立 exe
├── requirements.txt     # Python 依赖清单
├── gui.py               # Tkinter 图形界面（字体按平台自适应）
├── browser.py           # CDP 浏览器引擎（自动查找 Chrome/Edge，抓包 + 抓 JS）
├── analyzer.py          # 加密方式识别与报告生成
├── selftest.py          # 端到端自测脚本
├── test_login.html      # 自测用登录页
├── .venv/               # macOS 内置 Python 环境（自动生成）
├── .venv_win/           # Windows 下自动生成
└── README.md            # 本文档
```

## 七、跨平台说明

代码已做以下平台适配，同一份源码可在 macOS / Windows 直接运行：

- **浏览器查找**：Windows 自动探测 Chrome/Edge 的 Program Files 与 LocalAppData 路径，macOS 探测 Applications 目录，PATH 兜底。
- **字体**：Windows 用微软雅黑 / Consolas，macOS 用苹方 / Menlo，避免中文乱码或方框。
- **进程清理**：Windows 下用 `taskkill /F /T` 连同 Chrome 子进程一起结束，避免残留占用调试端口。
- **`--no-sandbox`**：兼容受限运行环境（沙箱、无管理员权限），不影响正常功能。
