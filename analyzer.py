#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
登录密码加密方式分析器。

输入：抓到的网络请求（CDP Network 事件）+ 页面 JS 源码。
输出：结构化的加密方式判定 + 证据 + 整改建议。

判定分两条证据链：
  1. 数据包证据：登录 POST 的请求体 / URL 参数中，密码字段的值长什么样
     （明文 / Base64 / MD5 / SHA 系列 / 其它固定长度 Hex / 看起来像密文）。
  2. 代码证据：页面 JS 中调用了哪种加密 API
     （CryptoJS.AES / RSA.setPublicKey / md5() / sha256() / JSEncrypt /
      sm2/sm3/sm4 / btoa / 自定义混淆等）。

两条证据合并给出结论，并标注置信度与风险。
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, unquote, urlparse


# --------------------------------------------------------------------------- #
# 数据结构
# --------------------------------------------------------------------------- #

@dataclass
class RequestRecord:
    """一条被抓取的 HTTP 请求。"""
    request_id: str
    method: str
    url: str
    status: Optional[int] = None
    mime_type: str = ""
    post_data: str = ""                       # 原始请求体
    headers: Dict[str, str] = field(default_factory=dict)
    parsed_params: Dict[str, str] = field(default_factory=dict)  # 表单/JSON 键值对
    is_login: bool = False
    password_field: str = ""
    password_value: str = ""
    encoding: str = ""                 # 请求体整体编码方式，如 "Base64(JSON 整体编码)"


@dataclass
class Finding:
    """一条分析发现。"""
    category: str          # packet / code / transport
    name: str              # 发现名称
    detail: str            # 说明
    confidence: str        # high / medium / low
    evidence: str = ""     # 原始证据片段


@dataclass
class AnalysisResult:
    verdict: str                       # 最终结论（一句话）
    risk_level: str                    # 高 / 中 / 低
    risk_detail: str
    encryption_methods: List[str]      # 识别出的加密方式列表
    transport_security: str            # HTTPS / HTTP 及说明
    findings: List[Finding]
    recommendation: str                # 整改建议
    login_request: Optional[RequestRecord] = None


# --------------------------------------------------------------------------- #
# 辅助函数
# --------------------------------------------------------------------------- #

PASSWORD_KEYS = {
    "password", "passwd", "pwd", "pass", "pass_word", "userpassword",
    "userpwd", "loginpwd", "loginpassword", "password1", "password2",
    "newpassword", "oldpassword", "psw", "pw", "secret", "passwd1",
    "j_password", "passwordfield", "txtpassword", "pwd1", "pwd2",
    "密码", "登录密码",
}
USERNAME_KEYS = {
    "username", "user", "account", "loginname", "login", "uid", "userid",
    "email", "j_username", "txtusername", "uname", "用户名", "账号",
}

LOGIN_HINT_WORDS = ("login", "signin", "sign_in", "auth", "logon", "denglu",
                    "登录", "登陆", "validate", "checkuser", "sso")


def _norm_key(key: str) -> str:
    """把字段名归一化，便于匹配（去掉常见前缀/分隔符并小写）。"""
    k = key.strip().lower()
    k = re.sub(r"[^a-z0-9\u4e00-\u9fff]", "", k)
    for prefix in ("txt", "input", "j", "frm", "form", "id", "usr", "user"):
        if k.startswith(prefix) and len(k) > len(prefix) + 2:
            # 只在去掉前缀后仍像密码字段名时才去
            tail = k[len(prefix):]
            if tail in PASSWORD_KEYS or "pass" in tail or "pwd" in tail or "psw" in tail:
                k = tail
    return k


def _is_password_key(key: str) -> bool:
    nk = _norm_key(key)
    if nk in PASSWORD_KEYS:
        return True
    return any(p in nk for p in ("password", "passwd", "pwd", "psw", "pass", "密码"))


def _is_username_key(key: str) -> bool:
    nk = _norm_key(key)
    if nk in USERNAME_KEYS:
        return True
    return any(p in nk for p in ("username", "userid", "account", "loginname", "uname", "用户名", "账号"))


def _looks_like_login(url: str, params: Dict[str, str]) -> bool:
    path = urlparse(url).path.lower()
    if any(w in path for w in LOGIN_HINT_WORDS):
        return True
    keys = {_norm_key(k) for k in params}
    return any(_is_password_key(k) for k in keys)


def parse_post_data(post_data: str, content_type: str, method: str, url: str) -> Dict[str, str]:
    """把请求体解析成键值对字典。"""
    result: Dict[str, str] = {}
    if not post_data:
        # GET 请求从 URL query 取
        qs = parse_qs(urlparse(url).query, keep_blank_values=True)
        for k, v in qs.items():
            result[k] = v[-1]
        return result

    ct = content_type.lower()
    data = post_data.strip()

    # 新增：整个请求体是 Base64(JSON) 的情况（如 eyJ1c2VybmFtZSI6...，
    # 解码后为 {"username":"admin","password":"123456"}）。
    # 先把 data 里的非 Base64 尾随字符（如下一条请求的起始）截掉。
    m = re.match(r"^([A-Za-z0-9+/]+={0,2})", data)
    if m:
        candidate = m.group(1)
        if len(candidate) >= 8 and len(candidate) % 4 == 0:
            try:
                decoded = base64.b64decode(candidate, validate=True).decode("utf-8")
                obj = json.loads(decoded)
                if isinstance(obj, dict) and any(_is_password_key(k) for k in obj):
                    result["_encoding"] = "Base64(JSON 整体编码)"
                    for k, v in obj.items():
                        result[str(k)] = str(v)
                    # 保留原文，便于报告展示
                    result["_raw_body"] = candidate
                    return result
            except Exception:
                pass

    if "application/json" in ct or data.startswith("{") or data.startswith("["):
        try:
            obj = json.loads(data)
            if isinstance(obj, dict):
                for k, v in obj.items():
                    result[str(k)] = str(v)
            return result
        except Exception:
            pass

    if "application/x-www-form-urlencoded" in ct or "=" in data:
        # 可能是被整体加密成一个参数（如 u=加密串），也可能是普通表单
        pairs = parse_qs(data, keep_blank_values=True)
        for k, v in pairs.items():
            result[unquote(k)] = v[-1]
        return result

    if "multipart/form-data" in ct:
        # 简单解析 multipart
        for m in re.finditer(r'name="([^"]+)"\r?\n\r?\n(.*?)\r?\n--', data, re.S):
            result[m.group(1)] = m.group(2).strip()
        return result

    return result


def extract_password(params: Dict[str, str]) -> Tuple[str, str]:
    """返回 (字段名, 字段值)。"""
    for k, v in params.items():
        if _is_password_key(k):
            return k, v
    return "", ""


# --------------------------------------------------------------------------- #
# 值特征识别
# --------------------------------------------------------------------------- #

HEX32_RE = re.compile(r"^[0-9a-fA-F]{32}$")
HEX40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
HEX48_RE = re.compile(r"^[0-9a-fA-F]{48}$")
HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
HEX128_RE = re.compile(r"^[0-9a-fA-F]{128}$")
BASE64_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")
BCRYPT_RE = re.compile(r"^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$")


def _entropy(s: str) -> float:
    import math
    if not s:
        return 0.0
    from collections import Counter
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in Counter(s).values())


def classify_value(value: str, field_name: str = "") -> Tuple[str, str, Finding]:
    """
    识别单个密码值的编码/加密方式。
    返回 (方式名称, 置信度, Finding)。
    """
    v = value.strip()
    raw_len = len(v)

    if not v:
        return "空值", "high", Finding("packet", "密码字段为空", "抓到的密码字段值为空，请确认是否抓取到了登录提交动作。", "high")

    # --- bcrypt / 其它带盐哈希（一般是服务端返回，这里少见） ---
    if BCRYPT_RE.match(v):
        return "bcrypt", "high", Finding(
            "packet", "bcrypt 哈希", "密码值符合 bcrypt 格式（$2a$/$2b$/$2y$ + 代价因子 + 53 字符盐哈希）。",
            "high", f"{field_name}={v[:30]}...")

    # --- 固定长度十六进制：MD5 / SHA1 / SHA256 / SHA512 / SM3 ---
    if HEX32_RE.match(v):
        return "MD5（32位十六进制）", "high", Finding(
            "packet", "MD5 摘要", "密码值恰好为 32 位十六进制，符合 MD5 摘要特征。MD5 已被证明不安全（可碰撞、可彩虹表破解），一般不认为满足密码传输保护要求。",
            "high", f"{field_name}={v}")
    if HEX40_RE.match(v):
        return "SHA-1（40位十六进制）", "high", Finding(
            "packet", "SHA-1 摘要", "密码值恰好为 40 位十六进制，符合 SHA-1 摘要特征。SHA-1 安全性已不足，不建议用于密码保护。",
            "high", f"{field_name}={v}")
    if HEX64_RE.match(v):
        # 可能是 SHA-256 或 SM3，两者都是 64 位 hex，需结合 JS 证据区分
        return "SHA-256 或 SM3（64位十六进制）", "high", Finding(
            "packet", "SHA-256/SM3 摘要", "密码值为 64 位十六进制，符合 SHA-256 或国密 SM3 摘要特征（两者长度相同，需结合页面 JS 证据进一步区分）。",
            "high", f"{field_name}={v}")
    if HEX128_RE.match(v):
        return "SHA-512（128位十六进制）", "high", Finding(
            "packet", "SHA-512 摘要", "密码值为 128 位十六进制，符合 SHA-512 摘要特征。",
            "high", f"{field_name}={v[:64]}...")
    if HEX48_RE.match(v):
        return "SHA-384 / SHA3-384（48字节十六进制）", "medium", Finding(
            "packet", "SHA-384 类摘要", "密码值为 96 位十六进制（48 字节），符合 SHA-384 类摘要特征。",
            "medium", f"{field_name}={v[:48]}...")

    # --- RSA 密文：通常 >= 128 字节，Base64 且高熵 ---
    if len(v) >= 172 and BASE64_RE.match(v):
        try:
            decoded = base64.b64decode(v, validate=True)
            if len(decoded) in (128, 256, 384, 512):
                bits = len(decoded) * 8
                return f"RSA-{bits} 公钥加密（Base64 密文）", "high", Finding(
                    "packet", f"RSA-{bits} 密文",
                    f"密码值为 Base64 编码的 {len(decoded)} 字节数据，正好对应 RSA-{bits} 密文块长度，属于非对称加密传输。",
                    "high", f"{field_name}={v[:50]}...（Base64 解码后 {len(decoded)} 字节）")
        except Exception:
            pass

    # --- Base64 编码（解码后看清文/哈希） ---
    if BASE64_RE.match(v) and len(v) % 4 == 0:
        try:
            decoded = base64.b64decode(v, validate=True)
            # 检查解码结果
            try:
                text = decoded.decode("utf-8")
                printable = all(ch.isprintable() for ch in text)
            except UnicodeDecodeError:
                text = ""
                printable = False

            if printable and text:
                # 解码后是文本：可能是 Base64(明文) 或 Base64(MD5 hex串)
                if re.fullmatch(r"[0-9a-fA-F]{32}", text):
                    return "MD5 后再 Base64", "high", Finding(
                        "packet", "MD5 + Base64", "密码值 Base64 解码后为 32 位十六进制字符串，即先做 MD5 再 Base64 编码。",
                        "high", f"{field_name}={v} → 解码后={text}")
                if len(text) <= 64:
                    return "Base64 编码（疑似明文或简单编码）", "medium", Finding(
                        "packet", "Base64 编码",
                        "密码值为 Base64 编码，解码后为可读短文本。Base64 只是编码不是加密，等同于明文传输。",
                        "medium", f"{field_name}={v} → 解码后={text}")
            # 解码后是二进制且长度像 AES 分组
            if len(decoded) % 16 == 0 and len(decoded) >= 16 and _entropy(v) > 3.5:
                return "AES / 分组加密（Base64 密文）", "medium", Finding(
                    "packet", "疑似 AES 密文",
                    f"密码值为 Base64 编码的二进制数据，长度 {len(decoded)} 字节且为 16 字节分组的整数倍，高熵，符合 AES/分组加密特征。",
                    "medium", f"{field_name}={v[:50]}...（解码后 {len(decoded)} 字节）")
        except Exception:
            pass

    # --- AES/分组加密的 Hex 形式（高熵十六进制长串，非标准哈希长度） ---
    # 注意：要放在"明文"判断之前，否则 60 位、61 位这类非 16 倍数的 hex 密文会被误判为明文。
    if re.fullmatch(r"[0-9a-fA-F]+", v) and raw_len >= 24 and raw_len not in (32, 40, 64, 96, 128):
        if _entropy(v) > 3.2:
            return "AES / 分组加密（Hex 密文）", "medium", Finding(
                "packet", "疑似 AES 密文（Hex）",
                f"密码值为 {raw_len} 位高熵十六进制字符串，非标准哈希长度，符合 AES/分组加密的 Hex 输出特征。",
                "medium", f"{field_name}={v[:50]}...")

    # --- RSA 大整数十进制 ---
    if v.isdigit() and raw_len >= 40:
        return "RSA 密文（十进制大整数）", "medium", Finding(
            "packet", "疑似 RSA 密文（十进制）", "密码值为很长的十进制大整数，符合部分 RSA 实现的十进制密文输出。",
            "medium", f"{field_name}={v[:40]}...")

    # --- 看起来就是明文 ---
    if raw_len <= 64:
        return "明文（未加密）", "high", Finding(
            "packet", "密码疑似明文传输",
            "密码值为可读短文本，未观察到任何哈希、编码或加密特征。属于明文传输，属于高风险项。",
            "high", f"{field_name}={v if len(v) <= 20 else v[:20] + '...'}")

    # --- 其它高熵长串 ---
    if _entropy(v) > 4.0:
        return "未知加密/混淆（高熵字符串）", "low", Finding(
            "packet", "未知高熵字符串", "密码值为高熵长字符串，无法仅凭值确定算法，需结合页面 JS 代码判断。",
            "low", f"{field_name}={v[:60]}...")

    return "无法确定", "low", Finding(
        "packet", "无法从值确定加密方式", "密码值特征不明显，需结合页面 JS 代码判断。", "low", f"{field_name}={v[:60]}")


# --------------------------------------------------------------------------- #
# JS 源码指纹识别
# --------------------------------------------------------------------------- #

JS_SIGNATURES: List[Tuple[str, str, str, str]] = [
    # (正则, 名称, 置信度, 说明)
    (r"CryptoJS\.AES|CryptoJS\[['\"]AES|new\s+AES\(| AES\.encrypt", "AES 对称加密（CryptoJS）", "high",
     "页面引用了 CryptoJS 的 AES 加密，密码可能在前端用 AES 加密后再提交。需确认密钥是否硬编码在前端（硬编码密钥会使加密形同虚设）。"),
    (r"JSEncrypt|setPublicKey|RSAUtils|encryptLong|pkcs1padding|jsencrypt\.min", "RSA 公钥加密", "high",
     "页面使用了 RSA 前端公钥加密（JSEncrypt 等）。这是较常见的密码传输保护方式，但需确认：① 是否为真随机 padding；② 私钥是否仅服务端持有；③ 是否配合 HTTPS。"),
    (r"CryptoJS\.MD5|md5\(|hex_md5|MD5\(|md5\.min\.js", "MD5 摘要", "high",
     "页面使用 MD5 处理密码。MD5 抗碰撞已破，且不加盐的 MD5 可被彩虹表还原，不满足强密码保护要求。"),
    (r"CryptoJS\.SHA256|sha256\(|SHA256\(|sha256\.min\.js|js-sha256", "SHA-256 摘要", "high",
     "页面使用 SHA-256 处理密码。SHA-256 本身安全，但若无盐、无密钥且仅在前端计算，仍可能被重放。"),
    (r"sha1\(|SHA1\(|hex_sha1|CryptoJS\.SHA1", "SHA-1 摘要", "high",
     "页面使用 SHA-1，安全性已不足。"),
    (r"sm3\(|SM3\(|sm3\.digest|new\s+SM3|国密.{0,6}sm3|sm3\.min\.js|js-sm3", "国密 SM3 摘要", "high",
     "页面使用了国密 SM3 摘要算法。SM3 输出为 64 位十六进制（与 SHA-256 长度相同，仅凭密文值无法区分，此处由页面 JS 代码确认）。SM3 符合国内密码应用要求。"),
    (r"sm2\(|SM2\(|new\s+SM2|sm2\.encrypt|sm2\.sign|国密.{0,6}sm2|sm2\.min\.js", "国密 SM2 非对称加密", "high",
     "页面使用了国密 SM2 非对称加密（基于椭圆曲线）。SM2 安全性高且符合国内密码应用要求，需确认公钥/私钥管理方式。"),
    (r"sm4\(|SM4\(|new\s+SM4|sm4\.encrypt|国密.{0,6}sm4|sm4\.min\.js", "国密 SM4 对称加密", "high",
     "页面使用了国密 SM4 对称加密（分组长度 128 位）。需注意密钥管理，避免前端硬编码密钥。"),
    (r"btoa\(|atob\(|Base64\.encode|base64encode", "Base64 编码", "medium",
     "页面使用 Base64 编解码。Base64 只是编码，不是加密，不能作为密码保护手段。"),
    (r"(?:^|[^A-Za-z])(?:new\s+)?DES\.encrypt|TripleDES\.encrypt|CryptoJS\.DES", "DES / 3DES 加密", "high",
     "页面使用 DES/3DES。DES 已被破解，3DES 也逐渐淘汰，不推荐用于密码保护。"),
    (r"AES\.encrypt|CBC|ECB|padding|Pkcs7|iv\s*[:=]", "分组加密模式参数", "low",
     "页面出现分组加密模式（CBC/ECB/PKCS7/IV 等）相关代码，佐证使用了对称加密。注意 ECB 模式不安全。"),
]


def analyze_js(js_sources: List[Dict[str, str]]) -> List[Finding]:
    """扫描 JS 源码，返回代码证据发现列表。"""
    findings: List[Finding] = []
    seen = set()

    # 识别第三方库，避免把库自带的算法误判为页面实际使用的算法。
    # 注意：不能因为"单行压缩"就过滤 —— 现代 SPA（Vue/React）的第一方业务代码
    # 本身就是压缩成单行的，加密逻辑（如硬编码密钥）恰恰藏在这些文件里。
    def is_vendor(url: str, code: str) -> bool:
        u = url.lower()
        # 注意：不能因为 URL 里含 jquery/crypto-js 等字样就过滤 —— 第一方页面
        # 也可能叫 jquery.login.js / crypto-js-util.js 之类，里面恰恰有业务加密逻辑。
        # 只有明确的 CDN / node_modules 路径，或"体积巨大 + 全是库定义"才当第三方库。
        cdn_paths = ("cdn.", "cdnjs", "unpkg.com", "jsdelivr", "/node_modules/", "/vendor/")
        if any(tag in u for tag in cdn_paths):
            return True
        # 体积巨大（>200KB）且没有明确业务证据的，视为库文件
        if len(code) > 200000 and not strong_business_evidence(code):
            return True
        return False

    # 含任何加密函数调用/密钥硬编码证据的代码强制保留
    def strong_business_evidence(code: str) -> bool:
        return bool(re.search(
            r"(AES\.encrypt|CryptoJS\.\w+|hex_md5|hex_sha1|JSEncrypt|setPublicKey|"
            r"sm2|sm3|sm4|\.parse\(['\"][A-Za-z0-9+/=]{8,64}['\"])",
            code, re.I))

    first_party = [s for s in js_sources
                   if (not is_vendor(s.get("url", ""), s.get("code", ""))) or strong_business_evidence(s.get("code", ""))]

    for src in first_party:
        url = src.get("url", "")
        code = src.get("code", "")
        if not code:
            continue
        # 跳过明显是第三方库但无密码相关代码的海量文件？——先都扫，命中才记录
        for pattern, name, conf, desc in JS_SIGNATURES:
            if name in seen:
                continue
            if re.search(pattern, code):
                seen.add(name)
                findings.append(Finding(
                    "code", f"JS 中发现：{name}", desc, conf,
                    evidence=f"来源: {url[-120:]}" if url else "来源: 内联脚本",
                ))

    # 精确识别 CryptoJS 硬编码密钥 / IV + 加密模式（关键证据）
    # 典型：CryptoJS.enc.Utf8.parse("0123456789abcdef") 作 key，配合 AES.encrypt + CBC/PKCS7
    for src in first_party:
        code = src.get("code", "")
        url = src.get("url", "")
        if not code:
            continue
        # 提取所有 Utf8.parse("...") 的字面量（多为 key/iv）
        parses = re.findall(r"\.parse\(['\"]([A-Za-z0-9+/=_\-]{8,64})['\"]\)", code)
        # 提取加密模式与 padding
        mode_m = re.search(r"mode\s*:\s*[\w.]*mode\.(CBC|ECB|CFB|OFB|CTR)", code, re.I)
        pad_m = re.search(r"padding\s*:\s*[\w.]*pad\.(Pkcs7|Iso97971|AnsiX923|Iso10126|ZeroPadding|NoPadding)", code, re.I)
        has_aes = bool(re.search(r"AES\.encrypt|\bAES\b", code))
        if has_aes and parses:
            key_iv = ", ".join(f'"{p}"' for p in parses[:6])
            mode = mode_m.group(1) if mode_m else "未知"
            padding = pad_m.group(1) if pad_m else "未知"
            findings.append(Finding(
                "code", "AES 加密密钥/IV 硬编码在前端（高危）",
                f"页面 JS 中发现 AES 加密，且密钥/IV 疑似硬编码为 {key_iv}，加密模式 {mode}，填充 {padding}。"
                "密钥与 IV 直接写在前端代码中，任何访问者都能获取，可离线解密或伪造加密密码，加密保护形同虚设。",
                "high", evidence=f"来源: {url[-120:] if url else '内联脚本'}; parse字面量: {key_iv}",
            ))
            break

    # 兜底：其它形式的硬编码密钥信号
    # 注意：RSA/SM2 公钥本来就是公开的，写在 front-end 是正常设计，不算漏洞；
    # 只有对称算法（AES/DES/SM4）的密钥/IV 硬编码才构成"加密形同虚设"。
    if not any("硬编码" in f.name for f in findings):
        for src in first_party:
            code = src.get("code", "")
            url = src.get("url", "")
            # 排除纯公钥场景
            only_public = bool(re.search(r"setPublicKey|RSA\b|SM2\b", code)) and \
                          not re.search(r"AES\.encrypt|SM4\.encrypt|DES\.encrypt|aesKey|secretKey", code, re.I)
            if only_public:
                findings.append(Finding(
                    "code", "RSA/SM2 公钥加密（公钥公开属正常设计）",
                    "页面使用非对称加密（RSA/SM2）。公钥可公开分发，前端硬编码公钥本身不构成漏洞；"
                    "安全性取决于私钥保管（应在服务端）与填充方式。",
                    "medium", evidence=f"来源: {url[-120:]}" if url else "来源: 内联脚本",
                ))
                break
            if re.search(r"(secretKey|aesKey|privateKey|encryptKey|密钥)", code, re.I) and \
               re.search(r"(AES|DES|SM4|TripleDES)\.(encrypt|decrypt)", code) and \
               re.search(r"(enc\.Utf8\.parse|enc\.Hex\.parse)\(['\"][A-Za-z0-9+/=]{8,64}['\"]\)", code):
                # 三个条件同时满足：提到密钥 + 有对称加密调用 + 有密钥字面量
                findings.append(Finding(
                    "code", "疑似前端硬编码对称密钥",
                    "页面 JS 中同时存在对称加密调用（AES/DES/SM4）、密钥相关变量与密钥字面量，密钥疑似硬编码在前端。"
                    "攻击者可直接取出解密或伪造请求，加密形同虚设。",
                    "high", evidence=f"来源: {url[-120:]}" if url else "来源: 内联脚本",
                ))
                break

    return findings


# --------------------------------------------------------------------------- #
# 主分析流程
# --------------------------------------------------------------------------- #

def analyze(requests: List[RequestRecord], js_sources: List[Dict[str, str]],
            page_url: str) -> AnalysisResult:
    """对抓取结果做整体分析，返回最终结论。"""
    findings: List[Finding] = []
    methods: List[str] = []

    # --- 1. 传输层 ---
    scheme = urlparse(page_url).scheme.lower()
    if scheme == "https":
        transport = "HTTPS 加密传输（传输通道安全）"
        findings.append(Finding("transport", "使用 HTTPS", "登录页面通过 HTTPS 提供，传输通道已加密。但仍需检查密码字段本身是否在应用层加密/哈希。", "high", page_url))
    elif scheme == "http":
        transport = "HTTP 明文传输（高风险）"
        findings.append(Finding("transport", "使用 HTTP 明文传输",
                                "登录页面通过 HTTP 提供，传输通道未加密，存在被嗅探/篡改风险，属于高风险项。", "high", page_url))
    else:
        transport = f"未知协议（{scheme or '无'}）"

    # --- 2. 找出登录请求 ---
    # 优先选带非空密码值的登录请求；避免因为挑到一条空密码的请求而误判"未捕获"
    login_req: Optional[RequestRecord] = None
    for r in requests:
        if r.is_login and r.password_value:
            login_req = r
            break
    if login_req is None:
        for r in requests:
            if r.password_value:
                login_req = r
                break
    if login_req is None:
        # 再退一步：任一带密码字段名的登录请求（即使值为空，也能佐证存在密码字段）
        for r in requests:
            if r.is_login or r.password_field:
                login_req = r
                break

    # --- 3. 数据包分析 ---
    packet_method = ""
    if login_req and login_req.password_value:
        name, conf, f = classify_value(login_req.password_value, login_req.password_field)
        packet_method = name
        if getattr(login_req, "encoding", ""):
            name = f"{login_req.encoding} → 内层 {name}"
            f = Finding(
                "packet", f"请求体整体编码：{login_req.encoding}",
                f"登录请求的整个请求体被 {login_req.encoding}。解码后提取到密码字段，内层方式为：{classify_value(login_req.password_value, login_req.password_field)[0]}。",
                "high", f"原始请求体片段: {login_req.post_data[:80]}",
            )
        methods.append(name)
        findings.append(f)

        # 如果是明文，额外看是否同时有用户名（确认这是一次真实登录）
        if "明文" in name and login_req.parsed_params:
            user_val = ""
            for k, v in login_req.parsed_params.items():
                if k.startswith("_"):
                    continue
                if _is_username_key(k):
                    user_val = v
                    break
            if user_val:
                findings.append(Finding(
                    "packet", "同时捕获到用户名字段",
                    "登录请求中同时存在用户名与密码字段，确认这是真实的登录提交数据包。",
                    "high", f"用户名={user_val[:30]}",
                ))
    else:
        findings.append(Finding(
            "packet", "未捕获到登录提交数据包",
            "本次未抓到包含密码字段的登录请求。可能原因：① 未点击登录按钮；② 登录由 AJAX/iframe 发出但未被捕获；③ 页面使用了非标准字段名。可尝试多次点击登录，或检查下方清单中是否有登录请求未识别。",
            "medium",
        ))

    # --- 4. JS 代码分析 ---
    js_findings = analyze_js(js_sources)
    findings.extend(js_findings)
    # 代码证据放前面：代码能明确算法时，应优先于密文长度推测
    for f in js_findings:
        if f.name not in methods:
            methods.insert(0, f.name.replace("JS 中发现：", ""))

    # 代码已确认 AES 时，64 位 hex 不应再被当作 SHA-256/SM3（AES 密文同样是 64 位 hex）
    code_confirms_aes = any("AES" in f.name for f in js_findings)
    if code_confirms_aes:
        methods = ["AES 密文（64位十六进制，代码佐证）" if "SHA-256 或 SM3" in m else m
                   for m in methods]

    # --- 5. 综合判定 ---
    # 去重并合并同类项：数据包与代码都指向同一算法时只保留一个
    def canonical(m: str) -> str:
        if "MD5" in m:
            return "MD5"
        if "SHA-1" in m:
            return "SHA-1"
        if "SM2" in m:
            return "SM2 非对称加密（国密）"
        if "SM4" in m:
            return "SM4 对称加密（国密）"
        if "SM3" in m:
            # 代码证据明确指出 SM3 → 保留精确名称；值证据的"SHA-256 或 SM3"保持模糊
            return "SM3 摘要（国密，代码确认）" if "代码确认" in m or "国密 SM3" in m else "SHA-256/SM3"
        if "SHA-256" in m:
            return "SHA-256"
        if "SHA-512" in m:
            return "SHA-512"
        if "RSA" in m:
            return "RSA 公钥加密"
        if "AES" in m and "分组加密模式参数" not in m:
            return "AES 加密"
        if "DES" in m:
            return "DES/3DES"
        if "整体编码" in m and "→" in m:
            return m  # 保留 "Base64(JSON 整体编码) → 内层 明文" 这类完整标签
        if "Base64" in m:
            return "Base64 编码"
        if "明文" in m:
            return "明文"
        if "bcrypt" in m:
            return "bcrypt"
        return m

    methods = list(dict.fromkeys(canonical(m) for m in methods))

    # ---- 提炼"实际使用的加密算法"（结论要点，优先级从高到低）----
    def primary_algo(ms):
        """从识别到的特征中提炼出真正用于密码保护的主算法。"""
        joined = " ".join(ms)
        if "AES" in joined:
            return "AES"
        if "RSA" in joined or "SM2" in joined:
            return "RSA" if "RSA" in joined else "SM2"
        if "SM4" in joined:
            return "SM4"
        if "bcrypt" in joined:
            return "bcrypt"
        if "SHA-512" in joined:
            return "SHA-512"
        if "SHA-256" in joined or "SM3" in joined:
            return "SM3" if "国密 SM3" in joined else "SHA-256"
        if "SHA-1" in joined:
            return "SHA-1"
        if "MD5" in joined:
            return "MD5"
        if "DES" in joined:
            return "DES/3DES"
        if "Base64" in joined:
            return "Base64"
        if "明文" in joined:
            return "明文"
        return ""

    # 从 JS 证据里提取 AES 的具体模式/密钥细节，拼成一句话
    aes_detail = ""
    key_finding = next((f for f in findings if "硬编码" in f.name and "密钥" in f.name), None)
    if key_finding:
        import re as _re
        m_mode = _re.search(r"加密模式\s*(\w+)", key_finding.detail)
        m_pad = _re.search(r"填充\s*(\w+)", key_finding.detail)
        m_keys = _re.search(r"硬编码为\s*([^，。]+)", key_finding.detail)
        parts = []
        if m_mode and m_mode.group(1) != "未知":
            parts.append(f"模式 {m_mode.group(1)}")
        if m_pad and m_pad.group(1) != "未知":
            parts.append(f"填充 {m_pad.group(1)}")
        if m_keys:
            parts.append(f"密钥/IV {m_keys.group(1)}")
        if parts:
            aes_detail = "（" + "，".join(parts) + "）"

    algo = primary_algo(methods)
    cipher_features = [m for m in methods if m not in
                       ("AES 加密", "AES 密文（64位十六进制，代码佐证）", "Base64 编码", "分组加密模式参数")]

    if not methods:
        # 分情况给出可操作的诊断，而不是笼统的"未能确定"
        n_req = len(requests)
        n_js = len([s for s in js_sources if s.get("code")])
        if n_req == 0:
            verdict = ("未能确定密码加密方式（本次未捕获到任何网络请求）\n"
                       f"诊断：请求 {n_req} 条 / JS 脚本 {n_js} 个")
            risk_detail = ("浏览器可能未成功加载页面，或【完成并分析】时页面已关闭。"
                           "请重新点击【开始抓取】，确认 Chrome 窗口已打开页面并完成登录后再分析。")
        elif login_req is None:
            verdict = (f"未能确定密码加密方式（捕获 {n_req} 条请求，但未识别到登录提交）\n"
                       f"诊断：请求 {n_req} 条 / JS 脚本 {n_js} 个 / 含密码字段的请求 0 条")
            risk_detail = ("没有抓到包含密码字段的登录请求。可能原因："
                           "① 尚未在浏览器中点击登录；② 登录由新窗口/iframe 发出未被捕获；"
                           "③ 密码字段名不常见（可在下方请求清单中人工核对）。"
                           "请在 Chrome 窗口中完成一次登录后重新点击【完成并分析】。")
        elif n_js == 0:
            verdict = (f"未能确定密码加密方式（抓到登录包但未获取到页面 JS）\n"
                       f"诊断：请求 {n_req} 条 / JS 脚本 0 个")
            risk_detail = ("抓到了登录请求，但未能获取页面 JS 代码，无法从代码层判断加密算法。"
                           "可尝试重新分析一次，或改用「抓包文件分析」模式导入 pcapng。")
        else:
            verdict = (f"未能确定密码加密方式（抓到登录包与 {n_js} 个 JS，但均无明确加密特征）\n"
                       f"诊断：请求 {n_req} 条 / JS 脚本 {n_js} 个")
            risk_detail = ("已抓到登录请求且分析了页面 JS，但未发现明文、常见哈希或加密算法特征。"
                           "可能是自定义混淆算法，建议用「保存未识别数据包」保存原始报文后人工分析。")
        risk_level = "未知"
    else:
        # 第一句：明确使用什么加密；第二句：列出检测到的特征
        if algo:
            first = f"密码使用 {algo} 加密{aes_detail}"
            if key_finding and "硬编码" in key_finding.name:
                first += "，但密钥硬编码在前端"
        else:
            first = "未能确定具体加密算法"
        feats = "、".join(methods) if methods else "无"
        verdict = f"{first}\n检测到：{feats}"

        # 重要前提：若本次没有捕获到任何登录提交，JS 里扫到的算法只是"页面里存在"，
        # 不能断言"密码就是这样加密的"。结论降级为参考信息，风险不给高风险。
        no_login_submit = (login_req is None) or (not login_req.password_value)

        # 风险判定
        strong = any(m in ("RSA",) or "RSA" in m or "SM2" in m or "SM4" in m or "AES" in m or "SHA-256" in m or "SHA-512" in m for m in methods)
        weak = any("MD5" in m or "SHA-1" in m or "明文" in m or "Base64" in m or "DES" in m for m in methods)
        # 代码层发现对称密钥前端硬编码 → 加密形同虚设，直接高风险
        hardcoded_key = bool(key_finding and "硬编码" in key_finding.name and "密钥" in key_finding.name)

        if no_login_submit and not hardcoded_key:
            # 未捕获登录提交：JS 特征仅作参考，不下高风险结论
            risk_level = "中"
            risk_detail = ("未捕获到实际的登录提交，以上算法为页面 JS 中检测到的特征，仅供参考；"
                           "请在浏览器中完成一次登录后再分析，才能确定密码的实际加密方式。")
            # 结论措辞也降级
            if algo:
                verdict = (f"页面 JS 中检测到 {algo} 加密（本次未捕获登录提交，仅供参考）\n"
                           f"检测到：{feats}")
            else:
                verdict = f"未能确定具体加密算法（本次未捕获登录提交）\n检测到：{feats}"
        elif hardcoded_key:
            risk_level = "高"
            risk_detail = ("页面 JS 中发现加密算法密钥/IV 硬编码在前端（" +
                           (key_finding.detail[:80] if key_finding else "密钥直接写在代码中") +
                           "）。攻击者可直接读取密钥解密密码或伪造请求，前端加密形同虚设，属于高风险项。")
        elif "明文" in " ".join(methods) or "Base64" in " ".join(methods):
            risk_level = "高"
            risk_detail = "密码以明文或仅 Base64 编码方式传输，等同于未加密，极易被嗅探获取，属于高风险项。"
        elif weak and not strong:
            risk_level = "中高"
            risk_detail = "使用了 MD5/SHA-1/DES 等已被证明不安全或强度不足的算法，且未发现更强的加密保护，不满足强密码保护要求。"
        elif strong and not weak:
            risk_level = "低"
            risk_detail = "使用了 RSA/AES/SHA-256/SM 系列等较强算法。但需进一步核实密钥管理（是否前端硬编码）、是否配合 HTTPS、以及是否存在重放攻击防护。"
        else:
            risk_level = "中"
            risk_detail = "同时检测到强算法与弱算法特征，需人工核实实际登录请求中使用的是哪一种，以及密钥管理方式是否合理。"

    # 传输层叠加风险
    if scheme == "http":
        risk_level = "高"
        risk_detail += "  Additionally: 页面使用 HTTP 明文通道，风险等级直接提升为高。"

    # --- 6. 建议 ---
    rec_parts = []
    if scheme == "http":
        rec_parts.append("① 立即为登录页面启用 HTTPS（TLS 1.2+），这是密码传输保护的基础。")
    if "明文" in " ".join(methods) or "Base64" in " ".join(methods):
        rec_parts.append("② 密码不得明文或仅 Base64 传输，应在传输层使用 HTTPS，并在应用层使用加盐哈希（如 bcrypt/PBKDF2）或 RSA/SM2 非对称加密。")
    if any("MD5" in m or "SHA-1" in m for m in methods):
        rec_parts.append("③ MD5/SHA-1 已不满足密码保护要求，建议改用 bcrypt、PBKDF2 或国密 SM3（加盐）。")
    if any("AES" in m for m in methods):
        rec_parts.append("④ 若使用 AES，需确认密钥未硬编码在前端 JS 中；ECB 模式不安全，应使用 CBC/GCM 并配合随机 IV。")
    if any("RSA" in m for m in methods):
        rec_parts.append("⑤ 若使用 RSA 前端加密，需确认私钥仅保存在服务端、使用 OAEP/PKCS1-v1_5 正确填充，并配合 HTTPS 防止中间人替换公钥。")
    if any("硬编码密钥" in f.name for f in js_findings):
        rec_parts.append("⑥ 发现疑似前端硬编码密钥，应改为服务端下发/密钥托管，避免密钥泄露导致加密失效。")
    if not rec_parts:
        rec_parts.append("请在测试环境中输入测试账号密码完成一次登录，以捕获真实登录数据包做进一步确认。")

    recommendation = "\n".join(rec_parts)

    return AnalysisResult(
        verdict=verdict,
        risk_level=risk_level,
        risk_detail=risk_detail,
        encryption_methods=methods,
        transport_security=transport,
        findings=findings,
        recommendation=recommendation,
        login_request=login_req,
    )


# --------------------------------------------------------------------------- #
# 报告输出
# --------------------------------------------------------------------------- #

def format_report(result: AnalysisResult, page_url: str) -> str:
    """生成可读的文本报告。"""
    lines = []
    lines.append("=" * 72)
    lines.append("登录密码加密方式检测报告")
    lines.append("=" * 72)
    lines.append(f"检测页面: {page_url}")
    lines.append(f"检测时间: {__import__('datetime').datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    lines.append(f"传输方式: {result.transport_security}")
    lines.append("")
    lines.append(f"【结论】{result.verdict}")
    lines.append(f"【风险等级】{result.risk_level}")
    lines.append(f"【风险说明】{result.risk_detail}")
    lines.append("")
    lines.append("【识别到的加密方式】")
    if result.encryption_methods:
        for i, m in enumerate(result.encryption_methods, 1):
            lines.append(f"  {i}. {m}")
    else:
        lines.append("  （无）")
    lines.append("")

    lr = result.login_request
    if lr:
        lines.append("【捕获的登录请求】")
        lines.append(f"  {lr.method} {lr.url}")
        if lr.password_field:
            val = lr.password_value
            if len(val) > 120:
                val = val[:120] + f"... (共 {len(val)} 字符)"
            lines.append(f"  密码字段: {lr.password_field} = {val}")
        lines.append("")

    lines.append("【证据明细】")
    for i, f in enumerate(result.findings, 1):
        lines.append(f"  {i}. [{f.category}/{f.confidence}] {f.name}")
        lines.append(f"     {f.detail}")
        if f.evidence:
            ev = f.evidence if len(f.evidence) < 200 else f.evidence[:200] + "..."
            lines.append(f"     证据: {ev}")
    lines.append("")
    lines.append("【安全建议 / 整改建议】")
    for line in result.recommendation.split("\n"):
        lines.append(f"  {line}")
    lines.append("=" * 72)
    return "\n".join(lines)


if __name__ == "__main__":
    # 自测
    demo = RequestRecord(
        request_id="1", method="POST", url="http://example.com/login",
        post_data="username=admin&password=e10adc3949ba59abbe56e057f20f883e",
        parsed_params={"username": "admin", "password": "e10adc3949ba59abbe56e057f20f883e"},
        is_login=True, password_field="password",
        password_value="e10adc3949ba59abbe56e057f20f883e",
    )
    r = analyze([demo], [{"url": "", "code": "CryptoJS.MD5(password)"}], "http://example.com/login")
    print(format_report(r, "http://example.com/login"))
