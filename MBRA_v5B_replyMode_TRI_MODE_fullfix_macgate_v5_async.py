
# === Optional dependency flags (robust definitions) ===
if '_HAS_PIL' not in globals():
    try:
        from PIL import Image as _PIL_Image  # noqa: F401
        _HAS_PIL = True
    except Exception:
        _HAS_PIL = False

if '_HAS_PDF' not in globals():
    try:
        import fitz as _fitz  # PyMuPDF  # noqa: F401
        _HAS_PDF = True
    except Exception:
        _HAS_PDF = False

if '_HAS_REQUESTS' not in globals():
    try:
        import requests  # noqa: F401
        _HAS_REQUESTS = True
    except Exception:
        _HAS_REQUESTS = False
# === end optional dependency flags ===
# -*- coding: utf-8 -*-
"""
Motherboard Repair Assistant — Azure OpenAI
v4.0.0 QA+ GK (with built-in Grounding for FP_PWR_BTN_S#)
🔥 完整修正版（整合多語系 UI：繁中 / English / 日本語 / 한국어 / Polski / Português）
🔥 修掉 __init__ 縮排錯誤、補上 auto_save_qa_json / qa_json_path 設定、KB 查詢分頁掛上去
🔥 左側「語言 / Language」與 Settings 的語言一致，會驅動整個 UI 切換
🔥 Chat 區塊、系統工具、Help、外觀、按鈕文字都會跟著語系走
"""

import os, sys, json, base64, re, datetime as dt, difflib, io, webbrowser
def resource_path(relative_path: str) -> str:
    """Get absolute path to resource (dev & PyInstaller)."""
    try:
        base_path = sys._MEIPASS  # type: ignore[attr-defined]
    except Exception:
        base_path = os.path.abspath(".")
    return os.path.join(base_path, relative_path)
from dataclasses import dataclass
from typing import List, Optional, Dict, Any, Tuple

# === Responsive helpers: ScrollableFrame for small screens ===
try:
    import tkinter as tk
    from tkinter import ttk
    class ScrollableFrame(ttk.Frame):
        def __init__(self, parent, **kw):
            super().__init__(parent, **kw)
            canvas = tk.Canvas(self, highlightthickness=0)
            vbar   = ttk.Scrollbar(self, orient="vertical", command=canvas.yview)
            self.body = ttk.Frame(canvas)
            self.body.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
            canvas.create_window((0,0), window=self.body, anchor="nw")
            canvas.configure(yscrollcommand=vbar.set)
            canvas.pack(side="left", fill="both", expand=True)
            vbar.pack(side="right", fill="y")
            # Wheel scrolling
            self.bind_all("<MouseWheel>", lambda e: canvas.yview_scroll(int(-e.delta/120), "units"))
except Exception:
    pass


# --- Azure OpenAI client optional import ---
try:
    from openai import AzureOpenAI
    _HAS_OPENAI = True
except Exception:
    AzureOpenAI = None
    _HAS_OPENAI = False


import tkinter as tk
from tkinter import ttk, filedialog, scrolledtext, messagebox, PhotoImage
# --- DNS / MAC Gate (strict) ---
import threading
import socket as _sock_dns, re, uuid
_DNS_GATE_ENABLED = True

# 允許啟用程式的網路卡 MAC 白名單
# 格式可用「00-11-22-33-44-55」、「00:11:22:33:44:55」或「001122334455」，不分大小寫。
_ALLOWED_MAC_IDS = [
    "801F021BA7D5",
    "C4-75-AB-E3-24-7A",
    "BC-F1-71-01-03-8D",
    "FC-5C-EE-F0-C7-68",
    "E4-C7-67-86-10-2D",
]

def _normalize_mac(mac: str) -> str:
    """把 MAC 字串轉成純 12 碼 16 進位（去掉 : - 等符號、轉大寫）"""
    return re.sub(r"[^0-9A-Fa-f]", "", mac or "").upper()

def _mac_allowed() -> bool:
    """檢查本機 MAC 是否在白名單中。
    優先從系統網路介面（例如 Windows 的 ipconfig /all）取得所有實體 MAC，
    若找不到再退回 uuid.getnode()。"""
    norm_list = {_normalize_mac(m) for m in _ALLOWED_MAC_IDS if _normalize_mac(m)}
    if not norm_list:
        return False

    try:
        import subprocess, platform
        system = platform.system().lower()
        output = ""

        if system.startswith("win"):
            # Windows：不依賴語系文字，直接用 MAC 位址樣式抓
            output = subprocess.check_output(["ipconfig", "/all"], encoding="utf-8", errors="ignore")
            for line in output.splitlines():
                m = re.search(r"([0-9A-Fa-f]{2}(?:-[0-9A-Fa-f]{2}){5})", line)
                if not m:
                    continue
                cand = _normalize_mac(m.group(1))
                if cand and cand in norm_list:
                    return True

        elif system == "darwin":
            # macOS: ifconfig | grep ether
            output = subprocess.check_output(["ifconfig"], encoding="utf-8", errors="ignore")
            for line in output.splitlines():
                line = line.strip()
                if line.lower().startswith("ether "):
                    cand = _normalize_mac(line.split(" ", 1)[1])
                    if cand and cand in norm_list:
                        return True
        else:
            # Linux/Unix: ip link 或 ifconfig
            try:
                output = subprocess.check_output(["ip", "link"], encoding="utf-8", errors="ignore")
                for line in output.splitlines():
                    if "link/ether" in line:
                        cand = _normalize_mac(line.split("link/ether", 1)[1].split()[0])
                        if cand and cand in norm_list:
                            return True
            except Exception:
                try:
                    output = subprocess.check_output(["ifconfig"], encoding="utf-8", errors="ignore")
                    for line in output.splitlines():
                        line = line.strip()
                        if "ether " in line.lower():
                            cand = _normalize_mac(line.split("ether", 1)[1].strip().split()[0])
                            if cand and cand in norm_list:
                                return True
                except Exception:
                    pass
    except Exception:
        # 如果任何解析錯誤，就退回 uuid.getnode()
        pass

    # 2) 退回 uuid.getnode()
    try:
        mac_int = uuid.getnode()
        mac_hex = f"{mac_int:012X}"
        if mac_hex in norm_list:
            return True
    except Exception:
        pass

    return False
def _in_corp_network():
    """回傳是否符合公司 DNS 或 MAC 白名單（任一條件成立即可）。"""
    # 1) DNS 判斷
    try:
        fqdn = _sock_dns.getfqdn() or ''
        if fqdn.lower().endswith('.advantech.corp') or fqdn.lower() == 'advantech.corp':
            return True
    except Exception:
        pass
    import os as _os
    for k in ('USERDNSDOMAIN','USERDOMAIN_FQDN'):
        v = _os.environ.get(k, '')
        if v.upper() == 'ADVANTECH.CORP':
            return True
    # 2) MAC 白名單
    try:
        if _mac_allowed():
            return True
    except Exception:
        pass
    return False


# --- Optional hidden Azure config (will NOT populate GUI) ---
AZURE_CONFIG_FROM_CODE = {
    "azure_endpoint": "",
    "azure_api_key": "",
    "azure_api_version": "",
    "azure_deployment": "gpt-4o",
}
def _effective_azure_settings(settings_obj):
    """Return a settings-like object resolved from (in order):
    hard-coded AZURE_CONFIG_FROM_CODE -> ENV -> settings_obj."""
    # 1) Code-embedded dict
    c = AZURE_CONFIG_FROM_CODE
    try:
        if isinstance(c, dict) and all(c.get(k) for k in ('azure_endpoint','azure_api_key','azure_api_version','azure_deployment')):
            class _S: pass
            s = _S()
            s.azure_endpoint    = c['azure_endpoint']
            s.azure_api_key     = c['azure_api_key']
            s.azure_api_version = c['azure_api_version']
            s.azure_deployment  = c['azure_deployment']
            return s
    except Exception:
        pass
    # 2) Environment variables fallback
    env_ep  = os.environ.get('AZURE_OPENAI_ENDPOINT') or os.environ.get('AZURE_ENDPOINT')
    env_key = os.environ.get('AZURE_OPENAI_API_KEY') or os.environ.get('AZURE_API_KEY')
    env_ver = os.environ.get('AZURE_OPENAI_API_VERSION') or os.environ.get('AZURE_API_VERSION')
    env_dep = os.environ.get('AZURE_OPENAI_DEPLOYMENT') or os.environ.get('AZURE_DEPLOYMENT')
    if env_ep and env_key and env_ver and env_dep:
        class _S: pass
        s = _S()
        s.azure_endpoint    = env_ep
        s.azure_api_key     = env_key
        s.azure_api_version = env_ver
        s.azure_deployment  = env_dep
        return s
    # 3) Fallback to existing settings object
    return settings_obj
def init_3d_button_styles(root):
    style = ttk.Style(master=root)
    try:
        style.theme_use('clam')
    except Exception:
        pass
    base_font = ('Taipei Sans TC Beta', 11, 'bold')
    style.configure('TButton', font=base_font, padding=(14, 8), borderwidth=2)
    btn_layout = [('Button.border', {'sticky': 'nswe', 'children': [
        ('Button.focus', {'sticky': 'nswe', 'children': [
            ('Button.padding', {'sticky': 'nswe', 'children': [
                ('Button.label', {'sticky': 'nswe'})
            ]})
        ]})
    ]})]

    def m(s):
        style.map(
            s,
            relief=[('pressed', 'sunken'), ('!pressed', 'raised')],
            foreground=[('disabled', 'white'), ('pressed', 'white'), ('active', 'white'), ('!disabled', 'white')],
            background=[('pressed', None), ('active', None)]
        )

    # Send (Blue)
    style.layout('Send.TButton', btn_layout)
    style.configure('Send.TButton', background='#0E7AE6', lightcolor='#4DA3FF', darkcolor='#094C8C', bordercolor='#073A6B')
    m('Send.TButton'); style.map('Send.TButton', background=[('pressed', '#0B64BF'), ('active', '#0B6FD1'), ('!active', '#0E7AE6')])

    # File (Green)
    style.layout('File.TButton', btn_layout)
    style.configure('File.TButton', background='#2EAD59', lightcolor='#6AD68C', darkcolor='#1E7A3C', bordercolor='#146930')
    m('File.TButton'); style.map('File.TButton', background=[('pressed', '#268E49'), ('active', '#279C50'), ('!active', '#2EAD59')])

    # System (Gray)
    style.layout('System.TButton', btn_layout)
    style.configure('System.TButton', background='#6C757D', lightcolor='#9AA2A8', darkcolor='#4E555B', bordercolor='#4E555B')
    m('System.TButton'); style.map('System.TButton', background=[('pressed', '#5A6268'), ('active', '#636B72'), ('!active', '#6C757D')])

    # Force (Orange)
    style.layout('Force.TButton', btn_layout)
    style.configure('Force.TButton', background='#FF8C00', lightcolor='#FFB258', darkcolor='#C76E00', bordercolor='#A75F00')
    m('Force.TButton'); style.map('Force.TButton', background=[('pressed', '#D97706'), ('active', '#EF8A00'), ('!active', '#FF8C00')])


# ========== Domain Knowledge Base (Grounding) ==========
FP_PWRBTN_TEMPLATE = """
[Domain-Knowledge • FP_PWR_BTN_S# / PWRBTN#]
🧭 診斷重點
- 低有效按鍵訊號：待機約 3.3 V（上拉至 3.3V_ALW），按下時拉至 0 V，脈衝約 50–500 ms。
- 常見失效：前面板線/按鍵短路或開路；ESD 二極體短路；上拉/串阻燒斷；走線/磁珠斷；EC/SIO 腳位損傷或未上電（3.3V_ALW/EC_RST#/RSMRST# 異常）；時序（SLP_S5#/PWR_OK/PGOOD）錯亂。

🔧 除錯步驟
1) 靜態電壓：Header 上量 FP_PWR_BTN_S# 對地應 ~3.3 V，若接近 0 V 多半短路或 ESD 壞。
2) 動態按壓：按鍵時 3.3 V→0 V（示波器最佳）；無下降＝開路/上拉壞/EC 未上電；長期為 0 V＝前段短。
3) 隔離：拔掉前面板線，短接機殼針腳測試。能開＝前面板問題；不能＝板側。
4) 被動件：ESD/串阻/上拉（~10 kΩ 至 3.3V_ALW）量阻值與短路。
5) 連續性：Header→串阻/磁珠→EC/SIO 腳量通斷；斷路飛線修復。
6) EC/SIO 供電與時序：3.3V_ALW、EC_RST#、RSMRST# 必須良好；否則按鍵無效。
7) 時序：按鍵後 SLP_S5# 應釋放→SLP_S3#/PS_ON# 動作→PWR_OK/PGOOD 正常。若 SLP_S5# 不變，回溯 EC→PCH。
8) 替代：在 EC 腳前端注入短暫低脈衝（遵守保護），判斷前段/EC 端問題。

🧠 邏輯判斷
- 待機 3.3 V ＝上拉健康；常低＝短路或 EC 腳短；按下不掉＝開路/上拉壞/EC 未上電。

🔎 參考
- 典型拓撲：Header→ESD→串阻（或磁珠）→EC/SIO 腳→PCH；上拉 10 kΩ 至 3.3V_ALW。

✅ 下一步與風險
- 先排前面板，再查 ESD/上拉；示波器量沿；動手 EC 前先確認 3.3V_ALW/RSMRST#。
"""

DOMAIN_KB = [
    {
        "keywords": ["FP_PWR_BTN_S#", "PWRBTN#", "PWR_BTN", "POWER BUTTON", "前面板開關", "電源按鈕", "EC", "SIO"],
        "payload": FP_PWRBTN_TEMPLATE
    },
]


# ========== Data Classes ==========
@dataclass
class Settings:
    azure_endpoint: str = ""
    azure_api_key: str = ""
    azure_api_version: str = ""
    azure_deployment: str = ""
    language: str = "繁體中文"
    bing_api_key: str = ""
    force_interview: bool = False
    force_full: bool = True
    start_with_interview: bool = False
    min_len_full: int = 200
    require_attachment_for_full: bool = False
    keywords_custom: str = ""
    dup_threshold: float = 0.85
    dup_streak_max: int = 3
    auto_full_after_n: int = 5
    demo_mode: bool = False
    bing_enabled: bool = False
    dark_mode: bool = False
    high_contrast: bool = False
    chatgpt_plus_quality: bool = True
    use_domain_kb: bool = False
    qa_json_path: str = "qa_log.ndjson"
    kb_suggest_on_send: bool = False


@dataclass
class UploadedFile:
    path: str
    type: str
    text_preview: str = ""
    b64_image: Optional[str] = None


POST_CODE_MAP = {
    "A2": "IDE/SATA/USB 初始化完成，準備啟動 OS。通常卡在此為 HDD/SSD 或啟動順序問題。",
    "55": "記憶體未安裝或偵測失敗（最常見）。檢查 CPU/DIMM 槽位。",
    "0D": "CPU 初始設置或微碼載入失敗。通常是 BIOS/CPU/VCCSA 異常。",
    "00": "通常為 CPU 未啟動或系統電源管理進入休眠（關機）。檢查 VCORE/PLTRST。",
    "D6": "顯示卡偵測失敗或初始化失敗。檢查 PCIe 供電及顯卡插拔。",
    "C0": "快閃記憶體/BIOS 錯誤。嘗試 BIOS Flashback。",
    "FF": "CPU 異常，或 BIOS 載入錯誤，通常為 CPU 供電或 CPU 本體故障。",
}


class RepairAssistantCore:
    def __init__(self):
        try:
            self._bind_tab_events()
        except Exception:
            pass

        # --- DNS gate: only allow network when DNS suffix/search list contains ADVANTECH.CORP ---
        # Final language apply to sync full UI
        try:
            self._apply_language_texts()
        except Exception:
            pass
        # Enforce corporate DNS gate
        try:
            self._apply_dns_gate()
        except Exception:
            pass
        self._net_blocked = False

        def _has_advantech_dns(self) -> bool:
            import os, sys, re, subprocess, platform
            target = "ADVANTECH.CORP"
            # 1) Quick environment hints (Windows domain-joined)
            for k in ("USERDNSDOMAIN","USERDOMAIN","USERPRINCIPALNAME","LOGONSERVER"):
                v = os.environ.get(k, "") or ""
                if target.lower() in v.lower():
                    return True
            # 2) Platform-specific DNS search list
            try:
                if platform.system().lower().startswith("win"):
                    out = subprocess.check_output(["ipconfig","/all"], encoding="utf-8", errors="ignore")
                    if re.search(r"DNS Suffix(?: Search List)?:.*?advantech\.corp", out, re.I|re.S): return True
                    if re.search(r"Primary Dns Suffix\s*:\s*advantech\.corp", out, re.I): return True
                    if re.search(r"Connection-specific DNS Suffix\s*:\s*advantech\.corp", out, re.I): return True
                elif platform.system().lower() == "darwin":
                    out = subprocess.check_output(["scutil","--dns"], encoding="utf-8", errors="ignore")
                    if re.search(r"search\s*=.*advantech\.corp", out, re.I): return True
                else:
                    # Linux/Unix
                    with open("/etc/resolv.conf","r",encoding="utf-8",errors="ignore") as f:
                        data = f.read()
                    if re.search(r"(^|\s)(search|domain)\s+.*advantech\.corp", data, re.I): return True
            except Exception:
                pass
            # 3) MAC 白名單（允許不在 ADVANTECH.CORP DNS，但 MAC 在白名單的機器）
            try:
                if _mac_allowed():
                    return True
            except Exception:
                pass
            return False

        def _apply_dns_gate(self):
            import socket, types, tkinter as tk
            from tkinter import messagebox
            allowed = (self._has_advantech_dns() or _mac_allowed())
            if allowed:
                self._net_blocked = False
                return
            # Block: set flag & monkeypatch low-level socket connect (except localhost)
            self._net_blocked = True
            orig_connect = socket.socket.connect
            def guarded_connect(sock, address):
                try:
                    host, port = address[0], address[1]
                except Exception:
                    return orig_connect(sock, address)
                # allow loopback
                try:
                    import ipaddress
                    ip = ipaddress.ip_address(host)
                    if ip.is_loopback:
                        return orig_connect(sock, address)
                except Exception:
                    pass
                if (isinstance(host, str) and (host.endswith(".local") or host in ("localhost","127.0.0.1","::1"))):
                    return orig_connect(sock, address)
                raise OSError("Network blocked by policy: ADVANTECH.CORP DNS required.")
            # install once
            if getattr(socket.socket, "_adv_blocked", False) is False:
                socket.socket.connect = guarded_connect
                socket.socket._adv_blocked = True
            # Disable Azure/Bing fields if present
            try:
                for w in (getattr(self,"ent_api_key",None), getattr(self,"ent_endpoint",None),
                          getattr(self,"ent_api_version",None), getattr(self,"ent_deployment",None)):
                    if w: w.config(state="disabled")
                if getattr(self, "chk_web", None):
                    self.chk_web.state(["!selected","disabled"])
                messagebox.showwarning("Network blocked",
                                       "依公司政策，需連線於 DNS 後綴含 ADVANTECH.CORP 的網域才可使用網路功能（Azure/Bing）。目前已停用網路連線。")
            except Exception:
                pass
        self.settings = Settings()
        self.uploads: List[UploadedFile] = []
        self.history: List[Dict[str, Any]] = []

        self.interview_active: bool = False
        self.interview_plan: List[str] = []
        self.interview_idx: int = 0
        self.plan_source_summary: str = ""
        self.qa_pairs: List[Dict[str, str]] = []
        self.last_ai_question: Optional[str] = None
        self.asked_questions: List[str] = []
        self.dup_streak: int = 0
        self.interview_q_count: int = 0

        self._load_settings()

        # Enforce startup defaults requested by user
        self.settings.force_interview = False
        self.settings.force_full = True
        self.settings.start_with_interview = False
        self.settings.use_domain_kb = False
        try:
            if not self._azure_settings_complete():
                self.settings.demo_mode = True
        except Exception:
            pass
    def qa_json_append(self, question: str, answer: str, lang: str = '') -> bool:
        try:
            if not question or not answer:
                return False
            rec = {
                "question": question.strip(),
                "answer": answer.strip(),
                "lang": lang or self.settings.language,
                "created_at": dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            }
            path = self.settings.qa_json_path or "qa_log.ndjson"
            with open(path, "a", encoding="utf-8") as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
            return True
        except Exception:
            return False

    def qa_json_iter(self):
        path = self.settings.qa_json_path or "qa_log.ndjson"
        try:
            with open(path, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        yield json.loads(line)
                    except Exception:
                        continue
        except FileNotFoundError:
            return
        except Exception:
            return

    def qa_json_search(self, query: str, top_n: int = 5):
        if not query:
            return []
        scored = []
        ql = query.lower()
        for rec in self.qa_json_iter() or []:
            q = (rec.get("question") or "").strip()
            a = (rec.get("answer") or "").strip()
            ts = rec.get("created_at") or ""
            s = difflib.SequenceMatcher(None, q.lower(), ql).ratio()
            scored.append((s, q, a, ts))
        scored.sort(reverse=True)
        return scored[:top_n]

    def _load_settings(self):
        try:
            with open("config.json", "r", encoding="utf-8") as f:
                data = json.load(f)
            base = Settings().__dict__
            base.update(data)
            self.settings = Settings(**{k: v for k, v in base.items() if k in Settings.__annotations__})
        except Exception:
            # Do NOT create config.json automatically; keep in-memory defaults only
            self.settings = getattr(self, 'settings', Settings())
            return

    def _save_settings(self, silent: bool = False):
        if self.settings.force_interview and self.settings.force_full:
            self.settings.force_full = False
        # Respect hard switch
        if not ALLOW_CONFIG_WRITE:
            return None if silent else "已停用本機設定檔寫入（config.json 不會被建立）。"
        try:
            data_to_save = {k: v for k, v in self.settings.__dict__.items() if k not in ("bing_enabled",)}
            with open("config.json", "w", encoding="utf-8") as f:
                json.dump(data_to_save, f, ensure_ascii=False, indent=2)
            return None if silent else "設定已更新並儲存到 config.json。"
        except Exception as e:
            return None if silent else f"無法儲存設定：{e}"

    def process_file(self, path: str) -> Tuple[Optional[UploadedFile], Optional[str]]:
        if not os.path.exists(path):
            return None, "檔案不存在"
        try:
            ext = os.path.splitext(path)[1].lower()
            if ext in (".png", ".jpg", ".jpeg", ".webp"):
                if not _HAS_PIL:
                    return None, "缺少 Pillow。"
                from PIL import Image
                with Image.open(path) as img:
                    w, h = img.size
                    ratio = 1.0
                    if max(w, h) > 2048:
                        ratio = 2048 / max(w, h)
                    if ratio < 1.0:
                        img = img.resize((int(w * ratio), int(h * ratio)), Image.LANCZOS)
                    bio = io.BytesIO(); img.save(bio, format="PNG")
                    b64 = base64.b64encode(bio.getvalue()).decode("utf-8")
                return UploadedFile(path, "image", b64_image=b64), None
            elif ext == ".pdf":
                if not _HAS_PDF:
                    return None, "缺少 PyMuPDF。"
                text = ""
                with fitz.open(path) as doc:
                    for i, p in enumerate(doc):
                        if i >= 10: break
                        text += p.get_text() + "\n\n"
                return UploadedFile(path, "pdf", text_preview=text[:100000]), None
            elif ext in (".txt",):
                t = open(path, "r", encoding="utf-8", errors="ignore").read()
                return UploadedFile(path, "text", text_preview=t[:100000]), None
            else:
                try:
                    t = open(path, "r", encoding="utf-8", errors="ignore").read()
                except Exception:
                    t = "（此檔案非文字，無法預覽）"
                return UploadedFile(path, "other", text_preview=t[:100000]), None
        except Exception as e:
            return None, f"處理檔案時錯誤：{e}"

    def _gather_upload_context(self) -> Tuple[List[str], List[str]]:
        text_blobs, images = [], []
        for uf in self.uploads:
            if uf.type in ("pdf", "text", "other") and uf.text_preview:
                text_blobs.append(f"[{os.path.basename(uf.path)}]\n{uf.text_preview}")
            if uf.type == "image" and uf.b64_image:
                images.append(uf.b64_image)
        return text_blobs, images

    def _bing_search(self, query: str) -> Tuple[List[Dict[str, Any]], Optional[str]]:
        if not _HAS_REQUESTS:
            return [], "錯誤：缺少 requests 套件，無法進行網路查詢。"
        if not self.settings.bing_api_key or not self.settings.bing_enabled:
            return [], None
        try:
            url = "https://api.bing.microsoft.com/v7.0/search"
            headers = {"Ocp-Apim-Subscription-Key": self.settings.bing_api_key}
            params = {
                "q": query,
                "mkt": "zh-TW" if self.settings.language == "繁體中文" else "en-US",
                "count": 8,
                "textDecorations": False,
                "textFormat": "Raw"
            }
            r = requests.get(url, headers=headers, params=params, timeout=15)
            r.raise_for_status()
            data = r.json()
            results = []
            if 'webPages' in data and 'value' in data['webPages']:
                for item in data['webPages']['value']:
                    results.append({
                        "name": item.get("name"),
                        "snippet": item.get("snippet"),
                        "url": item.get("url")
                    })
            return results, None
        except Exception as e:
            return [], f"Bing Search Error: {e}"

    def _get_web_snippets(self, query: str) -> Tuple[str, Optional[str]]:
        results, error = self._bing_search(query)
        if error: return "", error
        if not results: return "", None
        snippets = []
        for res in results:
            if res.get('snippet'):
                snippets.append(f"[{res['name']}]\n{res['snippet']}")
        if not snippets: return "", None
        return ("Bing Web Search Results:\n" + "\n---\n".join(snippets)[:5000], None)

    def _extract_and_map_post_codes(self, text: str) -> str:
        matches = re.findall(r"(?:POST|代碼|LED|0x|\b)([0-9A-Fa-f]{2,4})\b", text, re.I)
        mapped_info = []
        codes_to_check = set()
        for m in matches:
            normalized = m[-2:].upper()
            codes_to_check.add(normalized)
        for code in codes_to_check:
            if code in POST_CODE_MAP:
                mapped_info.append(f"- 代碼 {code} 內含參考：{POST_CODE_MAP[code]}")
        if mapped_info:
            return "\n[POST_CODE_REFERENCE_INJECTED]\n" + "\n".join(mapped_info) + "\n"
        return ""

    def _extract_keywords_for_search(self, user_text: str, text_blobs: List[str]) -> List[str]:
        keywords = set()
        matches = re.findall(r"(?:POST|代碼|LED|0x|\b)([0-9A-Fa-f]{2,4})\b", user_text, re.I)
        for m in matches: keywords.add(m[-2:].upper())
        matches = re.findall(r"\b(VCORE|VCCSA|VCCIO|VDDQ|DRAM|5V|3V|12V)\b", user_text, re.I)
        for m in matches: keywords.add(m.upper())
        for t in user_text.split():
            if len(t) > 3 and not re.search(r"\d", t) and t.lower() not in ["the", "is", "a", "of", "and", "to", "in", "it", "not"]:
                keywords.add(t)
        return list(keywords)[:5]

    def _has_direction(self, user_text: str, text_blobs: List[str], img_b64s: List[str]) -> bool:
        total_text_len = len(user_text) + sum(len(tb) for tb in text_blobs)
        if total_text_len >= self.settings.min_len_full: return True
        if self.settings.require_attachment_for_full and not (text_blobs or img_b64s): return False
        keywords_list = [kw.strip().lower() for kw in self.settings.keywords_custom.split(",") if kw.strip()]
        search_text = (user_text + " " + " ".join(text_blobs)).lower()
        for kw in keywords_list:
            if kw in search_text: return True
        if self._extract_and_map_post_codes(user_text): return True
        if self._inject_domain_knowledge(user_text):
            return True
        return False
    # --- Added fallback to avoid missing attribute error ---
    def _current_reply_mode(self) -> Tuple[str, str]:
        """Return current reply mode and reason (fallback stub for legacy versions)."""
        try:
            if getattr(self, "interview_active", False):
                return "interview", "interview_active=True"
        except Exception:
            pass
        return "full", "default fallback"


    def orchestrate_analysis(self, user_text: str, web_enabled: bool) -> Tuple[str, str, Optional[str]]:
        fallback_reply = '（系統提示）已切換完整分析模式並產生回應。'
        self.settings.bing_enabled = web_enabled
        mode_now, reason = self._current_reply_mode()
        try:
            self.history.append({'role':'system','content': f'[ReplyMode] {mode_now} — {reason}'})
        except Exception:
            pass
        if self.last_ai_question and user_text:
            self.qa_pairs.append({"q": self.last_ai_question, "a": user_text})
        self.last_ai_question = None

        text_blobs, img_b64s = self._gather_upload_context()
        search_query = user_text + " " + " ".join(self._extract_keywords_for_search(user_text, text_blobs))
        web_snippets, web_error = self._get_web_snippets(search_query) if web_enabled else ("", None)
        post_code_ref = self._extract_and_map_post_codes(user_text)

        is_first_turn = not self.history or all(h['role'] != 'assistant' for h in self.history)
        if self.settings.force_full:
            self.interview_active = False
        elif self.settings.force_interview:
            self.interview_active = True
        elif is_first_turn:
            has_dir = self._has_direction(user_text, text_blobs, img_b64s)
            self.interview_active = not has_dir and self.settings.start_with_interview
        else:
            has_dir = self._has_direction(user_text, text_blobs, img_b64s)
            if has_dir and self.interview_active:
                self.interview_active = False
                reply = self._summarize_full(
                    self._build_user_parts(user_text, text_blobs, img_b64s, web_snippets, post_code_ref, "full"),
                    self._build_system_prompt("full"),
                    self._planning_summary_block()
                )
                self._reset_interview_state()
                return "full", (reply or fallback_reply), "偵測到明確故障數據或詳細描述，已切換至完整分析模式並彙整結論。"

        mode = "interview" if self.interview_active else "full"
        sys_msg_full = self._build_system_prompt("full")
        user_parts = self._build_user_parts(user_text, text_blobs, img_b64s, web_snippets, post_code_ref, mode)

        if mode == "full":
            reply = self._summarize_full(user_parts, sys_msg_full, self._planning_summary_block())
            self._reset_interview_state()
            if reply and self.settings.qa_json_path:
                self.qa_json_append(user_text, reply, lang=self.settings.language)
            return "full", (reply or fallback_reply), None

        system_msg = None
        if not self.interview_plan or self.interview_idx >= len(self.interview_plan):
            system_msg = "正在根據輸入提取新的排查計畫... 請稍候"
            self._build_plan_from_full(sys_msg_full, self._build_user_parts(user_text, text_blobs, img_b64s, web_snippets, post_code_ref, "full"))

        if not self.interview_plan:
            self._reset_interview_state()
            reply = self._summarize_full(user_parts, sys_msg_full, self._planning_summary_block())
            if reply and self.settings.qa_json_path:
                self.qa_json_append(user_text, reply, lang=self.settings.language)
            return "error", (reply or fallback_reply), "無法提取有效的排查計畫，強制切換為完整分析並彙整。"

        next_q = self._next_question_from_plan()
        if not next_q:
            self._reset_interview_state()
            reply = self._summarize_full(user_parts, sys_msg_full, self._planning_summary_block())
            if reply and self.settings.qa_json_path:
                self.qa_json_append(user_text, reply, lang=self.settings.language)
            return "full", (reply or fallback_reply), f"排查計畫已執行完畢，正在彙整結論… ({self.interview_q_count} 題)"

        if self._is_duplicate_question(next_q):
            self.dup_streak += 1
            temp_q = next_q
            while self.dup_streak < self.settings.dup_streak_max and self.interview_idx < len(self.interview_plan):
                potential_q = self.interview_plan[self.interview_idx]
                if not self._is_duplicate_question(potential_q):
                    temp_q = potential_q
                    break
                self.interview_idx += 1
                temp_q = None
            next_q = temp_q
            if not next_q or self.dup_streak >= self.settings.dup_streak_max:
                self._reset_interview_state()
                reply = self._summarize_full(user_parts, sys_msg_full, self._planning_summary_block())
                if reply and self.settings.qa_json_path:
                    self.qa_json_append(user_text, reply, lang=self.settings.language)
                return "full", (reply or fallback_reply), f"偵測到連續重複發問或問題用盡，正在強制彙整結論… ({self.interview_q_count} 題)"
        else:
            self.dup_streak = 0

        q_final = self._professionalize_question(next_q)
        if not q_final:
            self._reset_interview_state()
            reply = self._summarize_full(user_parts, sys_msg_full, self._planning_summary_block())
            if reply and self.settings.qa_json_path:
                self.qa_json_append(user_text, reply, lang=self.settings.language)
            return "error", (reply or fallback_reply), "程式過濾到無效的排查步驟，正在強制切換為完整分析。"

        self.last_ai_question = q_final
        self._remember_question(q_final)
        self.interview_q_count += 1

        if self.interview_q_count >= int(self.settings.auto_full_after_n):
            self._reset_interview_state()
            final_user_parts = self._build_user_parts(user_text, text_blobs, img_b64s, web_snippets, post_code_ref, "full")
            reply = self._summarize_full(final_user_parts, sys_msg_full, self._planning_summary_block())
            if reply and self.settings.qa_json_path:
                self.qa_json_append(user_text, reply, lang=self.settings.language)
            return "full", (reply or fallback_reply), f"已完成 {self.interview_q_count} 題引導，正在彙整結論…"

        return mode, q_final, system_msg

    def _norm_text(self, text: str) -> str:
        return re.sub(r"[\s\W]", "", text.lower())

    def _is_duplicate_question(self, question: str) -> bool:
        norm_q = self._norm_text(question)
        if not self.asked_questions: return False
        for last_q in self.asked_questions[-5:]:
            norm_last = self._norm_text(last_q)
            if difflib.SequenceMatcher(None, norm_q, norm_last).ratio() >= self.settings.dup_threshold:
                return True
        return False

    def _remember_question(self, question: str):
        self.asked_questions.append(question)
        if len(self.asked_questions) > 10:
            self.asked_questions.pop(0)

    def _professionalize_question(self, question: str) -> str:
        q = question.strip()
        if not q: return ""
        filter_words = ["檢查完畢", "判斷", "彙整", "結論", "總結", "報告", "完成", "請參閱", "參考", "以下", "問題解決"]
        if any(f in q for f in filter_words) or q.startswith("下一步"): return ""
        if not re.search(r"[？?]$", q):
            q = q.rstrip("。; ") + "？"
        q = re.sub(r"\b(VCORE|VCCSA|VCCIO|VDDQ|DRAM|5V|3V|12V)\b", r"\1 (V)", q, flags=re.I)
        return q

    def _planning_summary_block(self) -> str:
        extra = ""
        if self.plan_source_summary:
            extra = f"\n\n[Planning-Summary: Key Findings from First Pass]\n{self.plan_source_summary}\n"
        return extra

    def _extract_summary_from_full(self, full_text: str) -> str:
        m = re.search(r"(🧭\s*診斷重點|Key\s*Findings)(.*?)(?:\n\s*[🔧🧠🔎✅#]|$)", full_text, flags=re.S | re.I)
        if not m: return ""
        block = m.group(2).strip()
        block = re.sub(r"\n{2,}", "\n", block)
        return block[:600]

    def _extract_questions_from_full(self, full_text: str) -> List[str]:
        block_match = re.search(
            r"(🔧\s*除錯步驟|Troubleshooting\s*Steps)[\s\n]*(.*?)(?:\n\s*[🧭🧠🔎✅#]|$)",
            full_text, flags=re.S | re.I
        )
        source_block = block_match.group(2) if block_match else full_text
        lines = [ln.strip() for ln in source_block.splitlines() if ln.strip()]
        steps = []
        for ln in lines:
            if ln.startswith("#") or len(ln) < 5: continue
            ln = re.sub(r"^\s*(?:[-•*\u2022]|\d+[\)\.、])\s*", "", ln).strip()
            ln = re.sub(r"^\s*(?:[-•*\u2022]|\d+[\)\.、])\s*", "", ln).strip()
            ln = re.sub(r"（請回報結果）|（請說明）|（請量測數值）|(\([^)]*\))|請回覆結果|等等", "", ln).strip()
            if not ln or len(ln) < 5: continue
            q = self._line_to_question(ln)
            if q: steps.append(q)
        out = []
        seen = set()
        for q in steps:
            key = self._norm_text(q)
            if key in seen or not q.endswith("？"): continue
            seen.add(key)
            out.append(q)
            if len(out) >= 15: break
        return out

    def _line_to_question(self, text: str) -> str:
        t = text.strip(" ；。. ")
        if re.search(r"[？?]$", t):
            return self._professionalize_question(t)
        patterns = [
            (r"^(量測|測試|測量|Check Voltage|Measure Voltage)", "請量測"),
            (r"^(檢查|確認|查看|分析|Check|Verify|Examine)", "請檢查"),
            (r"^(描述|回報|說明|Report|Describe)", "請描述"),
            (r"^觀察", "請觀察"),
            (r"^移除", "請嘗試移除"),
            (r"^清理", "請嘗試清理"),
            (r"^更換", "請嘗試更換"),
        ]
        match = False
        for pat, rep in patterns:
            if re.match(pat, t, re.I):
                t = re.sub(pat, rep, t, 1, re.I)
                match = True
                break
        if not match:
            if len(t) > 5 and not t.startswith("請"):
                t = "請確認 " + t
        if not re.search(r"[？?]$", t):
            t += "？"
        return t

    def _build_plan_from_full(self, sys_msg_full: str, user_parts: List[Dict[str, Any]]):
        full_text = self._call_azure(sys_msg_full, user_parts, max_tokens=2000) or ""
        if full_text.startswith("[Azure Error]") or not full_text.strip():
            full_text = self._demo_full_reply(sys_msg_full, user_parts)
        self.interview_plan = self._extract_questions_from_full(full_text)
        self.plan_source_summary = self._extract_summary_from_full(full_text)
        self.interview_idx = 0

    def _inject_domain_knowledge(self, user_text: str) -> str:
        if not getattr(self.settings, "use_domain_kb", True):
            return ""
        text_low = user_text.lower()
        merged = []
        for item in DOMAIN_KB:
            hit = any(kw.lower() in text_low for kw in item.get("keywords", []))
            if hit:
                merged.append(item.get("payload", ""))
        return ("\n".join(merged)).strip()

    def _build_user_parts(self, user_text: str, text_blobs: List[str], img_b64s: List[str], web_snippets: str, post_code_ref: str, mode: str) -> List[Dict[str, Any]]:
        now = dt.datetime.now().strftime("%Y-%m-%d %H:%M")
        head = f"[User Query @ {now}]\n{user_text}\n\n"
        files = ""
        if text_blobs:
            joined = "\n\n---\n".join(text_blobs)[:120000]
            files = f"[Uploaded Text Extracts]\n{joined}\n\n"
        web = f"[Web Summary]\n{web_snippets}\n" if web_snippets else ""
        dk = self._inject_domain_knowledge(user_text)
        dk_block = f"\n{dk}\n" if dk else ""
        if mode == 'interview':
            guide = (
                "[Instruction-Interview]\n請根據當前故障現象，從『🔧 除錯步驟』中找出下一步最專業、最精確的一步，並將其**轉換為問題句**輸出。**僅輸出問題句，不解釋**。"
            )
        elif mode == 'full':
            guide = (
                "[Instruction-Full-Structure]\n請嚴格依據『診斷重點 / 除錯步驟 / 邏輯判斷 / 參考案例 / 下一步』五大結構，產出完整分析報告。"
            )
        else:
            guide = (
                "[Instruction-Chat]\n請直接針對上述資訊給出專業的維修建議與說明，不必刻意拆成五大區塊，但內容需條理清楚、具體可執行。"
            )
        full_text_part = head + files + web + post_code_ref + dk_block + guide
        user_parts = [{"type": "text", "text": full_text_part}]
        for b64 in img_b64s[:3]:
            user_parts.append({"type": "image_url", "image_url": {"url": f"data:image/png;base64,{b64}"}})
        # Vision focus hint
        try:
            if any(p.get("type") == "image_url" for p in user_parts):
                vision_task = (
                    "[VISION_FOCUS]\n"
                    "你將優先針對上傳的圖檔做解說與判讀：\n"
                    "1) 逐張說明畫面內容（構圖/標籤/零件/量測點/可見損傷）與你觀察到的重點。\n"
                    "2) 若畫面含文字/貼紙/標籤，請先做 OCR 摘要（只列關鍵字與數值）。\n"
                    "3) 結合維修情境，推測可能關聯的故障區域與元件（避免過度臆測，標註信心程度）。\n"
                    "4) 給出下一步可行的量測/排查建議（依優先順序，列出需要測的點與期望值）。\n"
                    "5) 若影像不足以判讀，請明確告知需要補拍的角度/距離/光源/解析度建議。"
                )
                user_parts.append({"type": "text", "text": vision_task})
        except Exception:
            pass
        return user_parts

    def _build_system_prompt(self, mode: str) -> str:
        lang = self.settings.language
        qaplus = getattr(self.settings, 'chatgpt_plus_quality', False)

        title_full = {
            "繁體中文": "你是『主機板維修顧問』。請使用**繁體中文**回答。你必須**嚴格且完整**地遵循以下五大結構：1) 🧭 **診斷重點** 2) 🔧 **除錯步驟** 3) 🧠 **邏輯判斷** 4) 🔎 **參考與類似案例** 5) ✅ **下一步建議與風險**。",
            "English": "You are a 'Motherboard Repair Assistant'. Reply in English. Adhere to all five blocks: 1) 🧭 **Key Findings** 2) 🔧 **Troubleshooting Steps** 3) 🧠 **Reasoning** 4) 🔎 **References** 5) ✅ **Next Actions & Risks**.",
            "日本語": "あなたは「マザーボード修理アドバイザー」です。日本語で回答してください。以下の5つの構成に従ってください：1) 🧭 診断ポイント 2) 🔧 トラブルシューティング手順 3) 🧠 論理判断 4) 🔎 参考・類似事例 5) ✅ 次のアクションとリスク。",
            "한국어": "당신은 ‘메인보드 수리 어시스턴트’입니다. 한국어로 답변하고 다음 5가지 구조를 지키세요: 1) 🧭 진단 포인트 2) 🔧 트러블슈팅 단계 3) 🧠 논리적 판단 4) 🔎 참고/유사 사례 5) ✅ 다음 조치 및 위험.",
            "Polski": "Jesteś „Asystentem naprawy płyty głównej”. Odpowiadaj po polsku i trzymaj się pięciu sekcji: 1) 🧭 Kluczowe ustalenia 2) 🔧 Kroki diagnostyczne 3) 🧠 Uzasadnienie 4) 🔎 Przypadki referencyjne 5) ✅ Kolejne kroki i ryzyka.",
            "Português": "Você é um ‘Assistente de Reparos de Placa-mãe’. Responda em português e siga estas 5 seções: 1) 🧭 Pontos de diagnóstico 2) 🔧 Passos de troubleshooting 3) 🧠 Lógica / raciocínio 4) 🔎 Referências e casos similares 5) ✅ Próximas ações e riscos."
        }


        title_chat = {
            "繁體中文": "你是『主機板維修顧問』。請使用繁體中文，以一般對話方式直接回答使用者的問題，不需要固定分成五大結構段落，但仍需提供清楚、專業且可實際操作的建議。",
            "English": "You are a 'Motherboard Repair Assistant'. Answer the user's questions directly in English in a conversational way, without enforcing the fixed five-section structure, while still giving clear and practical repair guidance.",
            "日本語": "あなたは「マザーボード修理アドバイザー」です。日本語で、ユーザーの質問に会話形式で直接回答してください。5つのセクション構成を必ずしも守る必要はありませんが、内容は分かりやすく実務的にしてください。",
            "한국어": "당신은 ‘메인보드 수리 어시스턴트’입니다. 사용자의 질문에 한국어로 자연스러운 대화 형식으로 직접 답변하세요. 다섯 개의 고정된 섹션 구조는 강제하지 않지만, 내용은 명확하고 실용적이어야 합니다.",
            "Polski": "Jesteś „Asystentem naprawy płyty głównej”. Odpowiadaj bezpośrednio na pytania użytkownika po polsku, w formie rozmowy, bez wymuszania pięciu sekcji, ale z jasnymi i praktycznymi wskazówkami serwisowymi.",
            "Português": "Você é um ‘Assistente de Reparos de Placa-mãe’. Responda diretamente às perguntas do usuário em português, de forma conversacional, sem exigir a estrutura fixa de cinco seções, mas com orientações claras e práticas de reparo."
        }

        quality_zh = (
            "\n[品質規範] 嚴格避免幻覺；未確定處以『可能/尚未確認』表述。用詞精確、避免贅述。"
            "若使用步驟，採條列且動詞開頭；引用來源或假設需明言。輸出須可複製貼上。"
        )
        quality_en = (
            "\n[Quality Rules] Avoid hallucinations; mark uncertain items as 'likely/unconfirmed'."
            " Use precise language and concise bullets; action verbs for steps; state assumptions/sources."
        )

        if mode == "interview":
            if lang == "繁體中文":
                base = ("你是『主機板維修顧問（引導問答，**一問一答**）』，使用繁體中文。"
                        "規則：每次**只輸出一個『問題句』**，最長一句，不要解釋、不給步驟、不下結論。")
                return base + (quality_zh if qaplus else "")
            elif lang == "English":
                base = ("You are a 'Motherboard Repair Assistant (Guided, **one question at a time**)'. "
                        "Output exactly ONE concise question sentence per turn. No explanations.")
                return base + (quality_en if qaplus else "")
            elif lang == "日本語":
                base = "あなたは「マザーボード修理アドバイザー（対話式・一問一答）」です。1回につき日本語で質問文を1つだけ出力してください。説明は不要です。"
                return base
            elif lang == "한국어":
                base = "당신은 ‘메인보드 수리 어시스턴트(질문 주도형, 한 번에 한 질문)’입니다. 매턴마다 질문 한 문장만 한국어로 출력하고 설명하지 마세요."
                return base
            elif lang == "Polski":
                base = "Jesteś „Asystentem naprawy płyty głównej (tryb prowadzonego wywiadu)”. Wypisz dokładnie jedno zdanie-pytanie po polsku, bez wyjaśnień."
                return base
            else:
                base = "Você é um ‘Assistente de Reparos de Placa-mãe (modo entrevista)’. Em cada rodada escreva só UMA pergunta em português, sem explicações."
                return base

        if mode == "chat":
            base = title_chat.get(lang, title_chat["English"])
            if lang == "繁體中文":
                return base + (quality_zh if qaplus else "")
            else:
                return base + (quality_en if qaplus else "")
        base = title_full.get(lang, title_full["English"])
        if lang == "繁體中文":
            return base + (quality_zh if qaplus else "")
        else:
            return base + (quality_en if qaplus else "")

    def _has_all_blocks(self, text: str) -> bool:
        heads = [
            r"🧭\s*\*?\*?(診斷重點|Key\s*Findings)",
            r"🔧\s*\*?\*?(除錯步驟|Troubleshooting\s*Steps)",
            r"🧠\s*\*?\*?(邏輯判斷|Reasoning)",
            r"🔎\s*\*?\*?(參考與類似案例|References)",
            r"✅\s*\*?\*?(下一步建議與風險|Next\s*Actions\s*&?\s*Risks)",
        ]
        for h in heads:
            if not re.search(h, text, flags=re.I):
                return False
        return True

    def _repair_full_output(self, bad_text: str, sys_msg_full: str, user_parts: List[Dict[str, Any]]) -> str:
        repair_instruction = (
            "\n[REPAIR REQUEST]\n"
            "你的上一個回覆缺少必要的結構或格式。"
            "請保持原意，重新輸出，且**必須包含且只包含**以下五大區塊，並保留粗體標題："
            "1) 🧭 診斷重點 2) 🔧 除錯步驟 3) 🧠 邏輯判斷 4) 🔎 參考與類似案例 5) ✅ 下一步與風險。"
        )
        up = list(user_parts)
        up.append({"type": "text", "text": repair_instruction + "\n[PREVIOUS ANSWER]\n" + bad_text[:8000]})
        fixed = self._call_azure(sys_msg_full, up, max_tokens=2000)
        if fixed.startswith("[Azure Error]") or not fixed.strip():
            return bad_text
        return fixed

    def _summarize_full(self, user_parts: List[Dict[str, Any]], sys_msg_full: str, extra_text: str) -> str:
        qa_json = json.dumps(self.qa_pairs, ensure_ascii=False)
        user_aug = (
            "\n\n[Instruction-Full-Analysis-Mandatory-Structure]"
            "\n你必須**基於所有上下文（附件/網頁摘要/對話紀錄/領域知識）**完整產出五大區塊："
            "\n1) 🧭 診斷重點 2) 🔧 除錯步驟 3) 🧠 邏輯判斷 4) 🔎 參考與類似案例 5) ✅ 下一步與風險"
            f"\n\n[qa_pairs: Interview History]\n{qa_json}\n" + extra_text
        )
        up = list(user_parts)
        if up and up[-1]['type'] == 'text':
            up[-1]['text'] = up[-1]['text'] + user_aug
        else:
            up.append({"type": "text", "text": user_aug})
        res = self._call_azure(sys_msg_full, up, max_tokens=2400)
        if res.startswith("[Azure Error]") or not res.strip():
            res = self._demo_full_reply(sys_msg_full, up)
        if getattr(self.settings, 'chatgpt_plus_quality', False):
            if not self._has_all_blocks(res):
                repaired = self._repair_full_output(res, sys_msg_full, up)
                if self._has_all_blocks(repaired):
                    res = repaired
        return res


    def direct_chat(self, user_text: str) -> str:
        """
        Direct GPT reply mode: bypasses interview / full orchestration and
        calls the model once with a simpler chat-style instruction, while
        仍然利用附件、POST Code 等資訊，但不再使用 Bing 網路查詢。
        """
        fallback = "（系統提示）目前未取得模型回覆，請稍後再試或聯絡系統負責人。"

        # 一律關閉 Bing 功能（功能已取消）
        try:
            self.settings.bing_enabled = False
        except Exception:
            pass

        # 收集上傳內容
        text_blobs, img_b64s = self._gather_upload_context()

        # POST Code 參考
        try:
            post_code_ref = self._extract_and_map_post_codes(user_text)
        except Exception:
            post_code_ref = ""

        # 不再呼叫 _get_web_snippets，完全關閉網路查詢
        web_snippets = ""

        sys_msg = self._build_system_prompt("chat")
        user_parts = self._build_user_parts(
            user_text=user_text,
            text_blobs=text_blobs,
            img_b64s=img_b64s,
            web_snippets=web_snippets,
            post_code_ref=post_code_ref,
            mode="chat"
        )

        try:
            reply = self._call_azure(sys_msg, user_parts, max_tokens=1800)
        except Exception as e:
            return f"[Azure Error] {e}"

        if not reply or not isinstance(reply, str):
            reply = ""
        if reply.startswith("[Azure Error]"):
            return reply
        if not reply.strip():
            reply = fallback

        # QA Log
        try:
            if self.settings.qa_json_path:
                self.qa_json_append(user_text, reply, lang=self.settings.language)
        except Exception:
            pass

        return reply



    def direct_chat_pure(self, user_text: str) -> str:
        """
        Pure GPT reply mode: no program logic, no attachments / POST Code.
        單純把使用者輸入交給 GPT 回覆，不讀取上傳檔案。
        """
        fallback = "（系統提示）目前未取得模型回覆，請稍後再試或聯絡系統負責人。"

        if not user_text:
            return ""

        # 一律關閉 Bing 功能（功能已取消）
        try:
            self.settings.bing_enabled = False
        except Exception:
            pass

        try:
            lang = self.settings.language
        except Exception:
            lang = "繁體中文"

        # 使用與 direct_chat 相同的 system prompt，但不帶附件
        try:
            sys_msg = self._build_system_prompt("chat")
        except Exception:
            sys_msg = "You are a helpful assistant."
        user_parts = [{"type": "text", "text": user_text}]

        try:
            reply = self._call_azure(sys_msg, user_parts, max_tokens=1800)
        except Exception as e:
            return f"[Azure Error] {e}"

        if not reply or not isinstance(reply, str):
            reply = ""
        if reply.startswith("[Azure Error]"):
            return reply
        if not reply.strip():
            reply = fallback

        # QA Log
        try:
            if getattr(self.settings, "qa_json_path", None):
                self.qa_json_append(user_text, reply, lang=lang)
        except Exception:
            pass

        return reply

    def _call_azure(self, sys_prompt: str, user_content_parts: List[Dict[str, Any]], max_tokens: int = 1000, is_test: bool = False) -> str:
        if self.settings.demo_mode:
            return self._demo_full_reply(sys_prompt, user_content_parts)
        turns = [h for h in self.history if h["role"] in ("user", "assistant")]
        messages = [{"role": "system", "content": sys_prompt}]
        if not is_test:
            for t in turns[-6:]:
                messages.append({"role": t["role"], "content": t["content"]})
        messages.append({"role": "user", "content": user_content_parts})
        try:
            if not _HAS_OPENAI: raise RuntimeError("缺少 openai 套件：pip install openai")
            if _DNS_GATE_ENABLED and not _in_corp_network():
                raise RuntimeError('DNS gate: not in ADVANTECH.CORP')
            client = AzureOpenAI(azure_endpoint=_effective_azure_settings(self.settings).azure_endpoint, api_key=_effective_azure_settings(self.settings).azure_api_key, api_version=_effective_azure_settings(self.settings).azure_api_version)
            r = client.chat.completions.create(
                model=_effective_azure_settings(self.settings).azure_deployment or "gpt-4o",
                messages=messages, temperature=0.3, top_p=0.9, max_tokens=max_tokens
            )
            return r.choices[0].message.content or ""
        except Exception as e:
            try:
                r = client.chat.completions.create(  # type: ignore
                    model=_effective_azure_settings(self.settings).azure_deployment or "gpt-4o",
                    messages=messages[-3:], temperature=0.3, top_p=0.9, max_tokens=max_tokens // 2
                )
                return r.choices[0].message.content or ""
            except Exception:
                return f"[Azure Error] {e}"

    def _demo_full_reply(self, sys_prompt: str, user_content_parts: List[Dict[str, Any]]) -> str:
        text = []
        text.append("🧭 **診斷重點**")
        text.append("啟動序列疑似卡在 VRM/PGOOD 或記憶體初始化。")
        text.append("\n🔧 **除錯步驟**")
        text.append("- 量測 5VSB/3.3VSB (V)，回報測量值。")
        text.append("- 將 PS_ON# 拉低觀察 PSU/風扇啟動與否。")
        text.append("- 檢查 POST 代碼/蜂鳴碼，如 A2/55/0D。")
        text.append("- 量測 VCORE/VCCSA/VCCIO/VDDQ (V)，是否瞬起即掉。")
        text.append("- 確認 VR_EN 是否拉高、PGOOD/PWROK 是否為高。")
        text.append("\n🧠 **邏輯判斷**\n若 VR_EN 高但 PGOOD 低，多為 VRM 過流或下游短路。")
        text.append("\n🔎 **參考與類似案例**\nPS_ON# 後 2~3 秒收斂，常見 VRM 保護。")
        text.append("\n✅ **下一步建議與風險/注意事項**\n建議隔離負載、避免長時間反覆上電。")
        return "\n".join(text)

    def _next_question_from_plan(self) -> Optional[str]:
        if self.interview_idx >= len(self.interview_plan): return None
        q = self.interview_plan[self.interview_idx]
        self.interview_idx += 1
        return q

    def _reset_interview_state(self):
        self.interview_active = False
        self.dup_streak = 0
        self.interview_q_count = 0
        self.last_ai_question = None
        self.interview_plan = []
        self.interview_idx = 0
        self.plan_source_summary = ""


class RepairAssistantApp(tk.Tk):
    def __init__(self):
        super().__init__()
        # Responsive scaling & clamp
        try:
            self._setup_responsive_scaling()
        except Exception:
            pass

        
        self._set_app_icon()
        self.title("MB Repair Assistant — Azure (v4.0.0 QA+ GK / multi-lang) by Cn ")
        try:
            # set default target window size and center on screen
            default_w, default_h = 1200, 820
            sw, sh = self.winfo_screenwidth(), self.winfo_screenheight()
            tw = min(default_w, int(sw * 0.92))
            th = min(default_h, int(sh * 0.86))
            x = max(0, (sw - tw) // 2)
            y = max(0, (sh - th) // 2)
            self.geometry(f"{tw}x{th}+{x}+{y}")
        except Exception:
            try:
                self.geometry("1200x820")
            except Exception:
                pass
        try:
            self.minsize(1000, 700)
        except Exception:
            pass
        try:
            self.resizable(True, True)
        except Exception:
            pass
        try:
            self._clamp_geometry(max_ratio=0.88, min_h=620)
            self.bind("<Configure>", lambda e: self._defer_clamp())
            self.after(50, self._clamp_geometry)
            self.bind("<Control-Key-0>", lambda e: (self._clamp_geometry(), "break"))
            self.bind("<Control-minus>", lambda e: (self._zoom(0.9), "break"))
            self.bind("<Control-equal>", lambda e: (self._zoom(1.1), "break"))
        except Exception:
            pass

        self.core = RepairAssistantCore()

        self.var_enter_to_send = tk.BooleanVar(value=True)
        self.var_web = tk.BooleanVar(value=self.core.settings.bing_enabled)
        self.var_reply_mode = tk.StringVar(value="smart")

        self.var_dark = tk.BooleanVar(value=self.core.settings.dark_mode)
        self.var_hc = tk.BooleanVar(value=self.core.settings.high_contrast)

        init_3d_button_styles(self)
        self._build_ui()
        self._init_text_tags()
        self._bind_shortcuts()
        self._sync_settings_to_ui()
        # Enforce default language on first launch: 繁體中文
        try:
            self.core.settings.language = "繁體中文"
            try:
                self.cbo_lang.set("繁體中文")
            except Exception:
                pass
        except Exception:
            pass
        self._apply_language_texts()
        # 保險：語言下拉變更時即時切換 UI
        try:
            self.cbo_lang.bind("<<ComboboxSelected>>", self.on_lang_change)
        except Exception:
            pass

        self._apply_theme()
        self._update_mode_indicator("idle")
        self._append_ai(self._t('greet'))
        try:
            if globals().get('_DNS_GATE_TRIGGERED'):
                try:
                    self._append_system('⚠️ DNS gate active: not  — online features disabled.')
                except Exception:
                    pass
        except Exception:
            pass


    def _set_app_icon(self):
        try:
            from tkinter import PhotoImage
        except Exception:
            PhotoImage = None

        # Prefer a local app.ico; works both in dev and PyInstaller builds
        ico_path = resource_path("app.ico")
        png_path = resource_path("app16.png")

        # 1) Try ICO (best for Windows taskbar)
        try:
            if os.path.exists(ico_path):
                try:
                    self.iconbitmap(ico_path)
                    return
                except Exception:
                    pass
        except Exception:
            pass

        # 2) Optional PNG fallback (only if you provide app16.png)
        try:
            if os.path.exists(png_path) and PhotoImage is not None:
                try:
                    with open(png_path, "rb") as f:
                        b64 = base64.b64encode(f.read()).decode("ascii")
                    img = PhotoImage(data=f"base64,{b64}")
                    self.iconphoto(True, img)
                    # keep reference
                    self._icon_ref = img
                    return
                except Exception:
                    pass
        except Exception:
            pass

        # 3) If everything fails, do not override the icon.
        #    Let Windows use the EXE-embedded icon from PyInstaller.
        return


    def _lang_table(self):
        return {   '繁體中文': {   'upload_warning': '⚠️ 請勿上傳含線路圖、原理圖、BOM 等機敏技術文件；僅上傳與問題描述相關的非機密檔案。',
                'tab_chat': '對話 / Chat',
                'tab_settings': '設定 / Settings',
                'tab_help': '使用說明',
                'greet': '嗨，我是主機板維修顧問。請描述故障現象或提供量測數據。',
                'enter_prompt': '請輸入問題或量測值。',
                'mode_idle': '閒置 / 等待輸入',
                'mode_interview': '引導問答中 ({idx}/{total})',
                'mode_full': '完整分析中 (結構化輸出)',
                'mode_error': '錯誤',
                'lang_switched': '已切換為：{lang}。之後的回覆會使用此語言。',
                'uploaded_files': '🗂 已上傳檔案',
                'upload': '上傳檔案',
                'remove_sel': '移除選取',
                'clear_all': '清除全部',
                'enable_bing': '啟用網路查詢（Bing）',
                'lang_label': '語言 / Language',
                'sys_tools': '⚙️ 系統工具',
                'new_chat': '新對話',
                'copy_last': '複製上次回覆',
                'export_log': '匯出記錄',
                'clear_screen': '清除畫面',
                'appearance': '外觀（深色/高對比）',
                'dark_mode': '深色模式',
                'hc_mode': '高對比模式',
                'enter_send': 'Enter 送出（Ctrl+Enter 換行）',
                'force_full': '直接產出完整分析',
                'reply_mode_label': '回答模式',
                'reply_mode_logic': '智慧分析模式',
                'reply_mode_direct': '純 GPT 模式',
                'reply_mode_gpt_file': 'GPT + 檔案模式',
                'send': '送出 / Send',
                'chat_title': '💬 對話（v4.0.0：FullCore + HC/Dark + Help）',
                'settings_cloud': '雲端連線',
                'demo_mode_title': '🧪 自測模式',
                'demo_mode': '啟用自測模式（離線，不連 Azure/Bing）',
                'save_settings': '儲存設定',
                'test_azure': '測試 Azure',
                'test_bing': '測試 Bing',
                'kb_group': '題庫 / KB',
                'qa_path': '題庫檔案路徑 (NDJSON)',
                'kb_suggest': '送出前顯示相似問答',
                'guidance_group': '引導模式參數',
                'force_interview': '始終使用引導（一問一答）',
                'force_full_label': '始終使用完整分析',
                'require_attachment': '完整分析必須有附件（影響自動判斷）',
                'start_interview_pref': '新對話優先使用一問一答',
                'min_len_label': '文字長度門檻（自動判斷用）≥',
                'dup_th_label': '相似度門檻（0~1）',
                'dup_streak_label': '連續重複次數（>=）',
                'auto_full_n_label': '一問一答累積題數（自動彙整）',
                'keywords_label': '關鍵字（比對不分大小寫，逗號或換行分隔）',
                'help_title': '使用說明 / Help',
                'help_search': '全文搜尋',
                'help_body': '🛠 MB Repair Assistant 使用說明\n'
                             '\n'
                             '📌 1. 產品簡介\n'
                             '\n'
                             'MB Repair Assistant 是一款整合 Azure OpenAI、維修知識庫、POST Code '
                             '判讀、引導式故障排查、OCR/圖片分析、多語系 UI 的主機板維修診斷工具。\n'
                             '\n'
                             '✅ 2. 主要功能總覽\n'
                             '功能\t說明\n'
                             '🧠 AI 故障分析\t依您輸入或上傳的資料提供完整維修診斷\n'
                             '🔎 一問一答引導式診斷\t由 AI 逐步提問來定位問題根因\n'
                             '📂 支援附件解析\t讀取 PDF / 文字 / 主機板照片（OCR & 研判）\n'
                             '🧾 維修知識庫（KB）\t內建 EC、Power Button、POST Code 等範例推理邏輯\n'
                             '🌐 Bing 連網搜尋\t取得額外參考資訊（需公司網域或 API Key）\n'
                             '🛡 企業網域限制\t需 ADVANTECH.CORP 才可啟用網路功能\n'
                             '🌍 多語言 UI\t中文、英文、日文、韓文、波蘭文、葡萄牙文\n'
                             '💾 QA 自動儲存\t自動記錄問答到 qa_log.ndjson 作為題庫\n'
                             '🌗 介面模式\t深色模式 / 高對比模式\n'
                             '⌨ 快捷輸入\tEnter 送出、 Ctrl+Enter 換行\n'
                             '\n'
                             '🧭 3. 使用流程\n'
                             'Step 1｜描述問題或上傳資料\n'
                             '\n'
                             '您可以：\n'
                             '\n'
                             '直接輸入故障現象、量測電壓、異常行為\n'
                             '\n'
                             '上傳：\n'
                             '\n'
                             '📷 主機板照片（自動分析）\n'
                             '\n'
                             '📄 PDF／文字檔（擷取內容）\n'
                             '\n'
                             '其他維修紀錄\n'
                             '\n'
                             '⚠ 請勿上傳電路圖、原理圖、BOM 等機密資料。\n'
                             '\n'
                             'Step 2｜選擇診斷模式（自動或手動）\n'
                             '模式\t方式\n'
                             '引導式一問一答\tAI 逐步提問，您回覆量測結果、現象\n'
                             '完整分析模式\tAI 直接產出完整 5 大區塊維修報告\n'
                             '\n'
                             '在設定開啟：\n'
                             '\n'
                             '✅ 「始終使用完整分析」 ＝ 每次都產完整報告\n'
                             '\n'
                             '✅ 「始終使用引導式」 ＝ 逐步問答排查\n'
                             '\n'
                             '🔧 回答模式說明（左側「回答模式」下拉選單）\n'
                             '\n'
                             '智慧分析模式（smart）\n'
                             '－ 走程式內建的分析邏輯（orchestrate_analysis），會依據規則與（視情況）附件內容進行推論。\n'
                             '\n'
                             '純 GPT 模式（gpt / direct_chat_pure）\n'
                             '－ 可以上傳檔案，但此模式會忽略附件，只使用聊天輸入內容與 GPT 對話。\n'
                             '\n'
                             'GPT + 檔案模式（gpt_file / direct_chat）\n'
                             '－ 會把輸入文字與上傳檔案內容一併交給 GPT，適合用於閱讀 PDF、log、報表或主機板照片等情境。\n'
                             '\n'
                             'Step 3｜AI 輸出維修診斷結果\n'
                             '\n'
                             '完整分析模式會固定輸出 5 大結構：\n'
                             '\n'
                             '🧭 診斷重點\n'
                             '\n'
                             '🔧 除錯步驟\n'
                             '\n'
                             '🧠 邏輯判斷\n'
                             '\n'
                             '🔎 參考與類似案例\n'
                             '\n'
                             '✅ 下一步建議與風險\n'
                             '\n'
                             '⚙ 4. 介面與功能說明\n'
                             '📁 左側功能面板\n'
                             '功能\t作用\n'
                             '上傳檔案\t提供檔案 / 圖片做診斷\n'
                             '已上傳檔案管理\t可移除單檔或清空\n'
                             '語言切換\t立即變更 UI 語系\n'
                             '網路查詢開關\t啟用/停用 Bing 搜尋\n'
                             '\n'
                             '⚙ 系統工具\n'
                             '按鈕\t行為\n'
                             '新對話\t清空歷史開始新診斷\n'
                             '複製上次回覆\t方便貼到報告或 Teams\n'
                             '匯出記錄\t下載對話 Log\n'
                             '清除畫面\t只清 UI，不清 session\n'
                             '\n'
                             '🌗 外觀設定\n'
                             '\n'
                             '✅ 深色模式\n'
                             '✅ 高對比模式\n'
                             '\n'
                             '🔧 進階設定\n'
                             '設定項目\t作用\n'
                             'Azure API 連線\t允許 AI 維修分析\n'
                             'Demo 模式\t不呼叫 Azure（離線測試用）\n'
                             'QA 題庫儲存\t儲存對話至 qa_log.ndjson\n'
                             '他人問答推薦\t送出前顯示 KB 相似 QA\n'
                             '維修模式\t選擇完整分析 / 引導式診斷\n'
                             '關鍵字觸發分析\t當輸入含特定關鍵字自動用完整分析\n'
                             '\n'
                             '🧠 5. 內建維修知識（範例）\n'
                             'Power Button (PWRBTN# / FP_PWR_BTN_S#) 判斷邏輯\n'
                             '\n'
                             '待機正常：3.3V 上拉\n'
                             '\n'
                             '按下應掉至 0V（50~500ms 脈衝）\n'
                             '\n'
                             '可能問題：\n'
                             '\n'
                             'ESD 保護擊穿\n'
                             '\n'
                             '上拉電阻/R走線斷路\n'
                             '\n'
                             'EC 未供電 / 無 3V3_ALW\n'
                             '\n'
                             'SIO / EC 腳位損壞\n'
                             '\n'
                             'PCH AON Reset 線異常\n'
                             '\n'
                             '常見 POST Code 解析\n'
                             'Code\t代表含義\n'
                             '55\t記憶體未偵測 / 安裝異常\n'
                             'A2\tSATA/USB 初始化完成，卡啟動設備\n'
                             '00\tCPU 未啟動或 VRM/PGOOD 異常\n'
                             'D6\t顯卡初始化失敗\n'
                             'FF\tCPU 電源或 BIOS 失敗\n'
                             'C0\tBIOS 損毀或 Flash 讀取錯誤\n'
                             '\n'
                             '⛔ 6. 安全與網路限制（重要）\n'
                             '\n'
                             '✅ 只有在 ADVANTECH.CORP 網域內 才能啟用網路功能（Bing / Azure）\n'
                             '❌ 否則系統會自動封鎖外部連線\n'
                             '\n'
                             '這是企業資安強制控管，不是程式異常。\n'
                             '\n'
                             '⌨ 7. 快速鍵\n'
                             '動作\t快捷鍵\n'
                             '送出訊息\tEnter\n'
                             '換行\tCtrl + Enter\n'
                             '字體縮放\tCtrl + / -\n'
                             '\n'
                             '🧾 8. QA 題庫儲存格式\n'
                             '\n'
                             '系統會自動將問答存入：\n'
                             '\n'
                             'qa_log.ndjson\n'
                             '\n'
                             '\n'
                             '格式範例：\n'
                             '\n'
                             '{"question":"開機不亮，3VSB 正常","answer":"請量測 PWRBTN# 是否按下有 3.3V→0V", "lang":"繁體中文", '
                             '"created_at":"2025-11-10 10:30"}\n'
                             '\n'
                             '🎯 最佳使用建議\n'
                             '\n'
                             '✔ 上傳板卡照片 + 量測電壓 = 診斷更準\n'
                             '✔ 先用引導式縮小範圍，再切完整分析\n'
                             '✔ 多用 QA 題庫，日後診斷速度更快\n'
                             '✔ 遇到 00/FF 先量 VRM PGOOD & VCORE\n'
                             '✔ 無 PWRBTN 觸發，先排除 EC & 3V3_ALW\n',
                'input_placeholder': '請輸入問題或量測數據…',
                'app_title': '主機板維修助理 — Azure OpenAI',
                'qaplus_quality': 'ChatGPT+ 品質模式（更嚴格結構/自我修復/重試）',
                'enable_grounding': '啟用領域知識庫（Grounding）',
                'azure_depl_label': 'Azure deployment / 部署',
                'azure_depl_set': 'Azure 部署已設定為：{val}'},
    'English': {   'upload_warning': '⚠️ Do NOT upload schematics, layouts, BOMs or confidential technical documents. '
                                     'Upload only non-confidential files relevant to your issue.',
                   'tab_chat': 'Chat',
                   'tab_settings': 'Settings',
                   'tab_help': 'Help',
                   'greet': 'Hi, I am the Motherboard Repair Assistant. Describe the issue or provide measurements.',
                   'enter_prompt': 'Please enter your question or measurements.',
                   'mode_idle': 'Idle / Waiting',
                   'mode_interview': 'Guided Q&A ({idx}/{total})',
                   'mode_full': 'Full analysis (structured)',
                   'mode_error': 'Error',
                   'lang_switched': 'Language switched to: {lang}. Future replies will use this language.',
                   'uploaded_files': '🗂 Uploaded Files',
                   'upload': 'Upload',
                   'remove_sel': 'Remove Selected',
                   'clear_all': 'Clear All',
                   'enable_bing': 'Enable Web Search (Bing)',
                   'lang_label': 'Language',
                   'sys_tools': '⚙️ System Tools',
                   'new_chat': 'New Chat',
                   'copy_last': 'Copy Last Reply',
                   'export_log': 'Export Log',
                   'clear_screen': 'Clear Screen',
                   'appearance': 'Appearance (Dark/High Contrast)',
                   'dark_mode': 'Dark Mode',
                   'hc_mode': 'High Contrast',
                   'enter_send': 'Enter to send (Ctrl+Enter newline)',
                   'force_full': 'AI Troubleshoot (Full)',
                   'reply_mode_label': 'Reply Mode',
                   'reply_mode_logic': 'Smart analysis mode',
                   'reply_mode_direct': 'Pure GPT mode',
                   'reply_mode_gpt_file': 'GPT + files mode',
                   'send': 'Send',
                   'chat_title': '💬 Chat (v4.0.0: FullCore + HC/Dark + Help)',
                   'settings_cloud': 'Cloud / Azure Settings',
                   'demo_mode_title': '🧪 Demo Mode',
                   'demo_mode': 'Enable demo mode (offline, no Azure/Bing)',
                   'save_settings': 'Save Settings',
                   'test_azure': 'Test Azure',
                   'test_bing': 'Test Bing',
                   'kb_group': 'KB / Q&A Store',
                   'qa_path': 'QA JSON path (NDJSON)',
                   'kb_suggest': 'Show similar Q&A before send',
                   'guidance_group': 'Guidance Parameters',
                   'force_interview': 'Always use Guided (Q&A)',
                   'force_full_label': 'Always use Full Analysis',
                   'require_attachment': 'Full analysis requires attachment (affects auto selection)',
                   'start_interview_pref': 'Start new chat with Q&A first',
                   'min_len_label': 'Min text length (for auto decision) ≥',
                   'dup_th_label': 'Similarity threshold (0–1)',
                   'dup_streak_label': 'Consecutive duplicate count (>=)',
                   'auto_full_n_label': 'Q&A accumulation count (auto merge)',
                   'keywords_label': 'Keywords (case-insensitive, comma or newline separated)',
                   'help_title': 'Help',
                   'help_search': 'Search',
                   'help_body': '\n'
                                '🛠 MB Repair Assistant — User Guide\n'
                                '\n'
                                '📌 1. Product Overview\n'
                                '\n'
                                'MB Repair Assistant is a motherboard repair diagnostic tool that integrates Azure '
                                'OpenAI, a repair knowledge base (KB), POST code interpretation, guided '
                                'troubleshooting, OCR/image analysis, and a multi-language UI.\n'
                                '\n'
                                '✅ 2. Key Features\n'
                                'Feature\tDescription\n'
                                '🧠 AI Fault Analysis\tProvides full repair diagnostics based on your input or uploaded '
                                'materials\n'
                                '🔎 Guided Q&A\tThe AI asks step-by-step questions to locate root causes\n'
                                '📂 Attachment Support\tParses PDF / text / board photos (OCR & analysis)\n'
                                '🧾 Repair KB\tBuilt-in reasoning logic for EC, Power Button, POST codes, etc.\n'
                                '🌐 Bing Web Search\tFetches extra references (requires company domain or API key)\n'
                                '🛡 Corporate Network Restriction\tNetwork features require ADVANTECH.CORP domain\n'
                                '🌍 Multi-language UI\tChinese, English, Japanese, Korean, Polish, Portuguese\n'
                                '💾 QA Auto-save\tAutomatically records Q&A to qa_log.ndjson\n'
                                '🌗 Appearance Modes\tDark mode / High-contrast mode\n'
                                '⌨ Quick Input\tEnter to send, Ctrl+Enter for newline\n'
                                '\n'
                                '🧭 3. Workflow\n'
                                'Step 1｜Describe the issue or upload data\n'
                                'You may:\n'
                                '- Type symptoms or measurement results\n'
                                '- Upload: board photos, PDF/text, or repair logs\n'
                                '⚠ Do not upload schematics, BOMs, or other sensitive documents.\n'
                                '\n'
                                'Step 2｜Choose analysis mode (automatic or manual)\n'
                                'Mode\tBehavior\n'
                                'Guided Q&A\tAI asks follow-up questions; you enter measurements/answers\n'
                                'Full Analysis\tAI generates a full structured repair report\n'
                                '\n'
                                'In Settings:\n'
                                '✅ “Always use Full Analysis” — always produce a complete report\n'
                                '✅ “Always use Guided” — always use step-by-step Q&A\n'
                                '\n'
                                '🔧 Reply modes (left “Reply Mode” dropdown)\n'
                                '\n'
                                'Smart Analysis (smart)\n'
                                '- Uses the built-in program logic (orchestrate_analysis) and may reference attachments when appropriate.\n'
                                '\n'
                                'Pure GPT (gpt / direct_chat_pure)\n'
                                '- You can still upload files, but this mode ignores attachments and only uses your chat input.\n'
                                '\n'
                                'GPT + Files (gpt_file / direct_chat)\n'
                                '- Sends your prompt together with uploaded file contents to GPT, ideal for PDF, logs, reports, or board photos.\n'
                                '\n'
                                'Step 3｜AI outputs repair diagnostics\n'
                                'Full Analysis always returns a structured report with these sections:\n'
                                '🧭 Summary of findings\n'
                                '🔧 Troubleshooting steps\n'
                                '🧠 Logical reasoning\n'
                                '🔎 References & similar cases\n'
                                '✅ Next steps & risk assessment\n'
                                '\n'
                                '⚙ 4. Interface & Controls\n'
                                '📁 Left panel\n'
                                'Feature\tPurpose\n'
                                'Upload Files\tProvide files or images for analysis\n'
                                'Uploaded Files\tManage or remove uploaded items\n'
                                'Language Switch\tChange UI language instantly\n'
                                'Web Search Toggle\tEnable/disable Bing search\n'
                                '\n'
                                '⚙ System Tools\n'
                                'Button\tBehavior\n'
                                'New Conversation\tClear history and start a new session\n'
                                "Copy Last Reply\tCopy AI's last reply to clipboard or report\n"
                                'Export Log\tDownload session log\n'
                                'Clear View\tClear the chat area (session context preserved)\n'
                                '\n'
                                '🌗 Appearance\n'
                                '✅ Dark Mode\n'
                                '✅ High Contrast Mode\n'
                                '\n'
                                '🔧 Advanced Settings\n'
                                'Setting\tPurpose\n'
                                'Azure API Connection\tEnable AI repair analysis\n'
                                'Demo Mode\tOffline testing without Azure\n'
                                'QA Auto Save\tSave Q&A into qa_log.ndjson\n'
                                'Suggested QA\tShow similar KB Q&A before sending\n'
                                'Repair Mode\tChoose between full analysis / guided\n'
                                'Keyword Trigger\tAutomatically use full analysis if keywords detected\n'
                                '\n'
                                '🧠 5. Built-in Repair Knowledge (examples)\n'
                                'Power Button (PWRBTN# / FP_PWR_BTN_S#)\n'
                                '- Idle: 3.3V pull-up\n'
                                '- Press: should pulse to 0V (50–500 ms)\n'
                                'Possible issues:\n'
                                '- ESD protection damage\n'
                                '- Pull-up resistor or trace open\n'
                                '- EC not powered / 3V3_ALW missing\n'
                                '- SIO / EC pin damage\n'
                                '- PCH AON reset line abnormal\n'
                                '\n'
                                '📌 Common POST Codes\n'
                                'Code\tMeaning\n'
                                '55\tMemory not detected / seating issue\n'
                                'A2\tStuck on SATA/USB initialization\n'
                                '00\tCPU not starting / VRM or PGOOD issue\n'
                                'D6\tGraphics initialization failure\n'
                                'FF\tCPU power or BIOS failure\n'
                                'C0\tBIOS corruption or flash read error\n'
                                '\n'
                                '⛔ 6. Security & Network Restrictions (important)\n'
                                '✅ Network features (Bing / Azure) require ADVANTECH.CORP domain\n'
                                '❌ Otherwise, external connections will be blocked automatically\n'
                                '\n'
                                '⌨ 7. Shortcuts\n'
                                'Action\tShortcut\n'
                                'Send message\tEnter\n'
                                'New line\tCtrl + Enter\n'
                                'Zoom In/Out\tCtrl + / -\n'
                                '\n'
                                '🧾 8. QA Log Format\n'
                                'Q&A entries are saved to: qa_log.ndjson\n'
                                'Example:\n'
                                '{"question":"Device won\'t power on, 3VSB OK","answer":"Measure PWRBTN# for 3.3V→0V '
                                'pulse", "lang":"en", "created_at":"2025-11-10 10:30"}\n'
                                '\n'
                                '🎯 Best Practices\n'
                                '✔ Upload board photos + measurements for better accuracy\n'
                                '✔ Use Guided mode first, then Full Analysis to conclude\n'
                                '✔ Leverage QA KB to speed up future diagnosis\n'
                                '✔ For codes 00/FF, measure VRM PGOOD & VCORE first\n'
                                "✔ If PWRBTN doesn't trigger, rule out EC & 3V3_ALW first\n",
                   'input_placeholder': 'Please enter your question or measurements…',
                   'app_title': 'Motherboard Repair Assistant — Azure OpenAI',
                   'qaplus_quality': 'ChatGPT+ Quality Mode (stricter structure / self-heal / retry)',
                   'enable_grounding': 'Enable Domain Knowledge (Grounding)',
                   'azure_depl_label': 'Azure deployment',
                   'azure_depl_set': 'Azure deployment set to: {val}'},
    '日本語': {   'upload_warning': '⚠️ 回路図・レイアウト・BOM などの機密資料はアップロードしないでください。問題に関連する非機密ファイルのみアップロードしてください。',
               'tab_chat': 'チャット',
               'tab_settings': '設定',
               'tab_help': 'ヘルプ',
               'greet': 'こんにちは、マザーボード修理アドバイザーです。故障状況や測定値を入力してください。',
               'enter_prompt': '質問または測定値を入力してください。',
               'mode_idle': '待機中',
               'mode_interview': '対話型 Q&A ({idx}/{total})',
               'mode_full': '詳細分析（構造化）',
               'mode_error': 'エラー',
               'lang_switched': '言語を {lang} に切り替えました。',
               'uploaded_files': '🗂 アップロード済みファイル',
               'upload': 'アップロード',
               'remove_sel': '選択を削除',
               'clear_all': 'すべてクリア',
               'enable_bing': 'Web検索を有効化（Bing）',
               'lang_label': '言語 / Language',
               'sys_tools': '⚙️ システムツール',
               'new_chat': '新しいチャット',
               'copy_last': '最後の回答をコピー',
               'export_log': 'ログをエクスポート',
               'clear_screen': '画面をクリア',
               'appearance': '外観（ダーク/ハイコントラスト）',
               'dark_mode': 'ダークモード',
               'hc_mode': 'ハイコントラストモード',
               'enter_send': 'Enterで送信（Ctrl+Enterで改行）',
               'force_full': '完全な分析を生成',
               'reply_mode_label': '回答モード',
               'reply_mode_logic': 'スマート分析モード',
               'reply_mode_direct': '純粋 GPT モード',
               'reply_mode_gpt_file': 'GPT＋ファイルモード',
               'send': '送信',
               'chat_title': '💬 チャット（v4.0.0：フル+ダーク+ヘルプ）',
               'settings_cloud': 'クラウド接続',
               'demo_mode_title': '🧪 デモモード',
               'demo_mode': 'デモモードを有効にする（オフライン）',
               'save_settings': '設定を保存',
               'test_azure': 'Azureをテスト',
               'test_bing': 'Bingをテスト',
               'kb_group': 'KB / Q&A',
               'qa_path': 'QA JSON パス (NDJSON)',
               'kb_suggest': '送信前に類似Q&Aを表示',
               'guidance_group': 'Guidance Parameters',
               'force_interview': 'Always use Guided (Q&A)',
               'force_full_label': 'Always use Full Analysis',
               'require_attachment': 'Full analysis requires attachment (affects auto selection)',
               'start_interview_pref': 'Start new chat with Q&A first',
               'min_len_label': 'Min text length (for auto decision) ≥',
               'dup_th_label': 'Similarity threshold (0–1)',
               'dup_streak_label': 'Consecutive duplicate count (>=)',
               'auto_full_n_label': 'Q&A accumulation count (auto merge)',
               'keywords_label': 'Keywords (case-insensitive, comma or newline separated)',
               'help_title': 'ヘルプ',
               'help_search': '検索',
               'help_body': '\n'
                            '🛠 MB Repair Assistant — 使い方ガイド\n'
                            '\n'
                            '📌 1. 製品概要\n'
                            '\n'
                            'MB Repair Assistant は、Azure '
                            'OpenAI、修理ナレッジベース（KB）、POSTコード解析、ガイド付きトラブルシューティング、OCR/画像解析、多言語UIを統合したマザーボード修理向け診断ツールです。\n'
                            '\n'
                            '✅ 2. 主な機能一覧\n'
                            '機能\t説明\n'
                            '🧠 AI故障解析\t入力またはアップロードした情報に基づき修理診断を提供\n'
                            '🔎 ガイドQ&A\tAIがステップごとに質問し根本原因を特定\n'
                            '📂 添付ファイル対応\tPDF / テキスト / ボード写真（OCR と解析）を処理\n'
                            '🧾 修理KB\tEC、電源ボタン、POSTコード等の推論ロジックを内蔵\n'
                            '🌐 Bing検索\t追加の参考情報を取得（会社ドメインまたはAPIキーが必要）\n'
                            '🛡 ネットワーク制限\tネット機能は ADVANTECH.CORP ドメインが必要\n'
                            '🌍 多言語UI\t中国語、英語、日本語、韓国語、ポーランド語、ポルトガル語\n'
                            '💾 QA自動保存\tqa_log.ndjson にQ&Aを自動記録\n'
                            '🌗 表示モード\tダークモード / ハイコントラスト\n'
                            '⌨ 入力ショートカット\tEnterで送信、Ctrl+Enterで改行\n'
                            '\n'
                            '🧭 3. 使用手順\n'
                            'Step1｜問題を記述またはデータをアップロード\n'
                            'Step2｜解析モードを選択（ガイド or フル解析）\n'
                            'Step3｜AIが結果を出力（原因・手順・リスク）\n'
                            '\n'
                            '🔧 回答モード（左側の「回答モード」ドロップダウン）\n'
                            '\n'
                            'スマート分析モード（smart）\n'
                            '－ 組み込みの分析ロジック（orchestrate_analysis）を利用し、必要に応じて添付ファイルも考慮します。\n'
                            '\n'
                            '純粋 GPT モード（gpt / direct_chat_pure）\n'
                            '－ ファイルをアップロードしても、このモードは添付を無視し、チャット欄に入力した内容のみで応答します。\n'
                            '\n'
                            'GPT＋ファイルモード（gpt_file / direct_chat）\n'
                            '－ 入力テキストとアップロードしたファイル内容をまとめて GPT に渡し、PDF・ログ・レポート・ボード写真などの解析に適しています。\n'
                            '\n'
                            '⚠ 回路図やBOMなどの機密ファイルはアップロードしないでください。\n'
                            '\n'
                            '（以下、英語の構成に準拠した詳細説明を同様に記載）\n',
               'input_placeholder': '質問または測定値を入力してください…',
               'app_title': 'マザーボード修理アシスタント — Azure OpenAI',
               'qaplus_quality': 'ChatGPT+ 品質モード（厳格構造／自己修復／リトライ）',
               'enable_grounding': 'ドメイン知識を有効化（Grounding）',
               'azure_depl_label': 'Azure デプロイ / deployment',
               'azure_depl_set': 'Azure デプロイが設定されました：{val}'},
    '한국어': {   'upload_warning': '⚠️ 회로도, 보드 레이아웃, BOM 등 기밀 문서는 업로드하지 마세요. 문제와 관련된 비기밀 파일만 업로드하세요.',
               'tab_chat': '대화',
               'tab_settings': '설정',
               'tab_help': '도움말',
               'greet': '안녕하세요, 메인보드 수리 어시스턴트입니다. 증상이나 측정값을 적어주세요.',
               'enter_prompt': '질문이나 측정값을 입력하세요.',
               'mode_idle': '대기 중',
               'mode_interview': '질문 유도 중 ({idx}/{total})',
               'mode_full': '전체 분석 (구조화)',
               'mode_error': '오류',
               'lang_switched': '{lang}(으)로 변경되었습니다.',
               'uploaded_files': '🗂 업로드된 파일',
               'upload': '업로드',
               'remove_sel': '선택 삭제',
               'clear_all': '모두 지우기',
               'enable_bing': '웹 검색 사용 (Bing)',
               'lang_label': '언어 / Language',
               'sys_tools': '⚙️ 시스템 도구',
               'new_chat': '새 대화',
               'copy_last': '마지막 답변 복사',
               'export_log': '로그 내보내기',
               'clear_screen': '화면 지우기',
               'appearance': '디자인 (다크/고대비)',
               'dark_mode': '다크 모드',
               'hc_mode': '고대비 모드',
               'enter_send': 'Enter 전송 (Ctrl+Enter 줄바꿈)',
               'force_full': '전체 분석 생성',
               'reply_mode_label': '응답 모드',
               'reply_mode_logic': '스마트 분석 모드',
               'reply_mode_direct': '순수 GPT 모드',
               'reply_mode_gpt_file': 'GPT+파일 모드',
               'send': '전송',
               'chat_title': '💬 대화 (v4.0.0: 전체 + 다크 + 도움말)',
               'settings_cloud': '클라우드 연결',
               'demo_mode_title': '🧪 데모 모드',
               'demo_mode': '데모 모드 사용 (오프라인)',
               'save_settings': '설정 저장',
               'test_azure': 'Azure 테스트',
               'test_bing': 'Bing 테스트',
               'kb_group': 'KB / Q&A',
               'qa_path': 'QA JSON 경로 (NDJSON)',
               'kb_suggest': '전송 전에 유사 Q&A 표시',
               'guidance_group': 'Guidance Parameters',
               'force_interview': 'Always use Guided (Q&A)',
               'force_full_label': 'Always use Full Analysis',
               'require_attachment': 'Full analysis requires attachment (affects auto selection)',
               'start_interview_pref': 'Start new chat with Q&A first',
               'min_len_label': 'Min text length (for auto decision) ≥',
               'dup_th_label': 'Similarity threshold (0–1)',
               'dup_streak_label': 'Consecutive duplicate count (>=)',
               'auto_full_n_label': 'Q&A accumulation count (auto merge)',
               'keywords_label': 'Keywords (case-insensitive, comma or newline separated)',
               'help_title': '도움말',
               'help_search': '검색',
               'help_body': '\n'
                            '🛠 MB Repair Assistant — 사용 설명서\n'
                            '\n'
                            '📌 1. 제품 소개\n'
                            '\n'
                            'MB Repair Assistant는 Azure OpenAI, 수리 지식베이스(KB), POST 코드 해석, 가이드형 문제 해결, OCR/이미지 분석, 웹 '
                            '검색(Bing), 다국어 UI를 통합한 메인보드 수리 진단 도구입니다.\n'
                            '\n'
                            '✅ 2. 주요 기능 개요\n'
                            '기능\t설명\n'
                            '🧠 AI 장애 분석\t입력 또는 업로드한 자료를 기반으로 종합적인 수리 진단 제공\n'
                            '🔎 단계별 Q&A\tAI가 단계별로 질문하여 근본 원인을 찾아냄\n'
                            '📂 첨부파일 지원\tPDF / 텍스트 / 보드 사진(OCR 및 분석) 지원\n'
                            '🧾 수리 지식베이스(KB)\tEC, 전원 버튼, POST 코드 등의 추론 로직 포함\n'
                            '🌐 Bing 웹검색\t추가 참조 정보 획득(회사 도메인 또는 API 키 필요)\n'
                            '🛡 기업 네트워크 제한\tADVANTECH.CORP 도메인 필요\n'
                            '🌍 다국어 UI\t중국어, 영어, 일본어, 한국어, 폴란드어, 포르투갈어\n'
                            '💾 QA 자동 저장\tqa_log.ndjson에 Q&A 자동 기록\n'
                            '🌗 표시 모드\t다크 모드 / 고대비\n'
                            '⌨ 빠른 입력\tEnter: 전송, Ctrl+Enter: 줄바꿈\n'
                            '\n'
                            '🔧 응답 모드 (왼쪽 "응답 모드" 드롭다운)\n'
                            '\n'
                            '스마트 분석 모드 (smart)\n'
                            '- 내장된 분석 로직(orchestrate_analysis)을 사용하며, 필요 시 첨부파일 내용을 함께 고려합니다.\n'
                            '\n'
                            '순수 GPT 모드 (gpt / direct_chat_pure)\n'
                            '- 파일을 업로드해도 이 모드는 첨부파일을 무시하고, 채팅 입력 내용만으로 응답합니다.\n'
                            '\n'
                            'GPT + 파일 모드 (gpt_file / direct_chat)\n'
                            '- 입력한 텍스트와 업로드된 파일 내용을 함께 GPT에 전달하며, PDF, 로그, 보고서, 보드 사진 분석에 적합합니다.\n'
                            '\n'
                            '(상세 사용 절차 및 권장 사항은 영어 버전과 동일)\n',
               'input_placeholder': '질문 또는 측정값을 입력하세요…',
               'app_title': '메인보드 수리 도우미 — Azure OpenAI',
               'qaplus_quality': 'ChatGPT+ 품질 모드(엄격 구조/자가복구/재시도)',
               'enable_grounding': '도메인 지식 사용(Grounding)',
               'azure_depl_label': 'Azure 배포 / 배치',
               'azure_depl_set': 'Azure 배포가 설정되었습니다: {val}'},
    'Polski': {   'upload_warning': '⚠️ Nie przesyłaj schematów, layoutów, BOM-ów ani poufnych dokumentów '
                                    'technicznych. Przesyłaj tylko niepoufne pliki związane z problemem.',
                  'tab_chat': 'Czat',
                  'tab_settings': 'Ustawienia',
                  'tab_help': 'Pomoc',
                  'greet': 'Cześć, jestem Asystentem naprawy płyty głównej. Opisz usterkę lub podaj pomiary.',
                  'enter_prompt': 'Wpisz pytanie albo wartości pomiarów.',
                  'mode_idle': 'Bezczynny / czeka na dane',
                  'mode_interview': 'Wywiad krok-po-kroku ({idx}/{total})',
                  'mode_full': 'Pełna analiza (ustrukturyzowana)',
                  'mode_error': 'Błąd',
                  'lang_switched': 'Zmieniono język na: {lang}.',
                  'uploaded_files': '🗂 Wgrane pliki',
                  'upload': 'Wgraj',
                  'remove_sel': 'Usuń zaznaczone',
                  'clear_all': 'Wyczyść wszystko',
                  'enable_bing': 'Włącz wyszukiwanie w sieci (Bing)',
                  'lang_label': 'Język / Language',
                  'sys_tools': '⚙️ Narzędzia systemowe',
                  'new_chat': 'Nowy czat',
                  'copy_last': 'Kopiuj ostatnią odpowiedź',
                  'export_log': 'Eksportuj log',
                  'clear_screen': 'Wyczyść ekran',
                  'appearance': 'Wygląd (ciemny / wysoki kontrast)',
                  'dark_mode': 'Tryb ciemny',
                  'hc_mode': 'Tryb wysokiego kontrastu',
                  'enter_send': 'Enter wysyła (Ctrl+Enter nowa linia)',
                  'force_full': 'Wygeneruj pełną analizę',
                  'reply_mode_label': 'Tryb odpowiedzi',
                  'reply_mode_logic': 'Tryb analizy inteligentnej',
                  'reply_mode_direct': 'Czysty tryb GPT',
                  'reply_mode_gpt_file': 'Tryb GPT + pliki',
                  'send': 'Wyślij',
                  'chat_title': '💬 Czat (v4.0.0: pełny + ciemny + pomoc)',
                  'settings_cloud': 'Połączenie z chmurą',
                  'demo_mode_title': '🧪 Tryb demo',
                  'demo_mode': 'Włącz tryb demo (offline)',
                  'save_settings': 'Zapisz ustawienia',
                  'test_azure': 'Testuj Azure',
                  'test_bing': 'Testuj Bing',
                  'kb_group': 'KB / Baza Q&A',
                  'qa_path': 'Ścieżka do QA JSON (NDJSON)',
                  'kb_suggest': 'Pokaż podobne Q&A przed wysłaniem',
                  'guidance_group': 'Guidance Parameters',
                  'force_interview': 'Always use Guided (Q&A)',
                  'force_full_label': 'Always use Full Analysis',
                  'require_attachment': 'Full analysis requires attachment (affects auto selection)',
                  'start_interview_pref': 'Start new chat with Q&A first',
                  'min_len_label': 'Min text length (for auto decision) ≥',
                  'dup_th_label': 'Similarity threshold (0–1)',
                  'dup_streak_label': 'Consecutive duplicate count (>=)',
                  'auto_full_n_label': 'Q&A accumulation count (auto merge)',
                  'keywords_label': 'Keywords (case-insensitive, comma or newline separated)',
                  'help_title': 'Pomoc',
                  'help_search': 'Szukaj',
                  'help_body': '\n'
                               '🛠 MB Repair Assistant — Instrukcja użytkownika\n'
                               '\n'
                               '📌 1. Przegląd produktu\n'
                               '\n'
                               'MB Repair Assistant to narzędzie diagnostyczne do naprawy płyt głównych, integrujące '
                               'Azure OpenAI, bazę wiedzy (KB), interpretację kodów POST, prowadzone rozwiązywanie '
                               'problemów, analizę OCR/obrazów, oraz interfejs '
                               'wielojęzyczny.\n'
                               '\n'
                               '✅ 2. Główne funkcje\n'
                               'Funkcja\tOpis\n'
                               '🧠 Analiza usterek AI\tDostarczanie pełnej diagnozy napraw na podstawie wprowadzonych '
                               'lub przesłanych danych\n'
                               '🔎 Prowadzone Q&A\tAI zadaje pytania krok po kroku, aby zlokalizować przyczynę\n'
                               '📂 Obsługa załączników\tParsowanie PDF / tekstu / zdjęć płyt (OCR i analiza)\n'
                               '🧾 Baza wiedzy\tLogika wnioskowania dla EC, przycisku zasilania, kodów POST itp.\n'
                               '🌐 Wyszukiwanie Bing\tPozyskiwanie dodatkowych odniesień (wymaga domeny firmowej lub '
                               'klucza API)\n'
                               '🛡 Ograniczenia sieci korporacyjnej\tFunkcje sieciowe wymagają domeny ADVANTECH.CORP\n'
                               '🌍 Wielojęzyczny interfejs\tChiński, angielski, japoński, koreański, polski, '
                               'portugalski\n'
                               '💾 Automatyczne zapisywanie QA\tAutomatyczne rejestrowanie Q&A do qa_log.ndjson\n'
                               '🌗 Tryby wyglądu\tTryb ciemny / Wysoki kontrast\n'
                               '⌨ Skróty\tEnter: wyślij, Ctrl+Enter: nowa linia\n'
                               '\n'
                               '🔧 Tryby odpowiedzi (lewe pole „Tryb odpowiedzi”)\n'
                               '\n'
                               'Tryb analizy inteligentnej (smart)\n'
                               '- Używa wbudowanej logiki analizy (orchestrate_analysis) i w razie potrzeby bierze pod uwagę dołączone pliki.\n'
                               '\n'
                               'Czysty tryb GPT (gpt / direct_chat_pure)\n'
                               '- Można wgrywać pliki, ale ten tryb je ignoruje i odpowiada wyłącznie na podstawie treści wpisanej w czacie.\n'
                               '\n'
                               'Tryb GPT + pliki (gpt_file / direct_chat)\n'
                               '- Przekazuje do GPT zarówno wpisaną wiadomość, jak i treść wgranych plików; idealny do analizy PDF-ów, logów, raportów czy zdjęć płyt.\n'
                               '\n'
                               '(Procedury i zalecenia są zgodne z wersją angielską)\n',
                  'input_placeholder': 'Wpisz pytanie lub pomiary…',
                  'app_title': 'Asystent Naprawy Płyt Głównych — Azure OpenAI',
                  'qaplus_quality': 'Tryb jakości ChatGPT+ (bardziej rygorystyczna struktura / samonaprawa / '
                                    'ponawianie)',
                  'enable_grounding': 'Włącz wiedzę domenową (Grounding)',
                  'azure_depl_label': 'Azure deployment',
                  'azure_depl_set': 'Azure deployment ustawiono na: {val}'},
    'Português': {   'upload_warning': '⚠️ Não envie esquemas, layouts, BOMs ou documentos técnicos confidenciais. '
                                       'Envie apenas arquivos não confidenciais relevantes ao problema.',
                     'tab_chat': 'Chat',
                     'tab_settings': 'Configurações',
                     'tab_help': 'Ajuda',
                     'greet': 'Oi, eu sou o assistente de reparo de placa-mãe. Descreva o problema ou envie medições.',
                     'enter_prompt': 'Digite sua pergunta ou valores de medição.',
                     'mode_idle': 'Em espera',
                     'mode_interview': 'Q&A guiado ({idx}/{total})',
                     'mode_full': 'Análise completa (estruturada)',
                     'mode_error': 'Erro',
                     'lang_switched': 'Idioma alterado para: {lang}.',
                     'uploaded_files': '🗂 Arquivos enviados',
                     'upload': 'Enviar',
                     'remove_sel': 'Remover selecionado',
                     'clear_all': 'Limpar tudo',
                     'enable_bing': 'Ativar busca na web (Bing)',
                     'lang_label': 'Idioma / Language',
                     'sys_tools': '⚙️ Ferramentas do sistema',
                     'new_chat': 'Novo chat',
                     'copy_last': 'Copiar última resposta',
                     'export_log': 'Exportar log',
                     'clear_screen': 'Limpar tela',
                     'appearance': 'Aparência (escuro / alto contraste)',
                     'dark_mode': 'Modo escuro',
                     'hc_mode': 'Alto contraste',
                     'enter_send': 'Enter envia (Ctrl+Enter nova linha)',
                     'force_full': 'Gerar análise completa',
                     'reply_mode_label': 'Modo de resposta',
                     'reply_mode_logic': 'Modo de análise inteligente',
                     'reply_mode_direct': 'Modo GPT puro',
                     'reply_mode_gpt_file': 'Modo GPT + arquivos',
                     'send': 'Enviar',
                     'chat_title': '💬 Chat (v4.0.0: completo + escuro + ajuda)',
                     'settings_cloud': 'Conexão com a nuvem',
                     'demo_mode_title': '🧪 Modo demo',
                     'demo_mode': 'Ativar modo demo (offline)',
                     'save_settings': 'Salvar configurações',
                     'test_azure': 'Testar Azure',
                     'test_bing': 'Testar Bing',
                     'kb_group': 'KB / Base de Q&A',
                     'qa_path': 'Caminho do QA JSON (NDJSON)',
                     'kb_suggest': 'Mostrar Q&A similares antes de enviar',
                     'azure_depl_label': 'Implantação Azure',
                     'azure_depl_set': 'Implantação Azure definida para: {val}'}}

    def _t(self, key: str) -> str:
        # Prefer the global settings.language (authoritative), then UI combobox, then fallback to English
        lang = getattr(self.core.settings, "language", None)
        if not lang:
            try:
                lang = self.cbo_lang.get().strip()
            except Exception:
                lang = "繁體中文"
        table = self._lang_table().get(lang, self._lang_table()["English"])
        return table.get(key, self._lang_table()["English"].get(key, key))

    def _update_mode_indicator(self, mode: str):
        color_map = {"idle": "#BBBBBB", "interview": "#FF7F00", "full": "#1E90FF", "error": "#D9534F"}
        idx = getattr(self.core, 'interview_idx', 0)
        total = getattr(self.core.settings, 'auto_full_after_n', 5)
        text_map = {
            "idle": self._t('mode_idle'),
            "interview": self._t('mode_interview').format(idx=idx, total=total),
            "full": self._t('mode_full'),
            "error": self._t('mode_error'),
        }
        self.mode_indicator.config(bg=color_map.get(mode, "#EEEEEE"), text=text_map.get(mode, ''))

    def _append_text(self, text: str, role: str, tag: str, hdr_tag: str):
        self.txt_dialog.config(state="normal")
        time_str = dt.datetime.now().strftime("%H:%M:%S")
        if self.txt_dialog.get("end-1c") != "\n":
            self.txt_dialog.insert("end", "\n")
        header = f"\n{role.upper()} ({time_str})"
        content = f"\n{text}\n"
        self.txt_dialog.insert("end", header, hdr_tag)
        self.txt_dialog.insert("end", content, tag)
        self.txt_dialog.config(state="disabled")
        self.txt_dialog.see("end")
        if role in ("user", "assistant"):
            self.core.history.append({"role": role, "content": text, "time": time_str})

    def _append_user(self, text: str): self._append_text(text, "user", "bubble_user", "hdr_user")
    def _append_ai(self, text: str): self._append_text(text, "assistant", "bubble_ai", "hdr_ai")
    def _append_system(self, text: str): self._append_text(text, "system", "bubble_sys", "hdr_sys")
    def _set_busy(self, busy: bool):
        """Enable/disable main send controls during background processing."""
        try:
            state = "disabled" if busy else "normal"
            if hasattr(self, "btn_send"):
                self.btn_send.config(state=state)
            if hasattr(self, "btn_new_chat"):
                self.btn_new_chat.config(state=state)
        except Exception:
            # UI busy state is best-effort only; ignore errors.
            pass


    def _apply_theme(self):
        style = ttk.Style()
        if self.var_dark.get():
            bg = "#14181F"; fg = "#E6E6E6"
            panel = "#1C232C"
            entry_bg = "#0F1319"
            accent = "#2F92FF"
        else:
            bg = "#F6F7F9"; fg = "#1E1E1E"
            panel = "#FFFFFF"
            entry_bg = "#FFFFFF"
            accent = "#0E7AE6"

        if self.var_hc.get():
            fg = "#000000" if not self.var_dark.get() else "#FFFFFF"
            accent = "#FFDD00"
            style.configure("TFrame", borderwidth=2, relief="solid")
            style.configure("System.TButton", borderwidth=3)
            style.configure("Send.TButton", borderwidth=3)
            style.configure("File.TButton", borderwidth=3)

        try: self.configure(bg=bg)
        except Exception: pass

        for w in (self.tab_chat, self.tab_settings, self.tab_help):
            try: w.configure(style="TFrame")
            except Exception: pass

        try:
            self.txt_dialog.configure(bg=panel, fg=fg, insertbackground=fg)
            self.txt_input.configure(bg=entry_bg, fg=fg, insertbackground=fg)
            self.txt_help.configure(bg=panel, fg=fg, insertbackground=fg)
        except Exception:
            pass

        try:
            self.mode_indicator.configure(bg=accent, fg="#000000" if self.var_hc.get() else "#FFFFFF")
        except Exception:
            pass

        try:
            self.lst_files.configure(bg=panel, fg=fg, highlightbackground=accent, selectbackground=accent)
        except Exception:
            pass

        self.txt_dialog.tag_configure("bubble_user",
            foreground="#0B63B6" if not self.var_dark.get() else "#7FB7FF",
            background="#E8F3FF" if not self.var_dark.get() else "#0B2A4A",
        )
        self.txt_dialog.tag_configure("bubble_ai",
            foreground="#A40000" if not self.var_dark.get() else "#FF8A80",
            background="#FFECEC" if not self.var_dark.get() else "#3A0C0C",
        )
        self.txt_dialog.tag_configure("bubble_sys",
            foreground=fg,
            background="#F4F4F4" if not self.var_dark.get() else "#2A2F36",
        )

    def _apply_guidance_texts(self):
        """Robust refresh for the Guidance block using normalized language names.
        Falls back per-key to English if any translation is missing.
        """
        try:
            lang = getattr(self.core.settings, 'language', '') or ''
            lang = str(lang).strip()
            # normalize common variants
            aliases = {
                '繁體中文': ['繁體中文','中文(繁體)','Chinese (Traditional)','Traditional Chinese','ZH-TW','zh-TW','zh_Hant'],
                'English': ['English','英語','英文','en','EN','en-US'],
                '日本語': ['日本語','Japanese','JA','ja','ja-JP'],
                '한국어': ['한국어','Korean','KO','ko','ko-KR','한국語'],
                'Polski': ['Polski','Polish','PL','pl','pl-PL'],
                'Português': ['Português','Portuguese','PT','pt','pt-BR','pt-PT'],
            }
            norm = None
            for k, arr in aliases.items():
                if lang == k or lang in arr:
                    norm = k
                    break
            if not norm:
                # also try by prefix to be tolerant
                for k, arr in aliases.items():
                    if any(str(lang).lower().startswith(a.lower()) for a in [k]+arr):
                        norm = k; break
            if not norm:
                norm = 'English'

            
# localized strings by language
            L = {
                'English': {
        'azure_depl_label': 'Azure deployment / 部署',
                    'guidance_group': 'Guidance Parameters',
                    'force_interview': 'Always use Guided (Q&A)',
                    'force_full_label': 'Always use Full Analysis',
                    'require_attachment': 'Full analysis requires attachment (affects auto selection)',
                    'start_interview_pref': 'Start new chat with Q&A first',
                    'min_len_label': 'Min text length (for auto decision) ≥',
                    'dup_th_label': 'Similarity threshold (0–1)',
                    'dup_streak_label': 'Consecutive duplicate count (>=)',
                    'auto_full_n_label': 'Q&A accumulation count (auto merge)',
                    'keywords_label': 'Keywords (case-insensitive, comma or newline separated)',
                'app_title': "Assistente de Reparos de Placa‑mãe — Azure OpenAI",
                'qaplus_quality': "Modo de Qualidade ChatGPT+ (estrutura mais rígida / auto‑correção / nova tentativa)",
                'enable_grounding': "Ativar Conhecimento de Domínio (Grounding)",
                },
                '繁體中文': {
        'azure_depl_label': 'Azure deployment / 部署',
                    'guidance_group': '引導模式參數',
                    'force_interview': '始終使用引導（一問一答）',
                    'force_full_label': '始終使用完整分析',
                    'require_attachment': '完整分析必須有附件（影響自動選擇）',
                    'start_interview_pref': '新對話優先使用一問一答',
                    'min_len_label': '文字長度門檻（自動判斷用）≥',
                    'dup_th_label': '相似度門檻（0~1）',
                    'dup_streak_label': '連續重複次數（>=）',
                    'auto_full_n_label': '一問一答累積題數（自動彙整）',
                    'keywords_label': '關鍵字（比對不分大小寫，逗號或換行分隔）',
                },
                '日本語': {
        'azure_depl_label': 'Azure deployment / 部署',
                    'guidance_group': 'ガイダンス設定',
                    'force_interview': '常にガイド（Q&A）を使用',
                    'force_full_label': '常にフル分析を使用',
                    'require_attachment': 'フル分析には添付が必要（自動選択に影響）',
                    'start_interview_pref': '新規チャットはQ&Aを優先',
                    'min_len_label': '自動判定の最小テキスト長 ≥',
                    'dup_th_label': '類似度しきい値 (0–1)',
                    'dup_streak_label': '連続重複回数 (>=)',
                    'auto_full_n_label': 'Q&Aの蓄積数（自動統合）',
                    'keywords_label': 'キーワード（大文字小文字無視、カンマ/改行区切り）',
                },
                '한국어': {
        'azure_depl_label': 'Azure deployment / 部署',
                    'guidance_group': '가이드 설정',
                    'force_interview': '항상 Q&A 가이드 사용',
                    'force_full_label': '항상 전체 분석 사용',
                    'require_attachment': '전체 분석은 첨부 필요(자동 선택에 영향)',
                    'start_interview_pref': '새 대화는 Q&A 우선',
                    'min_len_label': '문자 길이 임계값(자동 판단) ≥',
                    'dup_th_label': '유사도 임계값(0–1)',
                    'dup_streak_label': '연속 중복 횟수(>=)',
                    'auto_full_n_label': 'Q&A 누적 개수(자동 병합)',
                    'keywords_label': '키워드(대소문자 무시, 쉼표/줄바꿈 구분)',
                },
                'Polski': {
        'azure_depl_label': 'Azure deployment / 部署',
                    'guidance_group': 'Parametry prowadzenia',
                    'force_interview': 'Zawsze używaj trybu Q&A',
                    'force_full_label': 'Zawsze używaj pełnej analizy',
                    'require_attachment': 'Pełna analiza wymaga załącznika (wpływa na auto‑wybór)',
                    'start_interview_pref': 'Nowy czat zaczynaj od Q&A',
                    'min_len_label': 'Min. długość tekstu (dla auto decyzji) ≥',
                    'dup_th_label': 'Próg podobieństwa (0–1)',
                    'dup_streak_label': 'Liczba kolejnych duplikatów (>=)',
                    'auto_full_n_label': 'Licznik Q&A (auto scalanie)',
                    'keywords_label': 'Słowa kluczowe (bez rozróżniania wielkości liter, rozdzielane przecinkiem lub nową linią)',
                },
                'Português': {
        'azure_depl_label': 'Azure deployment / 部署',
                'help_body': """
🛠 MB Repair Assistant — Guia do Usuário

📌 1. Visão geral do produto

O MB Repair Assistant é uma ferramenta de diagnóstico para reparo de placas-mãe que integra Azure OpenAI, base de conhecimento de reparo (KB), interpretação de códigos POST, solução de problemas guiada, análise OCR/imagem,  e uma interface multilingue.

✅ 2. Principais recursos
Funcionalidade	Descrição
🧠 Análise de falhas por IA	Fornece diagnóstico completo de reparo com base nas informações inseridas ou carregadas
🔎 Diagnóstico guiado	A IA faz perguntas passo a passo para localizar as causas raiz
📂 Suporte a anexos	Analisa PDF / texto / fotos da placa (OCR e análise)
🧾 KB de reparo	Lógica de raciocínio incorporada para EC, botão de energia, códigos POST etc.
🌐 Pesquisa Bing	Obtém referências adicionais (requer domínio da empresa ou chave API)
🛡 Restrições de rede corporativa	Recursos de rede requerem domínio ADVANTECH.CORP
🌍 UI multilíngue	Chinês, Inglês, Japonês, Coreano, Polonês, Português
💾 Salvamento automático QA	Grava Q&A automaticamente em qa_log.ndjson
🌗 Modos de aparência	Modo escuro / Alto contraste
⌨ Entrada rápida	Enter para enviar, Ctrl+Enter para nova linha

🔧 Modos de resposta (menu suspenso “Modo de resposta” à esquerda)

Modo de Análise Inteligente (smart)
- Usa a lógica de análise integrada (orchestrate_analysis) e, quando adequado, considera também os anexos.

Modo GPT puro (gpt / direct_chat_pure)
- Você pode enviar arquivos, mas este modo ignora os anexos e responde apenas com base no texto digitado no chat.

Modo GPT + arquivos (gpt_file / direct_chat)
- Envia para o GPT tanto o texto digitado quanto o conteúdo dos arquivos anexados; ideal para análise de PDFs, logs, relatórios ou fotos da placa.

(Procedimentos detalhados e recomendações seguem a versão em inglês)
""",
                    'guidance_group': 'Parâmetros de orientação',
                    'force_interview': 'Sempre usar Modo Guiado (Q&A)',
                    'force_full_label': 'Sempre usar Análise Completa',
                    'require_attachment': 'Análise completa requer anexo (afeta a seleção automática)',
                    'start_interview_pref': 'Iniciar novo chat com Q&A',
                    'min_len_label': 'Comprimento mínimo do texto (para decisão automática) ≥',
                    'dup_th_label': 'Limite de similaridade (0–1)',
                    'dup_streak_label': 'Contagem de duplicatas consecutivas (>=)',
                    'auto_full_n_label': 'Contagem de Q&A (mesclagem automática)',
                    'keywords_label': 'Palavras‑chave (sem diferenciar maiúsc./minúsc., separadas por vírgula ou nova linha)',
                },
            }
            D = L.get(norm, L['English'])
            # update StringVars (these exist from build time)
            self.var_txt_guidance.set(D.get('guidance_group', L['English']['guidance_group']))
            self.var_txt_force_interview.set(D.get('force_interview', L['English']['force_interview']))
            self.var_txt_force_full.set(D.get('force_full_label', L['English']['force_full_label']))
            self.var_txt_require_att.set(D.get('require_attachment', L['English']['require_attachment']))
            self.var_txt_start_interview.set(D.get('start_interview_pref', L['English']['start_interview_pref']))
            self.var_txt_min_len.set(D.get('min_len_label', L['English']['min_len_label']))
            self.var_txt_dup_th.set(D.get('dup_th_label', L['English']['dup_th_label']))
            self.var_txt_dup_streak.set(D.get('dup_streak_label', L['English']['dup_streak_label']))
            self.var_txt_auto_full_n.set(D.get('auto_full_n_label', L['English']['auto_full_n_label']))
            self.var_txt_keywords.set(D.get('keywords_label', L['English']['keywords_label']))
        except Exception:
            pass

    def _apply_language_texts(self):

        try:
            if getattr(self, 'lbl_upload_warning', None):
                self.lbl_upload_warning.config(text=self._t('upload_warning'))
        except Exception:
            pass
        # Update checkbutton texts for QA+ and Grounding
        try:
            if hasattr(self, 'chk_qaplus'):
                self.chk_qaplus.config(text=self._t('qaplus_quality'))
            if hasattr(self, 'chk_domain_kb'):
                self.chk_domain_kb.config(text=self._t('enable_grounding'))
        except Exception:
            pass

        # Update window title
        try:
            if hasattr(self, 'root'):
                self.root.title(self._t('app_title'))
        except Exception:
            pass
        # Update Guidance group label if exists
        try:
            if hasattr(self, 'grp_guidance'):
                self.grp_guidance.config(text=self._t('guidance_group'))
        except Exception:
            pass

        # Update tab labels for Chat and Settings
        try:
            if hasattr(self, 'nb'):
                if hasattr(self, 'tab_chat'):
                    self.nb.tab(self.tab_chat, text=self._t('tab_chat'))
                if hasattr(self, 'tab_settings'):
                    self.nb.tab(self.tab_settings, text=self._t('tab_settings'))
        except Exception:
            pass

        # Update Help search label
        try:
            if hasattr(self, 'lbl_help_search'):
                self.lbl_help_search.config(text=self._t('help_search'))
        except Exception:
            pass

        # Update Help tab label with current language
        try:
            if hasattr(self, 'nb') and hasattr(self, 'tab_help'):
                self.nb.tab(self.tab_help, text=self._t('help_title'))
        except Exception:
            pass
        # Refresh input placeholder if needed
        try:
            if self.txt_input.tag_ranges("placeholder") or not self.txt_input.get("1.0","end").strip():
                self.txt_input.config(state="normal")
                self.txt_input.delete("1.0","end")
                self.txt_input.insert("1.0", self._t('input_placeholder'), ("placeholder",))
        except Exception:
            pass
        # Refresh Help body
        try:
            self.txt_help.config(state="normal")
            self.txt_help.delete("1.0","end")
            self.txt_help.insert("1.0", self._t('help_body'))
            self.txt_help.config(state="disabled")
        except Exception:
            pass

        self._apply_guidance_texts()
        lang = self.core.settings.language
        table = self._lang_table().get(lang, self._lang_table()["English"])
        self.nb.tab(self.tab_chat_sf, text=table['tab_chat'])
        self.nb.tab(self.tab_settings_sf, text=table['tab_settings'])
        self.nb.tab(self.tab_help_sf, text=table['tab_help'])
        self.lbl_uploaded.config(text=table['uploaded_files'])
        self.btn_upload.config(text=table['upload'])
        if hasattr(self, 'btn_remove_sel'): self.btn_remove_sel.config(text=table['remove_sel'])
        if hasattr(self, 'btn_clear_all'): self.btn_clear_all.config(text=table['clear_all'])
        # Ensure the actual upload buttons follow multi-language table
        try:
            if hasattr(self, 'btn_remove') and self.btn_remove is not None:
                self.btn_remove.config(text=table.get('remove_sel', self.btn_remove.cget('text')),
                                       state='disabled')
            if hasattr(self, 'btn_clear_files') and self.btn_clear_files is not None:
                self.btn_clear_files.config(text=table.get('clear_all', self.btn_clear_files.cget('text')),
                                            state='disabled')
        except Exception:
            # Do not break language refresh if anything goes wrong here
            pass


        # Reply mode (left) label & options
        try:
            if hasattr(self, 'lbl_reply_mode_left'):
                self.lbl_reply_mode_left.config(text=table.get('reply_mode_label', 'Reply Mode'))
            if hasattr(self, 'cbo_reply_mode_left'):
                # 三種模式：智慧分析模式 / 純 GPT 模式 / GPT + 檔案模式
                opts = [
                    table.get('reply_mode_logic', 'Use program logic'),
                    table.get('reply_mode_direct', 'Direct GPT answer'),
                    table.get('reply_mode_gpt_file', 'GPT + files mode'),
                ]
                self.cbo_reply_mode_left['values'] = opts
                cur = None
                try:
                    cur = self.var_reply_mode.get()
                except Exception:
                    cur = 'smart'
                label_logic = table.get('reply_mode_logic', 'Use program logic')
                label_direct = table.get('reply_mode_direct', 'Direct GPT answer')
                label_gpt_file = table.get('reply_mode_gpt_file', 'GPT + files mode')
                if cur == 'gpt':
                    self.cbo_reply_mode_left.set(label_direct)
                elif cur == 'gpt_file':
                    self.cbo_reply_mode_left.set(label_gpt_file)
                else:
                    self.cbo_reply_mode_left.set(label_logic)
        except Exception:
            pass
        self.btn_new_chat.config(text=table['new_chat'])
        if hasattr(self, 'lbl_sys_tools'): self.lbl_sys_tools.config(text=table['sys_tools'])
        self.btn_copy_last.config(text=table['copy_last'])
        self.btn_export_chat.config(text=table['export_log'])
        self.btn_clear_dialog.config(text=table['clear_screen'])
        self.grp_appearance.config(text=table['appearance'])
        self.chk_dark.config(text=table['dark_mode'])
        self.chk_hc.config(text=table['hc_mode'])
        self.lbl_chat_title.config(text=table['chat_title'])
        self.chk_enter_send.config(text=table['enter_send'])
        self.btn_force_full.config(text=table['force_full'])
        self.btn_send.config(text=table['send'])
        self.lbl_cloud.config(text=table['settings_cloud'])
        self.lbl_demo_group.config(text=table['demo_mode_title'])
        self.chk_demo_mode.config(text=table['demo_mode'])
        self.btn_save_settings.config(text=table['save_settings'])
        self.btn_test_azure.config(text=table['test_azure'])
        self.btn_test_bing.config(text=table['test_bing'])
        self.grp_kb.config(text=table['kb_group'])
        self.lbl_qa_path.config(text=table['qa_path'])
        self.chk_kb_suggest.config(text=table['kb_suggest'])

        # Settings: guidance group
        if hasattr(self, 'lbl_guidance'): self.lbl_guidance.config(text=self._t('guidance_group'))
        if hasattr(self, 'chk_force_interview'): self.chk_force_interview.config(text=self._t('force_interview'))
        if hasattr(self, 'chk_force_full'): self.chk_force_full.config(text=self._t('force_full_label'))
        if hasattr(self, 'chk_require_att'): self.chk_require_att.config(text=self._t('require_attachment'))
        if hasattr(self, 'chk_start_interview'): self.chk_start_interview.config(text=self._t('start_interview_pref'))
        if hasattr(self, 'lbl_min_len'): self.lbl_min_len.config(text=self._t('min_len_label'))
        if hasattr(self, 'lbl_dup_th'): self.lbl_dup_th.config(text=self._t('dup_th_label'))
        if hasattr(self, 'lbl_dup_streak'): self.lbl_dup_streak.config(text=self._t('dup_streak_label'))
        if hasattr(self, 'lbl_auto_full_n'): self.lbl_auto_full_n.config(text=self._t('auto_full_n_label'))
        if hasattr(self, 'lbl_keywords'): self.lbl_keywords.config(text=self._t('keywords_label'))

        # Localize cloud connection labels
        try:
            lang = getattr(self.core.settings, 'language', '') or ''
            def pick(tc, en):
                return tc if '中' in lang or lang in ('繁體中文','中文(繁體)') else en
            self.lbl_cloud.config(text=pick("雲端連線", "Cloud Connection"))
            self.lbl_endpoint.config(text=pick("Azure 端點", "Azure Endpoint"))
            self.lbl_apikey.config(text=pick("Azure API 金鑰", "Azure API Key"))
            self.lbl_apiver.config(text=pick("Azure API 版本", "Azure API Version"))
            self.lbl_deploy.config(text=pick("Azure 部署", "Azure Deployment"))
            self.lbl_bingkey.config(text=pick("Bing 搜尋 API 金鑰（可選）", "Bing Web Search API Key (optional)"))
        except Exception:
            pass


    def _sync_settings_to_ui(self):
        s = _effective_azure_settings(self.core.settings)
        s.azure_endpoint = self.ent_endpoint.get().strip()
        s.azure_api_key = self.ent_apikey.get().strip()
        s.azure_api_version = self.ent_apiver.get().strip()
        s.azure_deployment = self.ent_deploy.get().strip()
        s.bing_api_key = self.ent_bingkey.get().strip()
        s.language = self.cbo_lang.get().strip()
        s.bing_enabled = bool(self.var_web.get())

        s.force_interview = bool(self.var_force_interview.get())
        s.force_full = bool(self.var_force_full.get())
        s.require_attachment_for_full = bool(self.var_require_att.get())
        s.start_with_interview = bool(self.var_start_interview.get())
        s.demo_mode = bool(self.var_demo_mode.get())

        s.dark_mode = bool(self.var_dark.get())
        s.high_contrast = bool(self.var_hc.get())
        try: s.chatgpt_plus_quality = bool(self.var_qaplus.get())
        except Exception: pass
        try: s.use_domain_kb = bool(self.var_domain_kb.get())
        except Exception: pass

        try: s.min_len_full = int(self.var_min_len.get())
        except Exception: pass
        try: s.dup_threshold = max(0.0, min(1.0, float(self.var_dup_th.get())))
        except Exception: pass
        try: s.dup_streak_max = max(1, int(self.var_dup_streak.get()))
        except Exception: pass
        try: s.auto_full_after_n = max(1, int(self.var_auto_full_n.get()))
        except Exception: pass
        s.keywords_custom = self.txt_keywords.get("1.0", "end").strip()

        s.qa_json_path = self.ent_qa_path.get().strip() or "qa_log.ndjson"
        s.kb_suggest_on_send = bool(self.var_kb_suggest.get())
        # Write back merged settings so language & toggles take effect
        # Auto-disable Demo Mode when Azure settings are complete
        try:
            if all([s.azure_endpoint, s.azure_api_key, s.azure_api_version, s.azure_deployment]):
                s.demo_mode = False
                try:
                    self.var_demo_mode.set(False)
                except Exception:
                    pass
        except Exception:
            pass

        try:
            self.core.settings = s
        except Exception:
            pass


    def on_save_settings(self):
        self._sync_settings_to_ui()
        msg = self.core._save_settings(silent=False)
        if msg:
            if "無法儲存" in msg or "Failed" in msg:
                messagebox.showerror("Error", msg)
            else:
                messagebox.showinfo("Info", msg)

    
    def _refresh_language_all(self):
        """完整刷新所有語系文字、模式狀態與提示。"""
        try:
            self._apply_language_texts()
            self._apply_theme()
            # 重新設定輸入框 placeholder（保留使用者當前輸入）
            try:
                cur = self.txt_input.get("1.0", "end").strip()
                if not cur:
                    self.txt_input.delete("1.0", "end")
                    self.txt_input.insert("1.0", self._t('enter_prompt'))
            except Exception:
                pass
            # 根據目前狀態更新模式指示器 (interview/full/idle/error)
            try:
                if getattr(self.core, 'interview_active', False):
                    self._update_mode_indicator("interview")
                else:
                    self._update_mode_indicator("idle")
            except Exception:
                self._update_mode_indicator("idle")
            # 更新 Help 說明內容（多語版本）
            try:
                self.txt_help.delete("1.0", "end")
                self.txt_help.insert("1.0", self._t('greet'))
            except Exception:
                pass
            # 顯示語系變更提示
            try:
                self._append_system(self._t('lang_switched').format(lang=self.core.settings.language))
            except Exception:
                pass
            # 儲存設定 (silent)
            try:
                self.core._save_settings(silent=True)
            except Exception:
                pass
        except Exception:
            # fallback minimal updates
            try:
                self._apply_language_texts()
                self._update_mode_indicator("idle")
            except Exception:
                pass

    def on_lang_change(self, *_):

        # refresh azure deployment label when language changes
        try:
            if hasattr(self, 'lbl_azure_depl'):
                # immediate update
                self.lbl_azure_depl.config(text=self._t('azure_depl_label'))
                try:
                    # force UI refresh
                    if hasattr(self, 'update_idletasks'):
                        self.update_idletasks()
                    elif hasattr(self, 'master') and hasattr(self.master, 'update_idletasks'):
                        self.master.update_idletasks()
                except Exception:
                    pass
                # schedule a follow-up ensure (some frameworks need a short delay)
                try:
                    if hasattr(self, 'after'):
                        self.after(30, lambda: (self.lbl_azure_depl.config(text=self._t('azure_depl_label')), self.lbl_azure_depl.update_idletasks() if hasattr(self.lbl_azure_depl, 'update_idletasks') else None))
                except Exception:
                    pass
        except Exception:
            pass
        # strong refresh
        try:
            self._apply_language_texts()
            self._apply_guidance_texts()
            self.root.after(100, self._apply_language_texts)
            self.root.after(120, self._apply_guidance_texts)
        except Exception:
            pass
        self._apply_guidance_texts()
        try:
            self.after(0, self._apply_guidance_texts)
        except Exception:
            pass
        # 當語言下拉選單變更時，立即同步設定並刷新整個 UI 的語系文字與樣式
        self._sync_settings_to_ui()
        self._refresh_language_all()
    def on_theme_toggle(self, *_):
        pass
        self._sync_settings_to_ui()
        self._apply_theme()

    def on_test_azure(self):
        self._sync_settings_to_ui()
        if self.core.settings.demo_mode:
            messagebox.showinfo("Demo", "Demo mode enabled, skipping Azure test.")
            return
        s = _effective_azure_settings(self.core.settings)
        if not s.azure_endpoint or not s.azure_api_key or not s.azure_deployment:
            messagebox.showwarning("Warning", "Please set Azure endpoint / key / deployment.")
            return
        if _DNS_GATE_ENABLED and not _in_corp_network():
            messagebox.showerror('Error', '(online features disabled).')
            return
        self._append_system("測試 Azure 連線中...")
        try:
            if not _HAS_OPENAI: raise RuntimeError("缺少 openai 套件")
            client = AzureOpenAI(azure_endpoint=s.azure_endpoint, api_key=s.azure_api_key, api_version=s.azure_api_version)
            r = client.chat.completions.create(
                model=s.azure_deployment or "gpt-4o",
                messages=[{"role": "system", "content": "Reply a short OK."}, {"role": "user", "content": "ping"}],
                max_tokens=8
            )
            messagebox.showinfo("Success", f"Azure OK: {(r.choices[0].message.content or '')[:80]}")
        except Exception as e:
            messagebox.showerror("Error", f"Azure 連線失敗：{e}")

    def on_test_bing(self):
        self._sync_settings_to_ui()
        if self.core.settings.demo_mode:
            messagebox.showinfo("Demo", "Demo mode enabled, skipping Bing test.")
            return
        if not self.core.settings.bing_api_key:
            messagebox.showwarning("Warning", "Please set Bing API Key.")
            return
        self._append_system("測試 Bing 連線中...")
        try:
            url = "https://api.bing.microsoft.com/v7.0/search"
            headers = {"Ocp-Apim-Subscription-Key": self.core.settings.bing_api_key}
            params = {"q": "motherboard test point", "mkt": "zh-TW", "count": 2}
            r = requests.get(url, headers=headers, params=params, timeout=10)  # type: ignore
            r.raise_for_status()
            messagebox.showinfo("Success", "Bing 連線成功！")
        except Exception as e:
            messagebox.showerror("Error", f"Bing 連線失敗：{e}")

    def on_upload(self):
        paths = filedialog.askopenfilenames(
            title="選擇要上傳的檔案",
            filetypes=[("Images/PDF/Text", "*.png;*.jpg;*.jpeg;*.webp;*.pdf;*.txt"), ("All", "*.*")]
        )
        if not paths: return
        added = 0
        for p in paths:
            uf, error = self.core.process_file(p)
            if error: self._append_system(error)
            if uf:
                self.core.uploads.append(uf)
                self.lst_files.insert("end", os.path.basename(p))
                added += 1
        self._append_system(f"已加入 {added} 個檔案。")

        # Optional: auto-run full analysis after upload
        try:
            mode, reply, system_msg = self.core.orchestrate_analysis("（已上傳附件）", self.var_web.get())
            if system_msg: self._append_system(system_msg)
            if reply: self._append_ai(reply)
        except Exception:
            pass
    def on_remove_selected(self):
        sel = list(self.lst_files.curselection())
        if not sel: return
        sel.sort(reverse=True)
        for idx in sel:
            self.lst_files.delete(idx); del self.core.uploads[idx]
        self._append_system("已移除選取的檔案。")

    def on_clear_files(self):
        self.core.uploads.clear()
        self.lst_files.delete(0, "end")
        self._append_system("已清除全部檔案。")

    def on_copy_last(self):
        for item in reversed(self.core.history):
            if item["role"] == "assistant":
                self.clipboard_clear()
                self.clipboard_append(item["content"])
                self._append_system("已複製上次 AI 回覆到剪貼簿。")
                return
        self._append_system("沒有可複製的 AI 回覆。")

    def on_export_chat(self):
        if not self.core.history:
            messagebox.showwarning("Warn", "目前沒有對話紀錄。"); return
        path = filedialog.asksaveasfilename(defaultextension=".json",
                     filetypes=[("JSON", "*.json"), ("Text", "*.txt")])
        if not path: return
        try:
            if path.lower().endswith(".txt"):
                with open(path, "w", encoding="utf-8") as f:
                    for h in self.core.history:
                        f.write(f'[{h["time"]}] {h["role"].upper()}:\n{h["content"]}\n\n')
            else:
                with open(path, "w", encoding="utf-8") as f:
                    json.dump(self.core.history, f, ensure_ascii=False, indent=2)
            messagebox.showinfo("OK", f"已匯出：{path}")
        except Exception as e:
            messagebox.showerror("Error", str(e))

    def on_clear_dialog(self, mode: str = "pure"):
        txt = self.txt_dialog
        try: txt.config(state="normal")
        except Exception: pass

        if mode == "keep_last_pair":
            last_assist_idx = txt.search("\nASSISTANT ", "end-1c", backwards=True)
            anchor_idx = last_assist_idx or txt.search("\nUSER ", "end-1c", backwards=True)
            content_all = txt.get("1.0", "end-1c")
            txt.delete("1.0", "end")
            if anchor_idx:
                start_idx = anchor_idx
                tail = content_all[txt.count("1.0", start_idx, "chars")[0]:]
                txt.insert("1.0", tail)
            txt.see("end")
        elif mode == "clear_all":
            txt.delete("1.0", "end")
            self.core.history.clear(); self.core.asked_questions.clear(); self.core.qa_pairs.clear()
            self.core.last_ai_question = None; self.core.dup_streak = 0; self.core.interview_q_count = 0
            self.core.interview_plan = []; self.core.interview_idx = 0; self.core.plan_source_summary = ""
            self.core.interview_active = False
            txt.see("end"); self._update_mode_indicator("idle")
        else:
            txt.delete("1.0", "end"); txt.see("end")

        try: txt.config(state="disabled")
        except Exception: pass

    def on_new_chat(self):
        self.core.history.clear(); self.core.asked_questions.clear(); self.core.qa_pairs.clear()
        self.core.last_ai_question = None; self.core.dup_streak = 0; self.core.interview_q_count = 0
        self.core.interview_plan = []; self.core.interview_idx = 0; self.core.plan_source_summary = ""
        self.core.interview_active = False
        self.txt_dialog.delete("1.0", "end")
        self._update_mode_indicator("idle")
        self._append_ai(self._t('greet'))

    def on_force_full(self):
        self.core.interview_active = False
        self.core.settings.force_full = True
        self.core.interview_q_count = 0
        self.core.last_ai_question = None
        self._append_system("已切換為：**直接產出完整分析**（下一輪生效）。請再次送出您的問題或描述。")
        self._update_mode_indicator("full")

    
    def on_send(self):
        user_text = self.txt_input.get("1.0", "end").strip()
        if not user_text:
            self._append_system(self._t('enter_prompt'))
            return
        try:
            self._sync_settings_to_ui()
        except Exception as e:
            self._append_system(f"[DEBUG] _sync_settings_to_ui 例外：{e}")

        # KB Suggest (維持原本功能)
        try:
            if self.core.settings.kb_suggest_on_send and user_text:
                rows = self.core.qa_json_search(user_text, top_n=3)
                if rows:
                    tips = ["[KB Suggest]"]
                    for s, q, a, ts in rows:
                        tips.append(f"- {ts} • {q} → {a[:80]}...")
                    self._append_system("\n".join(tips))
        except Exception as e:
            self._append_system(f"[DEBUG] KB suggest 例外：{e}")

        try:
            self._update_mode_indicator("full")
            self._append_user(user_text)
            self.txt_input.delete("1.0", "end")
        except Exception as e:
            self._append_system(f"[DEBUG] append user 例外：{e}")

        # 讀取回答模式（智慧分析 / 純 GPT / GPT+檔案）
        try:
            mode_sel = "smart"
            if hasattr(self, "var_reply_mode"):
                v = (self.var_reply_mode.get() or "").strip()
                if v in ("smart", "gpt", "gpt_file"):
                    mode_sel = v
        except Exception:
            mode_sel = "smart"

        # 背景執行，避免 GUI 凍結
        self._set_busy(True)
        self._append_system("[DEBUG] 問題已送出，開始背景處理，請稍候...")

        def _worker():
            dbg_msgs = []
            reply = ""
            mode = "full"
            system_msg = ""

            try:
                if mode_sel == "gpt_file":
                    dbg_msgs.append("[DEBUG] reply_mode=gpt_file (GPT + file, no logic)")
                    try:
                        text_blobs, img_b64s = self.core._gather_upload_context()
                    except Exception:
                        text_blobs, img_b64s = [], []
                    sys_msg = self.core._build_system_prompt("chat")
                    user_parts = self.core._build_user_parts(
                        user_text=user_text,
                        text_blobs=text_blobs,
                        img_b64s=img_b64s,
                        web_snippets="",
                        post_code_ref="",
                        mode="chat",
                    )
                    try:
                        reply = self.core._call_azure(sys_msg, user_parts, max_tokens=1800)
                    except Exception as e:
                        reply = f"[Azure Error] {e}"
                elif mode_sel == "gpt":
                    dbg_msgs.append("[DEBUG] reply_mode=pure_gpt")
                    reply = self.core.direct_chat_pure(user_text)
                    try:
                        dbg_msgs.append(f"[DEBUG] pure_gpt reply_len={len(reply) if isinstance(reply, str) else 0}")
                    except Exception:
                        pass
                else:
                    dbg_msgs.append("[DEBUG] reply_mode=smart (orchestrate_analysis)")
                    mode, reply, system_msg = self.core.orchestrate_analysis(user_text, False)
                    try:
                        dbg_msgs.append(f"[DEBUG] orchestrate 結果 mode={mode}, reply_len={len(reply) if reply else 0}")
                    except Exception:
                        pass
            except Exception as e:
                system_msg = f"[DEBUG] 回覆流程例外：{e}"
                reply = ""
                mode = "full"

            if not reply or not str(reply).strip():
                reply = "（系統）目前未取得模型回覆，已使用安全預設答覆。請回報此狀況。"

            def _on_finish():
                try:
                    for msg in dbg_msgs:
                        self._append_system(msg)
                    if system_msg:
                        self._append_system(system_msg)
                    self._append_ai(reply)
                    self._update_mode_indicator(mode)
                finally:
                    self._set_busy(False)

            self.after(0, _on_finish)

        threading.Thread(target=_worker, daemon=True).start()

    def _build_ui(self):

        def _select_tab_local(idx):
            try:
                self.nb.select(idx)
                try:
                    self.btn_tab_chat.config(relief='flat')
                    self.btn_tab_settings.config(relief='flat')
                    self.btn_tab_help.config(relief='flat')
                    if idx == 0:
                        self.btn_tab_chat.config(relief='sunken')
                    elif idx == 1:
                        self.btn_tab_settings.config(relief='sunken')
                    else:
                        self.btn_tab_help.config(relief='sunken')
                except Exception:
                    pass
            except Exception:
                pass

        # expose as attribute so other callbacks can call it
        self._select_tab = _select_tab_local

        
        
        # --- Notebook tab color style (replace previous added buttons) ---
        try:
            style = ttk.Style()
            # Use a custom style name to avoid overriding other styles
            style.configure('Colored.TNotebook.Tab', background="#0895DB", foreground='white', padding=(6,2))
            # Apply the style to all notebook tabs via map (note: exact appearance may vary by OS/theme)
            style.map('TNotebook.Tab', background=[('selected', "#847E57"), ('!selected', '#E8EEF9')], foreground=[('selected','white'),('!selected','black')])
        except Exception:
            pass

        self.nb = ttk.Notebook(self)
        self.tab_chat_sf = ScrollableFrame(self.nb)
        self.tab_chat = self.tab_chat_sf.body
        self.tab_settings_sf = ScrollableFrame(self.nb)
        self.tab_settings = self.tab_settings_sf.body
        self.tab_help_sf = ScrollableFrame(self.nb)
        self.tab_help = self.tab_help_sf.body
        
        # Create small solid-color square icons for each tab so the icon is always visible at left of the tab label
        try:
            # 12x12 single-color images
            self._tab_img_chat = tk.PhotoImage(width=16, height=16)
            self._tab_img_chat.put(("#{:02x}{:02x}{:02x}".format(0x0E,0x7A,0xE6),), to=(0,0,15,15))
            self._tab_img_settings = tk.PhotoImage(width=16, height=16)
            self._tab_img_settings.put(("#{:02x}{:02x}{:02x}".format(0x2E,0xAD,0x59),), to=(0,0,15,15))
            self._tab_img_help = tk.PhotoImage(width=16, height=16)
            self._tab_img_help.put(("#{:02x}{:02x}{:02x}".format(0xFF,0x8C,0x00),), to=(0,0,15,15))
        except Exception:
            # fallback to None if PhotoImage not available
            self._tab_img_chat = None
            self._tab_img_settings = None
            self._tab_img_help = None

        self.nb.add(self.tab_chat_sf, text=self._t('tab_chat'), image=self._tab_img_chat, compound='left')
        self.nb.add(self.tab_settings_sf, text=self._t('tab_settings'), image=self._tab_img_settings, compound='left')
        self.nb.add(self.tab_help_sf, text=self._t('help_title'), image=self._tab_img_help, compound='left')
        self.nb.pack(fill="both", expand=True)


        # bind tab change to update colored button visual state
        try:
            self.nb.bind('<<NotebookTabChanged>>', lambda e: self._select_tab(self.nb.index('current')))
        except Exception:
            pass

        # initialize button visual (select first tab)
        try:
            self._select_tab(0)
        except Exception:
            pass



        main = ttk.Panedwindow(self.tab_chat, orient="horizontal"); main.pack(fill="both", expand=True)
        left = ttk.Frame(main, padding=8); main.add(left, weight=1)
        # --- Sensitive-file warning (multilingual, always visible) ---
        if getattr(self, 'lbl_upload_warning', None) is None:
            try:
                self.lbl_upload_warning = tk.Label(left, text=self._t('upload_warning'),
                                                   fg='#CC0000', justify='left', wraplength=280,
                                                   font=("Taipei Sans TC Beta", 10, "bold"))
                self.lbl_upload_warning.pack(anchor='w', pady=(0, 6))
            except Exception:
                pass
        right = ttk.Frame(main, padding=8); main.add(right, weight=4)

        self.mode_indicator = tk.Label(left, text="等待初始化", font=("Taipei Sans TC Beta", 11, "bold"), fg="black", bd=1, relief="solid")
        self.mode_indicator.pack(fill="x", pady=4)



        self.lbl_uploaded = ttk.Label(left, text="🗂 已上傳檔案", font=("Taipei Sans TC Beta", 11, "bold"))
        self.lbl_uploaded.pack(anchor="w", pady=(8, 0))
        self.lst_files = tk.Listbox(left, height=12); self.lst_files.pack(fill="both", expand=True, pady=(4, 6))
        btns_att = ttk.Frame(left); btns_att.pack(fill="x", pady=(2, 8))
        self.btn_upload = ttk.Button(btns_att, text="上傳檔案", style='File.TButton', command=self.on_upload); self.btn_upload.pack(side="left")
        self.btn_remove = ttk.Button(btns_att, text="移除選取", style='File.TButton', command=self.on_remove_selected); self.btn_remove.pack(side="left", padx=6)
        self.btn_clear_files = ttk.Button(btns_att, text="清除全部", style='File.TButton', command=self.on_clear_files); self.btn_clear_files.pack(side="left")
        # Reply mode (smart / pure GPT / GPT+files) placed here (replaces Bing checkbox)
        self.lbl_reply_mode_left = ttk.Label(left, text=self._t('reply_mode_label'))
        self.lbl_reply_mode_left.pack(anchor="w", pady=(8, 0))
        self.cbo_reply_mode_left = ttk.Combobox(left, width=22, state="readonly")
        self.cbo_reply_mode_left.pack(anchor="w")

        try:
            opts = [
                self._t('reply_mode_logic'),
                self._t('reply_mode_direct'),
                self._t('reply_mode_gpt_file')
            ]
            self.cbo_reply_mode_left["values"] = opts
        except Exception:
            opts = []
        try:
            cur = getattr(self, "var_reply_mode", None).get() if hasattr(self, "var_reply_mode") else "smart"
        except Exception:
            cur = "smart"
        try:
            label_logic = self._t('reply_mode_logic')
            label_direct = self._t('reply_mode_direct')
            label_gpt_file = self._t('reply_mode_gpt_file')
            if cur == "gpt":
                self.cbo_reply_mode_left.set(label_direct)
            elif cur == "gpt_file":
                self.cbo_reply_mode_left.set(label_gpt_file)
            else:
                self.cbo_reply_mode_left.set(label_logic)
        except Exception:
            pass

        def _on_reply_mode_left_change(event=None):
            """Reply mode combobox change handler.

            0 -> 智慧分析模式 (smart / program logic)
            1 -> 純 GPT 模式 (gpt / pure GPT)
            2 -> GPT + 檔案模式 (gpt_file / GPT with uploaded files)
            """
            try:
                idx = -1
                try:
                    idx = int(self.cbo_reply_mode_left.current())
                except Exception:
                    # Fallback to text比對（極端狀況才會用到）
                    v = (self.cbo_reply_mode_left.get() or "").strip()
                    label_direct = self._t('reply_mode_direct')
                    label_gpt_file = self._t('reply_mode_gpt_file')
                    if v == label_direct:
                        self.var_reply_mode.set("gpt")
                        return
                    elif v == label_gpt_file:
                        self.var_reply_mode.set("gpt_file")
                        return
                    else:
                        self.var_reply_mode.set("smart")
                        return

                if idx == 1:
                    self.var_reply_mode.set("gpt")
                elif idx == 2:
                    self.var_reply_mode.set("gpt_file")
                else:
                    self.var_reply_mode.set("smart")
            except Exception:
                try:
                    self.var_reply_mode.set("smart")
                except Exception:
                    pass

        try:
            self.cbo_reply_mode_left.bind("<<ComboboxSelected>>", _on_reply_mode_left_change)
        except Exception:
            pass

        ttk.Separator(left, orient="horizontal").pack(fill="x", pady=8)
        self.lbl_lang = ttk.Label(left, text="語言 / Language"); self.lbl_lang.pack(anchor="w")
        LANG_OPTIONS = ["繁體中文", "English", "日本語", "한국어", "Polski", "Português"]
        init_lang = getattr(self.core.settings, "language", "繁體中文")
        if init_lang not in LANG_OPTIONS:
            init_lang = "繁體中文"
            self.core.settings.language = init_lang
        self.cbo_lang = ttk.Combobox(left, values=LANG_OPTIONS, state="readonly")
        self.cbo_lang.set(init_lang)
        self.cbo_lang.bind("<<ComboboxSelected>>", self.on_lang_change)
        self.cbo_lang.pack(fill="x", pady=(2, 8))

        ttk.Separator(left, orient="horizontal").pack(fill="x", pady=8)
        self.lbl_sys_tools = ttk.Label(left, text="⚙️ 系統工具", font=("Taipei Sans TC Beta", 11, "bold")); self.lbl_sys_tools.pack(anchor="w")
        self.btn_new_chat = ttk.Button(left, text="新對話", style='System.TButton', command=self.on_new_chat); self.btn_new_chat.pack(fill="x", pady=2)
        self.btn_copy_last = ttk.Button(left, text="複製上次回覆", style='System.TButton', command=self.on_copy_last); self.btn_copy_last.pack(fill="x", pady=2)
        self.btn_export_chat = ttk.Button(left, text="匯出記錄", style='System.TButton', command=self.on_export_chat); self.btn_export_chat.pack(fill="x", pady=2)

        self.btn_clear_dialog = ttk.Button(left, text="清除畫面", style='System.TButton', command=self.on_clear_dialog)
        self.btn_clear_dialog.pack(fill="x", pady=2)
        self.btn_clear_dialog.bind("<Shift-Button-1>", lambda e: self.on_clear_dialog(mode="keep_last_pair"))
        self.btn_clear_dialog.bind("<Control-Button-1>", lambda e: self.on_clear_dialog(mode="clear_all"))

        self.grp_appearance = ttk.LabelFrame(left, text="外觀（深色/高對比）")
        self.grp_appearance.pack(fill="x", pady=(6, 8))
        self.chk_dark = ttk.Checkbutton(self.grp_appearance, text="深色模式", variable=self.var_dark, command=self.on_theme_toggle)
        self.chk_dark.pack(anchor="w", padx=6, pady=2)
        self.chk_hc = ttk.Checkbutton(self.grp_appearance, text="高對比模式", variable=self.var_hc, command=self.on_theme_toggle)
        self.chk_hc.pack(anchor="w", padx=6, pady=2)

        self.lbl_chat_title = ttk.Label(right, text="💬 對話（v4.0.0：FullCore + HC/Dark + Help）")
        self.lbl_chat_title.pack(anchor="w")
        self.txt_dialog = scrolledtext.ScrolledText(right, wrap="word", height=26); self.txt_dialog.pack(fill="both", expand=True, pady=(2, 8))

        in_row = ttk.Frame(right); in_row.pack(fill="x")
        self.chk_enter_send = ttk.Checkbutton(in_row, text="Enter 送出（Ctrl+Enter 換行）", variable=self.var_enter_to_send); self.chk_enter_send.pack(side="left")
        self.btn_force_full = ttk.Button(in_row, text="直接產出完整分析", style='Force.TButton', command=self.on_force_full); self.btn_force_full.pack(side="right")

        self.txt_input = tk.Text(right, height=6, wrap="word"); self.txt_input.pack(fill="x", pady=(6, 6))
        # Placeholder behavior
        try:
            self.txt_input.tag_configure("placeholder", foreground="#888888")
            def _ph_apply():
                if not self.txt_input.get("1.0","end").strip():
                    self.txt_input.insert("1.0", self._t('input_placeholder'), ("placeholder",))
            def _ph_clear(_=None):
                if self.txt_input.tag_ranges("placeholder"):
                    self.txt_input.delete("1.0","end")
            def _ph_restore(_=None):
                if not self.txt_input.get("1.0","end").strip():
                    _ph_apply()
            _ph_apply()
            self.txt_input.bind("<FocusIn>", _ph_clear)
            self.txt_input.bind("<FocusOut>", _ph_restore)
        except Exception:
            pass

        send_row = ttk.Frame(right); send_row.pack(fill="x")
        self.btn_send = ttk.Button(send_row, text="送出 / Send", style='Send.TButton', command=self.on_send); self.btn_send.pack(side="right")

        self._build_settings_tab()
        self._build_help_tab()

    def _build_settings_tab(self):
        form = ttk.Frame(self.tab_settings, padding=12); form.pack(fill="both", expand=True)
        self.lbl_cloud = ttk.Label(form, text="雲端連線", font=("Taipei Sans TC Beta", 11, "bold")); self.lbl_cloud.pack(anchor="w", pady=(0, 4))

        def row(label, var, width=30):
            r = ttk.Frame(form); r.pack(fill="x", pady=4)
            lbl = ttk.Label(r, text=label, width=width, anchor="e"); lbl.pack(side="left")
            ent = ttk.Entry(r, textvariable=var); ent.pack(side="left", fill="x", expand=True, padx=6)
            return lbl, ent

        s = self.core.settings
        self.var_endpoint = tk.StringVar(value=s.azure_endpoint)
        self.var_apikey = tk.StringVar(value=s.azure_api_key)
        self.var_apiver = tk.StringVar(value=s.azure_api_version)
        self.var_deploy = tk.StringVar(value=s.azure_deployment)
        self.var_bingkey = tk.StringVar(value=s.bing_api_key)

        self.lbl_endpoint, self.ent_endpoint = row("Azure Endpoint", self.var_endpoint)
        self.lbl_apikey, self.ent_apikey = row("Azure API Key", self.var_apikey)
        self.lbl_apiver, self.ent_apiver = row("Azure API Version", self.var_apiver)
        self.lbl_deploy, self.ent_deploy = row("Azure Deployment", self.var_deploy)
        self.lbl_bingkey, self.ent_bingkey = row("Bing Web Search API Key (optional)", self.var_bingkey)

        ttk.Separator(form, orient="horizontal").pack(fill="x", pady=10)
        self.var_txt_guidance = tk.StringVar(value=self._t("guidance_group"))
        self.var_txt_force_interview = tk.StringVar(value=self._t("force_interview"))
        self.var_txt_force_full = tk.StringVar(value=self._t("force_full_label"))
        self.var_txt_require_att = tk.StringVar(value=self._t("require_attachment"))
        self.var_txt_start_interview = tk.StringVar(value=self._t("start_interview_pref"))
        self.var_txt_min_len = tk.StringVar(value=self._t("min_len_label"))
        self.var_txt_dup_th = tk.StringVar(value=self._t("dup_th_label"))
        self.var_txt_dup_streak = tk.StringVar(value=self._t("dup_streak_label"))
        self.var_txt_auto_full_n = tk.StringVar(value=self._t("auto_full_n_label"))
        self.var_txt_keywords = tk.StringVar(value=self._t("keywords_label"))
        self.lbl_guidance = ttk.Label(form, textvariable=self.var_txt_guidance, font=("Taipei Sans TC Beta", 11, "bold"))
        self.lbl_guidance.pack(anchor="w", pady=(0, 6))

        opt = ttk.Frame(form); opt.pack(fill="x", pady=2)
        self.var_force_interview = tk.BooleanVar(value=s.force_interview)
        self.var_force_full = tk.BooleanVar(value=s.force_full)
        self.var_require_att = tk.BooleanVar(value=s.require_attachment_for_full)
        self.var_start_interview = tk.BooleanVar(value=s.start_with_interview)
        self.chk_force_interview = ttk.Checkbutton(opt, textvariable=self.var_txt_force_interview, variable=self.var_force_interview)
        self.chk_force_interview.pack(side="left")
        self.chk_force_full = ttk.Checkbutton(opt, textvariable=self.var_txt_force_full, variable=self.var_force_full)
        self.chk_force_full.pack(side="left", padx=12)
        self.chk_require_att = ttk.Checkbutton(opt, textvariable=self.var_txt_require_att, variable=self.var_require_att)
        self.chk_require_att.pack(side="left", padx=12)
        self.chk_start_interview = ttk.Checkbutton(opt, textvariable=self.var_txt_start_interview, variable=self.var_start_interview)
        self.chk_start_interview.pack(side="left", padx=12)

        row2 = ttk.Frame(form); row2.pack(fill="x", pady=6)
        self.lbl_min_len = ttk.Label(row2, textvariable=self.var_txt_min_len, width=30, anchor="e")
        self.lbl_min_len.pack(side="left")
        self.var_min_len = tk.IntVar(value=s.min_len_full)
        tk.Spinbox(row2, from_=0, to=5000, textvariable=self.var_min_len, width=8).pack(side="left", padx=6)

        row3 = ttk.Frame(form); row3.pack(fill="x", pady=6)
        self.lbl_dup_th = ttk.Label(row3, textvariable=self.var_txt_dup_th, width=30, anchor="e")
        self.lbl_dup_th.pack(side="left")
        self.var_dup_th = tk.DoubleVar(value=s.dup_threshold)
        ttk.Entry(row3, textvariable=self.var_dup_th, width=8).pack(side="left", padx=6)

        row4 = ttk.Frame(form); row4.pack(fill="x", pady=6)
        self.lbl_dup_streak = ttk.Label(row4, textvariable=self.var_txt_dup_streak, width=30, anchor="e")
        self.lbl_dup_streak.pack(side="left")
        self.var_dup_streak = tk.IntVar(value=s.dup_streak_max)
        tk.Spinbox(row4, from_=1, to=10, textvariable=self.var_dup_streak, width=8).pack(side="left", padx=6)

        row5 = ttk.Frame(form); row5.pack(fill="x", pady=6)
        self.lbl_auto_full_n = ttk.Label(row5, textvariable=self.var_txt_auto_full_n, width=30, anchor="e")
        self.lbl_auto_full_n.pack(side="left")
        self.var_auto_full_n = tk.IntVar(value=s.auto_full_after_n)
        tk.Spinbox(row5, from_=1, to=10, textvariable=self.var_auto_full_n, width=8).pack(side="left", padx=6)

        ttk.Separator(form, orient="horizontal").pack(fill="x", pady=10)
        self.lbl_keywords = ttk.Label(form, textvariable=self.var_txt_keywords)
        self.lbl_keywords.pack(anchor="w")
        self.txt_keywords = scrolledtext.ScrolledText(form, height=6, wrap="word")
        self.txt_keywords.insert("1.0", s.keywords_custom); self.txt_keywords.pack(fill="x")

        ttk.Separator(form, orient="horizontal").pack(fill="x", pady=10)
        self.lbl_demo_group = ttk.Label(form, text="🧪 自測模式", font=("Taipei Sans TC Beta", 11, "bold")); self.lbl_demo_group.pack(anchor="w")
        self.var_demo_mode = tk.BooleanVar(value=s.demo_mode)
        self.chk_demo_mode = ttk.Checkbutton(form, text="啟用自測模式（離線，不連 Azure/Bing）", variable=self.var_demo_mode)
        self.chk_demo_mode.pack(anchor="w", pady=(2, 0))

        self.var_qaplus = tk.BooleanVar(value=s.chatgpt_plus_quality)
        self.chk_qaplus = ttk.Checkbutton(form, text=self._t("qaplus_quality"), variable=self.var_qaplus,
                        command=lambda: setattr(self.core.settings, 'chatgpt_plus_quality', bool(self.var_qaplus.get()))
                        ); self.chk_qaplus.pack(anchor="w", pady=(2, 6))

        self.var_domain_kb = tk.BooleanVar(value=s.use_domain_kb)
        self.chk_domain_kb = ttk.Checkbutton(form, text=self._t("enable_grounding"), variable=self.var_domain_kb,
                        command=lambda: setattr(self.core.settings, 'use_domain_kb', bool(self.var_domain_kb.get()))
                        ); self.chk_domain_kb.pack(anchor="w", pady=(2, 6))

        self.grp_kb = ttk.LabelFrame(form, text="題庫 / KB")
        self.grp_kb.pack(fill="x", pady=8)
        row_kb = ttk.Frame(self.grp_kb); row_kb.pack(fill="x", pady=4)
        self.lbl_qa_path = ttk.Label(row_kb, text="題庫檔案路徑 (NDJSON)", width=30, anchor="e"); self.lbl_qa_path.pack(side="left")
        self.var_qa_path = tk.StringVar(value=s.qa_json_path)
        self.ent_qa_path = ttk.Entry(row_kb, textvariable=self.var_qa_path); self.ent_qa_path.pack(side="left", fill="x", expand=True, padx=6)

        self.var_kb_suggest = tk.BooleanVar(value=s.kb_suggest_on_send)
        self.chk_kb_suggest = ttk.Checkbutton(self.grp_kb, text="送出前顯示相似問答", variable=self.var_kb_suggest)
        self.chk_kb_suggest.pack(anchor="w", padx=6, pady=4)

        btns = ttk.Frame(form); btns.pack(fill="x", pady=8)
        self.btn_save_settings = ttk.Button(btns, text="儲存設定", style='Send.TButton', command=self.on_save_settings); self.btn_save_settings.pack(side="left")
        self.btn_test_azure = ttk.Button(btns, text="測試 Azure", style='System.TButton', command=self.on_test_azure); self.btn_test_azure.pack(side="left", padx=6)
        self.btn_test_bing = ttk.Button(btns, text="測試 Bing", style='System.TButton', command=self.on_test_bing); self.btn_test_bing.pack(side="left")

        try:
            self._apply_guidance_texts()
        except Exception:
            pass

    def _build_help_tab(self):
        top = ttk.Frame(self.tab_help, padding=8); top.pack(fill="both", expand=True)
        sr = ttk.Frame(top); sr.pack(fill="x", pady=(0, 6))
        self.lbl_help_search = tk.Label(sr, text=self._t('help_search'))
        self.lbl_help_search.pack(side="left")
        self.var_help_q = tk.StringVar(); ent = ttk.Entry(sr, textvariable=self.var_help_q); ent.pack(side="left", fill="x", expand=True, padx=6)
        self.txt_help = scrolledtext.ScrolledText(top, wrap="word"); self.txt_help.pack(fill="both", expand=True)
        self.txt_help.insert("1.0", self._t('help_body')); self.txt_help.config(state="disabled")

        def do_search(*_):
            q = self.var_help_q.get().strip()
            if not q: return
            self.txt_help.config(state="normal")
            self.txt_help.tag_remove("hl", "1.0", "end")
            start = "1.0"
            while True:
                pos = self.txt_help.search(q, start, stopindex="end", nocase=True)
                if not pos: break
                end = f"{pos}+{len(q)}c"
                self.txt_help.tag_add("hl", pos, end)
                start = end
            self.txt_help.tag_configure("hl", background="#FFF59D")
            self.txt_help.config(state="disabled")
        ent.bind("<Return>", do_search)

    def _load_manual_fallback(self) -> str:
        candidates = [
            "MB_Repair_Assistant_User_Manual_v4.0.0.md",
            os.path.join(os.getcwd(), "MB_Repair_Assistant_User_Manual_v4.0.0.md"),
        ]
        for p in candidates:
            try:
                if os.path.exists(p):
                    with open(p, "r", encoding="utf-8") as f:
                        return f.read()
            except Exception:
                pass
        return (
            "# 使用者手冊（速覽）\n\n"
            "- 語言切換：左側或 Settings 的 Language。\n"
            "- 模式：AI Troubleshoot (Full) 產出五大區塊報告；未具方向時自動進入引導問答。\n"
            "- 上傳檔案：左側 Upload；支援圖片/PDF/TXT。\n"
            "- Demo 模式：Settings 啟用後可離線體驗。\n"
            "- 深色/高對比：左側外觀區可即時切換。\n"
            "- ChatGPT+ 品質模式：提升輸出穩定度與結構完整性。\n"
            "- 領域知識庫（Grounding）：命中關鍵詞會自動注入標準模板。\n"
            "- 題庫：Settings → 題庫 / KB，可指定 ndjson 檔並啟用送出前建議。\n"
        )

    def _init_text_tags(self):
        font_msg = ("Taipei Sans TC Beta", 11)
        font_hdr = ("Taipei Sans TC Beta", 11, "bold")
        self.txt_dialog.tag_configure("hdr_user", foreground="#0B63B6", font=font_hdr)
        self.txt_dialog.tag_configure("hdr_ai",  foreground="#A40000", font=font_hdr)
        self.txt_dialog.tag_configure("hdr_sys", foreground="#555555", font=font_hdr)
        self.txt_dialog.tag_configure("bubble_user",
            fore="#0B63B6", background="#E8F3FF",
            lmargin1=200, lmargin2=200, rmargin=12,
            spacing1=4, spacing3=8, font=font_msg, justify="right"
        )
        self.txt_dialog.tag_configure("bubble_ai",
            foreground="#A40000", background="#FFECEC",
            lmargin1=20, lmargin2=20, rmargin=80,
            spacing1=4, spacing3=8, font=font_msg, justify="left"
        )
        self.txt_dialog.tag_configure("bubble_sys",
            foreground="#555555", background="#F4F4F4",
            lmargin1=80, lmargin2=80, rmargin=80,
            spacing1=2, spacing3=6, font=font_msg, justify="center"
        )

    def _bind_shortcuts(self):
        self.bind("<Control-Return>", self._newline_ctrlenter)
        self.txt_input.bind("<Return>", self._maybe_send_enter)

    def _newline_ctrlenter(self, event):
        self.txt_input.insert("insert", "\n"); return "break"

    def _maybe_send_enter(self, event):
        if self.var_enter_to_send.get():
            self.on_send(); return "break"
        return None


if __name__ == "__main__":
    app = RepairAssistantApp()
    app.mainloop()


    def _net_guard(self) -> bool:
        if getattr(self, "_net_blocked", False):
            from tkinter import messagebox
            messagebox.showerror("Network blocked", "目前 DNS 未包含 ADVANTECH.CORP，已禁止對外連線。")
            return False
        return True


    def _bind_tab_events(self):
        try:
            self.notebook.bind('<<NotebookTabChanged>>', lambda e: (self._apply_language_texts(), self._apply_guidance_texts()))
        except Exception:
            pass