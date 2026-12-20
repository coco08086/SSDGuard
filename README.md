# 🛡️ SSDGuard

**Windows Real-Time SSD Write Anomaly Monitor, Alert & Countermeasure Sentinel**  
**Windows SSD 異常寫入即時監視、桌面警報與自動診斷對策工具**

[![Platform](https://img.shields.io/badge/Platform-Windows%2010%2F11%20x64-080E13?style=flat-square&logo=windows)](https://github.com/coco08086/SSDGuard/releases)
[![.NET](https://img.shields.io/badge/.NET-10.0%20WPF-512BD4?style=flat-square)](https://dotnet.microsoft.com/)
[![License](https://img.shields.io/badge/License-MIT-B9D9C1?style=flat-square)](LICENSE)

> Catch programs secretly hammering your SSD (runaway VPN logs, GPU driver Instant Replay / telemetry loops, IDE / AI plugin crash-loops, browser cache thrashing) with real-time native notifications, exact written file paths, and actionable countermeasures — while SSDGuard itself keeps near-zero SSD wear.

---

## v1.7.0 · 智慧信任

- 從「程序詳情 → 智慧信任」查看日均、小時基準、學習暫停與更新觀察期限，或重設該程式的基準、信任與回饋。原有永久白名單仍完全略過警報，切換到智慧信任會移除該永久排除。
- 從「異常警報 → 行為回饋與信任」標記正常、安裝、異常或移除回饋。需有執行檔與近期檔案證據。規則依用途、觸發類型、代表性目錄與副檔名比對，每個程式最多 32 筆。安裝回饋限安裝或外掛類。暫停通知可選 1 小時、24 小時、7 天，重啟後仍有效。
- 本機保存最近 14 個有效樣本日，舊版摘要用平均值初始化。滿 7 個樣本日後，單日新增樣本最高採用原均值的 120%。異常日與更新觀察日跳過結算。小時基準使用每日近一小時峰值的平滑平均。程式依名稱合併，路徑或檔案修改時間改變會清除舊回饋並觀察 24 小時，保留既有基準。
- 智慧過濾開啟時，達基準 4 倍且近一小時至少 100 MB 或當日達 200 MB，會提前評估警報。智慧信任只適用於低風險用途、基準 2 倍內及每分鐘 512 MB、每小時 2 GB、每天 8 GB 以下。沒有路徑證據時不套用信任降級。每分鐘 4 GB、每小時 32 GB 或當日 128 GB 會略過智慧信任及暫停通知，仍適用冷卻與永久排除。
- 以上門檻為初始設定。模型分數尚未校準，回饋僅調整本機規則，不重新訓練 ONNX。

## ✨ Key Features / 核心特色

- **Dual-Mode Monitoring Engine / 雙模式監控引擎**
  - **Standard Mode (No Admin Required)**: Per-process real-time write speed, 1-minute, 1-hour, and daily totals via Win32 `GetProcessIoCounters`.
  - **Admin Deep Mode (Kernel ETW)**: Tracks **OS-level disk writes (`DiskIO`)**, **file paths when available (`FileIO`)** (normalized to `C:\...`), and kernel/driver writes (`System PID 4`). Switchable with one click.
  - 一般模式會補計上次取樣後啟動、首次觀測時仍在執行的程序寫入量。兩次取樣間已結束的程序仍可能漏計。無法取得建立時間時，首次觀測只建立基準。
  - 管理員模式會在程序詳情顯示本次監控推估歸屬的延遲寫入量，已包含在寫入統計內。若 90 秒內有不同程序寫入同一路徑或檔案鍵，無法可靠判定的延遲寫入會保留原始系統歸屬。DiskIO 統計不代表 SSD 內部 NAND 寫入量。
- **Burst + Stealth Dual Anomaly Detection / 爆發＋慢速偷寫雙重偵測**
  - Detects both **burst spikes** (e.g., `> 15 MB/s` sustained or `> 150 MB/min`) and **"slow-cook" stealth writers** (e.g., `> 500 MB/hr`, `> 2 GB/day`, or continuous background trickle).
  - Fresh writes only. Hourly and daily repeats need another threshold's worth of data after the previous alert. One continuous trickle generates one event unless risk increases. Cooldown, early escalation on doubled volume, whitelist and 1-hour snooze are supported.
- **On-Demand Local AI Write-Behavior Classifier (ONNX Runtime DirectML) / 按需下載本地 AI 行為分類引擎（開關打開才下載）**
  - Disabled by default (`0% CPU / 0% GPU / 0 MB VRAM`). Only when you toggle Local AI **ON** in Settings does SSDGuard automatically download the compact **SSDGuard-BehaviorNet v1** (`ONNX MLP 24→64→32→5, FP32 · 15.5 KB`, SHA-256 verified) from GitHub Releases — no Ollama or cloud service required.
  - Clearly shows the active model name, architecture, hardware backend, and estimated/measured performance footprint (`GPU < 0.1% / ~15–35 MB VRAM` or `CPU < 0.1% / 0% GPU / ~10–18 MB RAM`), plus one-click local model cache deletion.
  - Paired with offline Authenticode signature verification (`WinVerifyTrust`) and an online Welford personal habit baseline to classify active writers into 5 categories: **Normal Install/Update**, **Game Required Write** (Steam, Apex Legends, VRChat, Shader Cache), **Normal System/Cache**, **Abnormal SSD Wear**, and **Suspicious/Malicious**.
  - 模型分數未經真實工作負載校準。低於 75% 顯示「證據不足」。可疑寫入須同時達 85%、確認未簽章，且近期樣本包含至少 4 個個人文件或 2 個暫存目錄執行檔／腳本，才可由 AI 升級警報。未達一般門檻時另需近一分鐘寫入至少 5 MB。這些是保守的初始門檻，可能漏掉小量寫入。遊戲與安裝分類不再單獨取消警報，原有智慧過濾規則仍適用。
  - Live **Hardware Acceleration Priority** selector: `Auto (GPU → NPU → CPU)`, `GPU Preferred (DirectML)`, `NPU Preferred (DirectML → GPU → CPU)`, or `CPU Only` (zero GPU usage while gaming).
- **Smart Write-Intent Classifier & Noise Filter / 智慧寫入意圖判斷與降噪**
  - Classifies every written file path with a semantic purpose tag & explanation (Log/Telemetry, Crash Dump, Local DB/WAL, Replay Buffer, Memory Swap, Shader Cache, Installer/Update, User Download, OS Cache Flush).
  - Automatically suppresses false-positive alerts from routine installers (`setup`/`updater`), user downloads, and normal Windows Cache Manager flushes while prioritizing real SSD killers.
  - **一般警告只記錄**（預設開啟）可在「設定與外觀」的智慧過濾下調整。一般超量只會出現在「異常警報」的「僅記錄」項目，不列入警報計數。未被過濾的連續高速寫入、嚴重異常和高風險檔案仍會通知。
  - 啟用智慧過濾與「一般警告只記錄」時，若近期路徑符合 Chrome 快取（每小時警報，低於 150 MB/分）或 VS Code 擴充套件暫存安裝（每分鐘警報，低於 512 MB/分），則只記錄。兩者均須低於 2 GB/時與 8 GB/日。連續高速、可疑行為升級及高風險寫入仍沿用原判斷。
  - **錄影與快取**仍列入寫入統計。Discord Clips、OBS、FFmpeg 的過濾上限為每分鐘 1 GB、每小時 12 GB、每日 64 GB。Discord 主程式及符合路徑的掃描、縮圖快取上限為每分鐘 512 MB、每小時 4 GB、每日 16 GB。任一上限達到就恢復一般判斷。關閉智慧過濾可沿用原本的自訂門檻。
  - 一般模式只有程序 I/O 計數，無法確認實際寫入目標或 SSD 落盤量。Discord 依執行檔位置及流量推測用途。管理員模式若能取得路徑，還會比對主要檔案類型，並檢查日誌和崩潰傾印等風險。
- **Built-in Root-Cause Diagnosis & Path Heuristics / 常見禍首自動診斷引擎**
  - Built-in countermeasure playbooks for **NordVPN / VPNs, NVIDIA Drivers, AMD Adrenalin, Antigravity / VS Code / AI Plugins & MCP, Node/Electron, Browsers, Windows Defender / SearchIndexer / System**.
  - Automatic file-path signal detection for `.log/.etl` floods, `.sqlite/.db-wal` churn, `pagefile.sys` memory swapping, and `.dmp` crash loops.
- **One-Click Countermeasures / 一鍵快速處置**
  - Open App Folder, Open Written Target Folder, Suspend / Resume Process (`NtSuspendProcess`), Safe Terminate (with critical Windows process guard), Snooze 1h, Whitelist, and Copy Diagnostic Report.
- **Atmospheric Dark HUD + Custom Background / 氛圍深色 HUD 與自訂背景**
  - If hovering over controls leaves image fragments, turn on **Settings → Display compatibility mode**. It switches the main window to software rendering immediately and remembers your choice. This may increase CPU use.
  - 若滑鼠移過按鈕仍出現背景殘影，可至「設定與外觀」開啟「顯示相容模式」。主視窗會立即切換為軟體繪製並記住設定，CPU 用量可能增加。
  - Minimalist dark slate & sage-mint HUD with left vertical navigation rail, live corner telemetry + sparkline, 60/120Hz smooth animated mouse-wheel scrolling, keyboard shortcuts (`1-5`, `/`, `P`, `T`, `Esc`), and customizable blurred background image & scrim opacity.
- **6 Languages (Live Switching) / 六國語言即時切換**
  - `繁體中文 (台灣)` · `简体中文` · `English` · `日本語` · `한국어` · `Deutsch`
- **SSD Health & 30-Day Daily Write Trend / SSD 健康度與 30 天寫入趨勢**
  - Reads real NVMe / SATA SMART health (remaining life %, temperature °C, total written TBW, power-on hours, available spare, estimated remaining years) via Win32 `DeviceIoControl` and plots 30-day daily SSD write totals.
- **SSD-Only Filter & UAC-Free Admin Auto-Start / 分碟過濾與免 UAC 開機常駐**
  - Detects NVMe/SATA SSDs vs HDDs/USB drives so non-SSD writes can be excluded; supports Windows Task Scheduler (`Highest Privileges / OnLogon`) for UAC-free Admin ETW startup.
- **Process Traceability & Gentle I/O Throttling / 程序溯源與溫和降速**
  - On-demand full Command Line and hosted Windows Service inspection (`svchost.exe`, `node.exe`, etc.), plus one-click **Lower I/O Priority** (`ProcessIoPriority = VeryLow`).
- **Built-in GitHub Release Updater (SHA-256 Verified) / 內建一鍵檢查與 SHA-256 校驗更新**
  - Checks GitHub Releases on demand or on startup, verifies `SHA256SUMS.txt` integrity, and performs seamless one-click upgrades.
- **Near-Zero Self SSD Wear / 工具自身絕不偷寫 SSD**
  - All sliding windows and file statistics stay in RAM; tiny JSON settings/history only flush on change, alert, or every 15 minutes when dirty.

---

## 📦 Installation / 安裝方式

1. Download the latest available installer from the [Releases](https://github.com/coco08086/SSDGuard/releases) page (requires [.NET 10 Desktop Runtime](https://dotnet.microsoft.com/download/dotnet/10.0)).
2. Run the installer — creates Start Menu shortcuts for both Standard Mode and **Admin Deep Mode (ETW)**.

---

## 🛠️ Build from Source / 從原始碼建置

### Prerequisites
- Windows 10 / 11 (x64)
- [.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0)
- Optional: [Inno Setup 6](https://jrsoftware.org/isinfo.php) (to build the Windows installer)

### Build & Run
```powershell
dotnet build SSDGuard.csproj -c Release
.\bin\Release\net10.0-windows\SSDGuard.exe
```

### Run Automated Self-Test
```powershell
.\bin\Release\net10.0-windows\SSDGuard.exe --selftest
```

### Build Windows Installer (Inno Setup 6)
```powershell
dotnet publish SSDGuard.csproj -c Release -o publish
ISCC.exe Installer\SSDGuard.iss
```

---

## 📄 License

Released under the [MIT License](LICENSE).
