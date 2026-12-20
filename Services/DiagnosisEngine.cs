using System;
using System.Collections.Generic;
using System.Linq;
using SSDGuard.Models;

namespace SSDGuard.Services;

/// <summary>
/// Multi-language knowledge base + file-path heuristic analyzer that diagnoses WHY a program
/// is abnormally writing to the SSD and proposes concrete countermeasures.
/// </summary>
public static class DiagnosisEngine
{
    public static DiagnosisResult Analyze(
        string processName,
        string executablePath,
        IReadOnlyList<FileWriteStat> topFiles,
        AiAssessment? aiVerdict = null)
    {
        string name = (processName ?? string.Empty).ToLowerInvariant();
        string path = (executablePath ?? string.Empty).ToLowerInvariant();
        var filePaths = topFiles.Select(f => f.FilePath.ToLowerInvariant()).ToList();
        string lang = LocalizationService.CurrentLanguage;

        var result = MatchKnownApplication(name, path, filePaths, lang);
        result.IsCriticalSystemProcess = ProcessActionService.IsCriticalSystemProcess(processName ?? string.Empty);

        EnrichWithPathHeuristics(result, filePaths, lang);
        if (aiVerdict != null)
            EnrichWithAiVerdict(result, aiVerdict, lang);
        return result;
    }

    private static DiagnosisResult MatchKnownApplication(string name, string path, List<string> filePaths, string lang)
    {
        // 0. Always classify Windows Kernel (System PID 4) FIRST so cached app file paths don't mislabel System as an IDE/Browser
        if (name == "system" || name == "registry" || name == "memory compression")
        {
            return lang switch
            {
                "zh-CN" => Make("Windows 系统内核 / 驱动层", "System (PID 4) 内核写入（虚拟内存交换、NTFS 或内核驱动）",
                    "System 代表 Windows 内核与所有内核模式驱动的写入，常见为内存不足狂写 pagefile.sys，或系统缓存管理器帮其他程序延迟刷盘。",
                    "在管理员模式查看下方各文件的用途标签：若是 pagefile.sys，说明物理内存不足，请关闭高内存占用程序。",
                    "切勿强行结束 System 进程（会导致蓝屏）。",
                    "确保 SSD 保留至少 15–20% 剩余空间并更新相关硬件驱动。"),
                "en" => Make("Windows Kernel / Drivers", "System (PID 4) Kernel Writes (Pagefile Swap, NTFS, or Cache Flush)",
                    "System (PID 4) aggregates Windows kernel and driver writes, including pagefile.sys swapping under low RAM and Cache Manager delayed flushes.",
                    "Inspect the per-file purpose tags below: if pagefile.sys dominates, RAM is exhausted—close heavy memory apps.",
                    "Never terminate the System process (will cause a BSOD).",
                    "Keep 15–20% free space on your SSD and check for hardware driver updates."),
                "ja" => Make("Windows カーネル / ドライバ層", "System (PID 4) カーネル書き込み（仮想メモリ・NTFS・キャッシュフラッシュ）",
                    "System プロセスはカーネルとドライバ全体の書き込みを集約します。RAM 不足による pagefile.sys へのスワップや遅延書き戻しが代表例です。",
                    "下のファイル用途タグを確認：pagefile.sys が多い場合はメモリ不足のため、重いアプリを閉じてください。",
                    "System プロセスは絶対に終了しないでください（ブルースクリーンの原因になります）。",
                    "SSD の空き容量を 15〜20% 以上確保し、ドライバを最新にしてください。"),
                "ko" => Make("Windows 커널 / 드라이버 계층", "System (PID 4) 커널 쓰기 (가상 메모리 스왑, NTFS 또는 캐시 플러시)",
                    "System 프로세스는 Windows 커널과 드라이버 쓰기(RAM 부족 시 pagefile.sys 스왑 및 캐시 지연 쓰기)를 포함합니다.",
                    "아래 파일별 용도 태그 확인: pagefile.sys가 많다면 RAM 부족이므로 메모리 점유가 높은 앱을 닫으세요.",
                    "System 프로세스는 절대 종료하지 마세요 (블루스크린 발생).",
                    "SSD 여유 공간을 최소 15~20% 유지하고 하드웨어 드라이버를 점검하세요."),
                "de" => Make("Windows-Kernel / Treiber", "System (PID 4) Kernel-Schreibvorgänge (Pagefile, NTFS, Cache-Flush)",
                    "System (PID 4) bündelt Kernel-, Treiber- und Cache-Manager-Schreibzugriffe – kritisch v. a. bei pagefile.sys unter RAM-Mangel.",
                    "Unten die Dateizweck-Tags prüfen: dominiert pagefile.sys, ist der RAM voll.",
                    "Den System-Prozess niemals beenden (Bluescreen).",
                    "Mindestens 15–20 % freien SSD-Speicher lassen und Treiber aktuell halten."),
                _ => Make("Windows 系統核心 / 驅動層", "System (PID 4) 核心寫入（虛擬記憶體交換、NTFS 或系統快取沖洗）",
                    "System 程序代表 Windows 核心與所有核心模式驅動的寫入，包含實體記憶體不足狂寫 pagefile.sys，以及 Windows Cache Manager 替各程式延遲寫回磁碟的快取沖洗。",
                    "檢視下方各寫入檔案的「用途標籤」：若為 pagefile.sys，代表 RAM 不足，請關閉高記憶體佔用程式。",
                    "切勿嘗試終止 System 程序（會導致系統藍屏）。",
                    "建議 SSD 保留至少 15–20% 剩餘空間並檢查相關硬體驅動更新。")
            };
        }

        // 1. NordVPN
        if (ContainsAny(name, "nordvpn", "nordlynx", "nordsec") || ContainsAny(path, @"\nordvpn\"))
        {
            return lang switch
            {
                "zh-CN" => Make("VPN 软件异常写入", "NordVPN 后台服务 / 日志或威胁防护狂写",
                    "NordVPN 近期多次出现后台服务在重连、Meshnet 或 Threat Protection Pro 运行时，短时间内狂写诊断日志或缓存数据库导致 SSD 大量写入。",
                    "打开 NordVPN → 设置 → 关闭「威胁防护 Pro」与「Meshnet」测试写入是否立刻停止。",
                    "关闭诊断日志，并点击「打开写入目录」检查 C:\\ProgramData\\NordVPN\\Logs 是否有暴增的 log 文件。",
                    "按 Win+R 输入 services.msc，重启「nordvpn-service」服务或暂改为手动启动。",
                    "更新 NordVPN 至最新修复版，或改用精简 OpenVPN / WireGuard 客户端。"),
                "en" => Make("VPN Write Anomaly", "NordVPN Background Service / Log or Threat Protection Flood",
                    "NordVPN background services (nordvpn-service / NordSec) can enter reconnect/diagnostic log loops or Threat Protection cache churn that hammer SSDs.",
                    "Open NordVPN → Settings → disable Threat Protection Pro and Meshnet to test if writes stop immediately.",
                    "Disable diagnostic logging and click 'Open Target Folder' to inspect C:\\ProgramData\\NordVPN\\Logs for oversized log files.",
                    "Press Win+R → services.msc → restart 'nordvpn-service' or set Startup Type to Manual.",
                    "Update NordVPN to the latest fixed build, or switch to lightweight WireGuard / OpenVPN configs."),
                "ja" => Make("VPN 異常書き込み", "NordVPN バックグラウンドサービス / ログまたは脅威対策の過剰書き込み",
                    "NordVPN のバックグラウンドサービスは、再接続ループや Threat Protection Pro により診断ログ・キャッシュ DB を大量書き込みすることがあります。",
                    "NordVPN の設定で「脅威対策 Pro」と「Meshnet」を無効化し、書き込みが止まるか確認してください。",
                    "診断ログを無効化し、「書込先フォルダ」から C:\\ProgramData\\NordVPN\\Logs 内の肥大化したログを確認してください。",
                    "Win+R → services.msc から「nordvpn-service」を再起動、または手動起動に変更してください。",
                    "最新版へ更新するか、軽量な WireGuard / OpenVPN クライアントの利用を検討してください。"),
                "ko" => Make("VPN 비정상 쓰기", "NordVPN 백그라운드 서비스 / 로그 또는 위협 방지 과다 쓰기",
                    "NordVPN 백그라운드 서비스가 재연결 루프나 Threat Protection Pro 동작 중 진단 로그 및 캐시 DB를 대량 기록하는 사례가 잦습니다.",
                    "NordVPN 설정에서 '위협 방지 Pro(Threat Protection Pro)'와 'Meshnet'을 끄고 쓰기가 멈추는지 확인하세요.",
                    "진단 로그를 끄고 '쓰기 폴더 열기'로 C:\\ProgramData\\NordVPN\\Logs의 비정상 로그 파일을 확인하세요.",
                    "Win+R → services.msc에서 'nordvpn-service'를 재시작하거나 수동 시작으로 변경하세요.",
                    "NordVPN을 최신 수정 버전으로 업데이트하거나 경량 WireGuard / OpenVPN 클라이언트를 사용해 보세요."),
                "de" => Make("VPN-Schreibanomalie", "NordVPN Hintergrunddienst / Log- oder Threat-Protection-Flut",
                    "NordVPN-Dienste können bei Reconnect-Schleifen oder aktiviertem Threat Protection Pro enorme Log- und Cache-Schreibvorgänge auslösen.",
                    "In NordVPN → Einstellungen → Threat Protection Pro und Meshnet deaktivieren und prüfen, ob die Schreiblast sinkt.",
                    "Diagnose-Protokollierung abschalten und über 'Zielordner' C:\\ProgramData\\NordVPN\\Logs prüfen.",
                    "Win+R → services.msc → 'nordvpn-service' neu starten oder auf Manuell stellen.",
                    "Auf die neueste NordVPN-Version aktualisieren oder schlanke WireGuard-/OpenVPN-Profile nutzen."),
                _ => Make("VPN 軟體異常寫入", "NordVPN 背景服務 / 日誌或威脅防護狂寫",
                    "NordVPN 近期曾多次發生背景服務（nordvpn-service / NordSec）在連線重試、Meshnet 或 Threat Protection Pro 運作時，於短時間內狂寫診斷日誌或快取資料庫，導致大量無意義的 SSD 寫入。",
                    "開啟 NordVPN → 設定 → 停用「威脅防護 Pro (Threat Protection Pro)」與「Meshnet」測試寫入是否立刻停止。",
                    "關閉診斷日誌並點選「開啟寫入目錄」檢查 C:\\ProgramData\\NordVPN\\Logs 是否出現數百 MB 的異常 log 檔。",
                    "按 Win+R 輸入 services.msc，重新啟動「nordvpn-service」服務，或暫時改為「手動啟動」。",
                    "更新 NordVPN 至最新修復版本，或改用官方 OpenVPN / WireGuard 精簡設定檔。")
            };
        }

        // 2. Generic VPN / Proxy
        if (ContainsAny(name, "openvpn", "wireguard", "clash", "mihomo", "v2ray", "expressvpn", "surfshark", "protonvpn", "tailscale"))
        {
            return lang switch
            {
                "zh-CN" => Make("VPN / 代理工具", "代理或 VPN 连接日志高频写入",
                    "VPN / 代理客户端开启 Debug / Info 日志或在断线重连循环中会持续写入磁盘。",
                    "将软件的 Log Level 调低为 Error 或 Silent。",
                    "检查是否陷入网络自动重连循环并清理过大的日志文件。"),
                "en" => Make("VPN / Proxy Client", "Frequent VPN/Proxy Connection Log Writes",
                    "VPN or proxy clients with verbose/debug logging or reconnect loops continuously flush log files to disk.",
                    "Lower the client's Log Level to Error or Silent.",
                    "Check for reconnect loops and clean up oversized log files."),
                "ja" => Make("VPN / プロキシ", "接続ログ・ルーティング記録の高頻度書き込み",
                    "Debug/Info ログが有効になっているか、再接続ループによりログが連続書き込みされています。",
                    "ログレベルを Error または Silent に下げてください。",
                    "自動再接続ループが発生していないか確認し、肥大化したログを削除してください。"),
                "ko" => Make("VPN / 프록시 도구", "연결 로그 또는 라우팅 기록 빈번한 쓰기",
                    "디버그 로그가 켜져 있거나 재연결 루프에 빠져 로그 파일을 지속적으로 기록하고 있습니다.",
                    "로그 레벨을 Error 또는 Silent로 낮추세요.",
                    "자동 재연결 루프 여부를 확인하고 큰 로그 파일을 정리하세요."),
                "de" => Make("VPN / Proxy", "Häufige Verbindungs-Log-Schreibvorgänge",
                    "Ausführliche Debug-Logs oder Reconnect-Schleifen schreiben fortlaufend auf die SSD.",
                    "Log-Level auf Error oder Silent reduzieren.",
                    "Auf Reconnect-Schleifen prüfen und große Logdateien bereinigen."),
                _ => Make("VPN / 代理工具", "網路代理 / VPN 連線日誌或路由紀錄頻繁寫入",
                    "VPN 或代理軟體若開啟 Debug / Info 等級日誌，或因網路斷線不斷重試握手，會高頻寫入日誌檔。",
                    "在設定中將 Log Level 調降為 Error 或 Silent（關閉日誌）。",
                    "檢查是否卡在自動重連迴圈，並清理過大的歷史日誌檔。")
            };
        }

        // 3. NVIDIA Drivers / App / Overlay
        if (ContainsAny(name, "nvcontainer", "nvdisplay", "nvidia", "nvtelemetry", "nvbackend", "shadowplay", "nvsphelper") ||
            ContainsAny(path, @"\nvidia corporation\", @"\nvidia\"))
        {
            return lang switch
            {
                "zh-CN" => Make("NVIDIA 显卡驱动 / 工具", "NVIDIA 驱动、即时重放、遥测或着色器缓存异常写入",
                    "常见三大元凶：(1) NVIDIA App「即时重放 (Instant Replay)」持续将录像缓存写入系统盘 SSD；(2) NVDisplay.Container / 遥测日志陷入报错循环；(3) DXCache / GLCache 着色器缓存反复重建。",
                    "按 Alt+Z 检查是否误开「即时重放」，或将其临时文件目录改到机械硬盘/副盘。",
                    "在 NVIDIA 控制面板调整「着色器缓存大小」，避免容量不足反复覆写。",
                    "重启 NVDisplay.ContainerLocalSystem 服务，或用 NVCleanstall 仅安装纯净驱动。",
                    "若升级驱动后才暴冲，建议在安全模式用 DDU 彻底清除后重装稳定版驱动。"),
                "en" => Make("NVIDIA Driver / Overlay", "NVIDIA Driver, Instant Replay, Telemetry, or Shader Cache Churn",
                    "Common culprits: (1) NVIDIA App Instant Replay / ShadowPlay buffering video to system SSD; (2) NVDisplay.Container / Telemetry error log loops; (3) Shader Cache (DXCache/GLCache) thrashing.",
                    "Press Alt+Z → check if Instant Replay is enabled; disable it or move its Temporary Files folder off your system SSD.",
                    "In NVIDIA Control Panel → Manage 3D Settings → increase Shader Cache Size so caches aren't constantly evicted and rewritten.",
                    "Restart 'NVDisplay.ContainerLocalSystem' in services.msc, or install a telemetry-free driver via NVCleanstall.",
                    "If this started right after a driver update, do a clean reinstall with DDU in Safe Mode."),
                "ja" => Make("NVIDIA ドライバ / ツール", "インスタントリプレイ・テレメトリ・シェーダーキャッシュの過剰書き込み",
                    "主な原因：(1) NVIDIA App の「インスタントリプレイ」がシステム SSD へ録画バッファを常時書き込み；(2) NVDisplay.Container / テレメトリのログ暴走；(3) シェーダーキャッシュの再生成ループ。",
                    "Alt+Z で「インスタントリプレイ」をオフにするか、一時保存先を別ドライブへ変更してください。",
                    "NVIDIA コントロールパネルで「シェーダーキャッシュサイズ」を拡大し、頻繁な上書きを防いでください。",
                    "services.msc で NVDisplay.ContainerLocalSystem を再起動、または NVCleanstall で不要コンポーネントを除外して導入してください。",
                    "ドライバ更新後から発生した場合は、DDU でクリーン再インストールを推奨します。"),
                "ko" => Make("NVIDIA 드라이버 / 도구", "인스턴트 리플레이, 텔레메트리 또는 셰이더 캐시 과다 쓰기",
                    "주요 원인: (1) NVIDIA App '인스턴트 리플레이' 녹화 버퍼가 시스템 SSD에 지속 기록; (2) NVDisplay.Container / 텔레메트리 로그 폭주; (3) 셰이더 캐시 반복 재생성.",
                    "Alt+Z에서 '인스턴트 리플레이'를 끄거나 임시 저장 경로를 다른 드라이브로 옮기세요.",
                    "NVIDIA 제어판 → 3D 설정 관리에서 '셰이더 캐시 크기'를 넉넉하게 늘려 반복 덮어쓰기를 방지하세요.",
                    "services.msc에서 NVDisplay.ContainerLocalSystem을 재시작하거나 NVCleanstall로 순수 드라이버만 설치하세요.",
                    "드라이버 업데이트 직후 발생했다면 안전 모드에서 DDU로 깨끗이 재설치하세요."),
                "de" => Make("NVIDIA Treiber / Overlay", "Instant Replay, Telemetrie oder Shader-Cache-Schreiblast",
                    "Häufige Ursachen: (1) NVIDIA Instant Replay schreibt dauerhaft auf die System-SSD; (2) NVDisplay.Container-Logschleife; (3) Shader-Cache-Thrashing.",
                    "Alt+Z drücken → Instant Replay deaktivieren oder den temporären Ordner auf eine andere Festplatte verlegen.",
                    "In der NVIDIA Systemsteuerung die 'Shader-Cache-Größe' erhöhen.",
                    "Dienst 'NVDisplay.ContainerLocalSystem' neu starten oder schlanken Treiber per NVCleanstall installieren.",
                    "Bei Problemen nach Treiber-Update: Saubere Neuinstallation mit DDU."),
                _ => Make("NVIDIA 顯示卡驅動 / 工具", "NVIDIA 驅動 / 即時重播 / 遙測或著色器快取異常寫入",
                    "NVIDIA 驅動與 NVIDIA App 常見三大偷寫元兇：(1)「即時重播 (Instant Replay)」持續把錄影暫存寫在系統槽 SSD；(2) NVDisplay.Container / 遙測日誌陷入錯誤迴圈狂寫；(3) DXCache / GLCache 著色器快取反覆重建。",
                    "按 Alt+Z 開啟 NVIDIA 覆蓋介面 → 確認「即時重播」是否誤開；若需使用，請將暫存目錄改到其他硬碟。",
                    "開啟 NVIDIA 控制面板 → 管理 3D 設定 → 調整「著色器快取大小」，避免容量過小導致反覆覆寫。",
                    "於 services.msc 重啟 NVDisplay.ContainerLocalSystem 服務，或用 NVCleanstall 僅安裝純淨驅動。",
                    "若更新驅動後才開始暴衝，建議用 DDU 在安全模式下完整清除後重裝穩定版驅動。")
            };
        }

        // 4. AMD Drivers / Adrenalin
        if (ContainsAny(name, "radeonsoftware", "amdrsserv", "amdow", "amddvr", "amdcrashdefender", "atieclxx", "cncmd", "amdux") ||
            ContainsAny(path, @"\amd\cnext\", @"\amd\"))
        {
            return lang switch
            {
                "zh-CN" => Make("AMD 显卡驱动 / 工具", "AMD Adrenalin 录像缓存、用户体验遥测或 Crash Defender 狂写",
                    "AMD 驱动常见于 Adrenalin「即时重放 (AMDDVR)」默认写入 SSD、「AMD 用户体验计划」后台写遥测，或 AMD Crash Defender 持续生成转储文件。",
                    "打开 AMD Adrenalin → 录制和串流 → 关闭「即时重放」，或将缓冲区改为「系统内存 (System Memory)」。",
                    "进入设置 → 首选项 → 关闭「AMD 用户体验计划」。",
                    "检查 %LocalAppData%\\AMD 内是否有暴增的 log/dmp 文件，并在显卡设置中重置着色器缓存。",
                    "必要时仅安装「仅驱动程序 (Driver Only)」精简版。"),
                "en" => Make("AMD Driver / Adrenalin", "AMD Instant Replay (AMDDVR), Telemetry, or Crash Defender Churn",
                    "AMD Adrenalin frequently writes heavily via Record & Stream Instant Replay disk buffering, AMD User Experience Program telemetry, or Crash Defender dump loops.",
                    "Open AMD Adrenalin → Record & Stream → Settings → disable Instant Replay or change Replay Buffer from Disk to System Memory.",
                    "Settings → Preferences → opt out of AMD User Experience Program.",
                    "Inspect %LocalAppData%\\AMD for runaway log/dmp files and reset Shader Cache under Graphics → Advanced.",
                    "Consider installing the 'Driver Only' package if overlay features aren't needed."),
                "ja" => Make("AMD ドライバ / Adrenalin", "インスタントリプレイ・テレメトリ・Crash Defender の過剰書き込み",
                    "AMD Adrenalin の「インスタントリプレイ (AMDDVR)」のディスクバッファや、ユーザーエクスペリエンス計画、Crash Defender が SSD へ大量書き込みすることがあります。",
                    "AMD Adrenalin → 録画とストリーム →「インスタントリプレイ」をオフにするか、バッファを「システムメモリ」に変更してください。",
                    "設定 → 環境設定 →「AMD ユーザーエクスペリエンスプログラム」をオフにしてください。",
                    "%LocalAppData%\\AMD 内のログ/ダンプを確認し、シェーダーキャッシュをリセットしてください。",
                    "オーバーレイ不要の場合は「Driver Only」版の導入をおすすめします。"),
                "ko" => Make("AMD 드라이버 / Adrenalin", "인스턴트 리플레이, 텔레메트리 또는 Crash Defender 과다 쓰기",
                    "AMD Adrenalin의 인스턴트 리플레이 디스크 버퍼, 사용자 경험 프로그램 텔레메트리 또는 Crash Defender 덤프 루프가 주원인입니다.",
                    "AMD Adrenalin → 녹화 및 스트리밍에서 '인스턴트 리플레이'를 끄거나 버퍼를 '시스템 메모리'로 변경하세요.",
                    "설정 → 기본 설정에서 'AMD 사용자 경험 프로그램'을 끄세요.",
                    "%LocalAppData%\\AMD 폴더의 로그/덤프 파일을 확인하고 셰이더 캐시를 재설정하세요.",
                    "오버레이가 필요 없다면 '드라이버 전용(Driver Only)' 설치를 권장합니다."),
                "de" => Make("AMD Treiber / Adrenalin", "Instant Replay, Telemetrie oder Crash Defender Schreiblast",
                    "AMD Adrenalin schreibt häufig über den Disk-Puffer von Instant Replay (AMDDVR), das User Experience Program oder Crash Defender.",
                    "In AMD Adrenalin → Aufnehmen & Streamen → Instant Replay deaktivieren oder Puffer auf 'Systemspeicher' umstellen.",
                    "Einstellungen → Präferenzen → 'AMD User Experience Program' deaktivieren.",
                    "%LocalAppData%\\AMD auf große Log-/Dump-Dateien prüfen und Shader-Cache zurücksetzen.",
                    "Falls kein Overlay benötigt wird, 'Driver Only'-Installation wählen."),
                _ => Make("AMD 顯示卡驅動 / 工具", "AMD Adrenalin 錄影暫存、使用者體驗遙測或 Crash Defender 狂寫",
                    "AMD 驅動近期常見於 Adrenalin「即時重播 (AMDDVR)」將暫存預設寫入 SSD、「AMD 使用者體驗計畫」背景狂寫遙測檔，或 AMD Crash Defender 產生大量傾印紀錄。",
                    "開啟 AMD Adrenalin → 錄製與串流 → 設定 → 關閉「即時重播」，或將緩衝區從「磁碟」改為「系統記憶體 (System Memory)」。",
                    "進入設定 → 偏好設定 → 關閉「AMD 使用者體驗計畫 (User Experience Program)」。",
                    "檢查 %LocalAppData%\\AMD 內是否有暴增的 log/dmp 檔，並在進階顯示卡設定執行「重設著色器快取」。",
                    "必要時改裝「僅驅動程式 (Driver Only)」精簡版。")
            };
        }

        // 5. Antigravity / AI IDE / Plugins / MCP
        if (ContainsAny(name, "antigravity", "language_server", "cursor", "code", "windsurf", "mcp") ||
            ContainsAny(path, @"\antigravity", @"\.gemini\", @"\.vscode\", @"\cursor\", @"\extensions\") ||
            filePaths.Any(p => ContainsAny(p, @"\.gemini\", @"\antigravity\", @"\.vscode\", @"\cursor\", @"\mcp\", "transcript", "extensionhost")))
        {
            return lang switch
            {
                "zh-CN" => Make("IDE / AI 插件与代理工具", "Antigravity / 编辑器插件或语言服务器高频写入",
                    "常见原因：(1) 插件或 MCP Server 崩溃重启循环狂写日志；(2) 工作区文件监听与语义索引不断重建；(3) SQLite/LevelDB 状态库或对话记录频繁落盘。",
                    "点击「打开写入目录」（管理员模式）确认具体是哪个插件或目录（如 .gemini / extensions / logs）正在狂写。",
                    "排查近期安装或启用的插件与 MCP Server，逐一禁用测试。",
                    "关闭过度的 Debug/Trace 日志级别，并将 node_modules、dist、build 加入 files.watcherExclude。",
                    "若单个插件子进程卡死狂写，可先点「暂停进程」观察写速是否归零，再重启 IDE。"),
                "en" => Make("IDE / AI Plugin & Agent", "Antigravity / Editor Extension or Language Server Heavy Writes",
                    "Common causes: (1) Extension or MCP Server crash-restart log loop; (2) Workspace watcher / semantic index thrashing; (3) Frequent SQLite/LevelDB state or transcript flushes.",
                    "Click 'Open Target Folder' (Admin ETW mode) to pinpoint which extension or folder (.gemini, extensions, logs, workspaceStorage) is being hammered.",
                    "Disable recently added extensions or MCP servers one by one to isolate the culprit.",
                    "Turn off verbose Trace/Debug logging and add node_modules, dist, and build folders to files.watcherExclude.",
                    "If a single extension worker is stuck, click 'Suspend' to confirm writes drop to zero, then restart the IDE."),
                "ja" => Make("IDE / AI 拡張機能・エージェント", "Antigravity / エディタ拡張機能または言語サーバーの頻繁な書き込み",
                    "主な原因：(1) 拡張機能や MCP サーバーのクラッシュ再起動ループによるログ暴走；(2) ファイル監視・インデックスの再構築ループ；(3) SQLite/LevelDB 状態ファイルの高頻度フラッシュ。",
                    "「書込先フォルダ」（管理者モード）で .gemini / extensions / logs など実際の書き込み先を確認してください。",
                    "最近導入した拡張機能や MCP サーバーを一つずつ無効化して原因を特定してください。",
                    "Debug/Trace ログをオフにし、node_modules や build ディレクトリを files.watcherExclude に追加してください。",
                    "特定の子プロセスが暴走している場合は「一時停止」で書き込みが止まるか確認後、IDE を再起動してください。"),
                "ko" => Make("IDE / AI 플러그인 및 에이전트", "Antigravity / 에디터 확장 프로그램 또는 언어 서버 과다 쓰기",
                    "주요 원인: (1) 확장 프로그램/MCP 서버 충돌 재시작 로그 루프; (2) 워크스페이스 파일 감시 및 인덱싱 반복; (3) SQLite/LevelDB 상태 DB 과도한 커밋.",
                    "'쓰기 폴더 열기'(관리자 모드)로 .gemini, extensions, logs 중 어떤 폴더가 집중 기록되는지 확인하세요.",
                    "최근 설치한 확장 프로그램이나 MCP 서버를 하나씩 비활성화해 원인을 찾으세요.",
                    "Debug/Trace 로그 수준을 낮추고 node_modules, dist, build를 files.watcherExclude에 추가하세요.",
                    "특정 하위 프로세스가 멈춰 폭주한다면 '일시중지'로 쓰기가 0이 되는지 확인 후 IDE를 재시작하세요."),
                "de" => Make("IDE / KI-Plugin & Agent", "Antigravity / Editor-Erweiterung oder Language-Server-Schreiblast",
                    "Häufige Ursachen: (1) Crash-Schleife eines Plugins oder MCP-Servers mit Log-Flut; (2) Workspace-Watcher / Index-Neuaufbau; (3) Häufige SQLite-/LevelDB-Flushes.",
                    "Über 'Zielordner' (Admin-ETW) prüfen, welches Plugin bzw. welcher Ordner (.gemini, extensions, logs) beschrieben wird.",
                    "Kürzlich installierte Erweiterungen und MCP-Server nacheinander deaktivieren.",
                    "Debug-/Trace-Logging reduzieren und node_modules, dist, build zu files.watcherExclude hinzufügen.",
                    "Bei hängendem Subprozess zuerst 'Pausieren' testen und dann die IDE neu starten."),
                _ => Make("IDE / AI 外掛與代理工具", "Antigravity / 編輯器外掛或背景語言伺服器頻繁寫入",
                    "AI 編輯器、外掛或 MCP 工具常見因：(1) 外掛/MCP Server 崩潰重啟迴圈狂寫 log；(2) Workspace 檔案監看與語意索引不斷重建資料庫；(3) SQLite/LevelDB 狀態檔或對話紀錄過於頻繁 flush 磁碟。",
                    "點選「開啟寫入目錄」（管理員模式）確認是哪一個外掛或資料夾（如 .gemini、extensions、logs 或 workspaceStorage）正在被狂寫。",
                    "檢查最近安裝或啟用的外掛與 MCP Server，逐一停用排查異常外掛。",
                    "關閉過度的 Trace / Debug 日誌層級，並將 node_modules、dist、build 加入檔案監看排除清單 (files.watcherExclude)。",
                    "若單一外掛子程序卡死狂寫，可先點「暫停程序」觀察寫入是否歸零，再重啟 IDE。")
            };
        }

        // 6. Node / Python / Electron
        if (ContainsAny(name, "node", "bun", "deno", "python", "pythonw", "electron"))
        {
            return lang switch
            {
                "zh-CN" => Make("脚本 / Electron 后台进程", $"{name} 后台进程出现高量写入",
                    "Node.js / Python / Electron 常作为 IDE 插件、MCP 工具或本地服务子进程运行，若文件监听过广或进入报错重试循环会持续写盘。",
                    "点击「打开写入目录」（管理员模式）或「打开程序位置」确认它属于哪套软件或插件。",
                    "确认是否正在运行热重载构建（Vite / Webpack / Next.js）或索引任务。",
                    "若为异常卡死的后台插件，可先点击「暂停进程」观察后再决定是否结束。"),
                "en" => Make("Runtime / Electron Worker", $"High Disk Writes from {name} Background Process",
                    "Node.js / Python / Electron processes often back IDE plugins, MCP tools, or local dev servers; runaway watchers or retry loops can hammer SSDs.",
                    "Click 'Open Target Folder' (Admin ETW) or 'Open App Folder' to identify which app or extension owns this worker.",
                    "Verify whether an active dev bundler (Vite / Webpack / Next.js) or indexing task is running.",
                    "If it's a stuck background plugin, click 'Suspend' first to observe before terminating."),
                "ja" => Make("ランタイム / Electron プロセス", $"{name} バックグラウンドプロセスの大量書き込み",
                    "Node.js / Python / Electron は IDE 拡張機能・MCP ツール・ローカルサーバーとして動作し、ファイル監視やリトライループで高負荷になることがあります。",
                    "「書込先フォルダ」または「アプリの場所」から所属アプリ・拡張機能を特定してください。",
                    "開発サーバーのホットリロードやインデックス作成が動いていないか確認してください。",
                    "暴走している場合はまず「一時停止」で影響を確認してください。"),
                "ko" => Make("런타임 / Electron 프로세스", $"{name} 백그라운드 프로세스 과다 쓰기",
                    "Node.js / Python / Electron은 IDE 플러그인, MCP 도구, 로컬 서버의 하위 프로세스로 동작하며 감시자나 오류 루프로 대량 쓰기를 유발할 수 있습니다.",
                    "'쓰기 폴더 열기' 또는 '프로그램 폴더'로 어떤 앱/플러그인 소속인지 확인하세요.",
                    "개발 서버 번들링(Vite / Webpack / Next.js)이나 인덱싱 작업 중인지 확인하세요.",
                    "멈춘 백그라운드 플러그인이라면 먼저 '일시중지'로 확인 후 종료하세요."),
                "de" => Make("Runtime / Electron-Prozess", $"Hohe Schreiblast durch {name}-Hintergrundprozess",
                    "Node.js / Python / Electron laufen oft als IDE-Plugins, MCP-Tools oder Dev-Server und können bei Watcher- oder Retry-Schleifen viel schreiben.",
                    "Über 'Zielordner' oder 'App-Ordner' prüfen, zu welcher App das Skript gehört.",
                    "Prüfen, ob ein aktiver Bundler (Vite/Webpack/Next.js) oder Indexer läuft.",
                    "Bei hängendem Prozess zuerst 'Pausieren' testen."),
                _ => Make("腳本 / Electron 背景程序", $"{name} 背景程序出現高量寫入（常見為外掛、監看器或本地服務）",
                    "Node.js / Python / Electron 程序常作為 IDE 外掛、MCP 工具、本地 Dev Server 或桌面應用的子程序運作，若檔案監看掃描過廣或進入報錯重試迴圈會持續寫入磁碟。",
                    "點選「開啟寫入目錄」（管理員模式）或「開啟程式位置」，辨識此程序隸屬哪一套軟體或外掛。",
                    "確認是否正執行熱重載打包（Vite / Webpack / Next.js）或外掛索引任務。",
                    "若為不明背景外掛卡死，可先按「暫停程序」觀察是否影響工作，再決定是否終止。")
            };
        }

        // 7. Windows Defender / Search / Telemetry / Update / System Services (before Browsers so "search*" never hits "arc")
        if (ContainsAny(name, "msmpeng", "mpdefender", "nissrv", "securityhealth", "searchindexer", "searchprotocolhost", "searchfilterhost", "compattelrunner", "tiworker", "trustedinstaller", "svchost", "mousocoreworker", "usocoreworker", "vssvc", "crossdeviceservice", "windowspackagemanagerserver"))
        {
            return lang switch
            {
                "zh-CN" => Make("Windows 系统服务", $"{name} 防毒扫描、索引、跨设备同步或系统更新写入",
                    "MsMpEng 为 Defender 扫描、SearchIndexer/SearchProtocolHost/SearchFilterHost 为搜索索引、TiWorker/MoUsoCoreWorker/svchost 为系统与应用更新、CompatTelRunner 为遥测、VSSVC 为卷影复制、CrossDeviceService 为跨设备同步。",
                    "若为 Defender 扫描开发目录，可在 Windows 安全中心将可信构建目录加入排除项。",
                    "若为 SearchIndexer 持续狂写，请在「索引选项 → 高级」重建索引。",
                    "若为 TiWorker / MoUsoCoreWorker / svchost 更新，建议等待 Windows 更新或商店应用安装完成。"),
                "en" => Make("Windows System Service", $"{name} Antivirus, Search Indexing, Sync, VSS, or Update Activity",
                    "MsMpEng handles Defender scans; SearchIndexer/SearchProtocolHost/SearchFilterHost handle Windows Search; TiWorker/MoUsoCoreWorker/svchost/WindowsPackageManagerServer install updates; CompatTelRunner runs telemetry; VSSVC handles Volume Shadow Copy; CrossDeviceService handles Phone Link.",
                    "For Defender scanning dev repos, exclude trusted build/cache folders in Windows Security.",
                    "For SearchIndexer thrashing, rebuild the index in Indexing Options → Advanced.",
                    "For TiWorker / MoUsoCoreWorker / svchost / Store updates, let Windows Update finish cleanly before rebooting."),
                "ja" => Make("Windows システムサービス", $"{name} ウイルス対策・検索インデックス・同期・VSS・更新処理",
                    "MsMpEng は Defender、SearchIndexer/SearchProtocolHost/SearchFilterHost は検索、TiWorker/MoUsoCoreWorker/svchost は更新、CompatTelRunner はテレメトリ、VSSVC はシャドウコピー、CrossDeviceService はスマートフォン連携です。",
                    "開発フォルダのスキャンが原因なら Windows セキュリティの除外リストへ追加してください。",
                    "SearchIndexer が暴走している場合は「インデックスのオプション」から再構築してください。",
                    "TiWorker / MoUsoCoreWorker / svchost の場合は Windows Update 完了を待つことを推奨します。"),
                "ko" => Make("Windows 시스템 서비스", $"{name} 백신 검사, 검색 색인, 동기화, VSS 또는 업데이트 작업",
                    "MsMpEng는 Defender, SearchIndexer/SearchProtocolHost/SearchFilterHost는 검색 색인, TiWorker/MoUsoCoreWorker/svchost는 업데이트, CompatTelRunner는 텔레메트리, VSSVC는 섀도 복사본, CrossDeviceService는 휴대폰과 연결 서비스입니다.",
                    "개발 프로젝트 폴더 검사로 인한 부하는 Windows 보안 제외 항목에 추가하세요.",
                    "SearchIndexer가 계속 쓰기를 유발하면 '색인 옵션 → 고급'에서 다시 색인하세요.",
                    "TiWorker / MoUsoCoreWorker / svchost 업데이트는 완료될 때까지 기다리는 것이 안전합니다."),
                "de" => Make("Windows-Systemdienst", $"{name} Virenschutz, Suchindex, Sync, VSS oder Windows Update",
                    "MsMpEng ist Defender, SearchIndexer/SearchProtocolHost/SearchFilterHost der Suchdienst, TiWorker/MoUsoCoreWorker/svchost Windows Update, CompatTelRunner Telemetrie, VSSVC Schattenkopien und CrossDeviceService Smartphone-Link.",
                    "Bei Defender-Last auf Dev-Ordnern vertrauenswürdige Build-Ordner ausschließen.",
                    "Bei SearchIndexer den Index unter Indizierungsoptionen neu erstellen.",
                    "TiWorker / MoUsoCoreWorker / svchost nach Möglichkeit Windows-Updates sauber abschließen lassen."),
                _ => Make("Windows 系統服務", $"{name} 防毒掃描、搜尋索引、跨裝置同步、VSS 或系統更新維護寫入",
                    "MsMpEng 為 Windows Defender 掃描、SearchIndexer/SearchProtocolHost/SearchFilterHost 為搜尋索引、TiWorker/MoUsoCoreWorker/svchost/WindowsPackageManagerServer 為系統與商店更新、CompatTelRunner 為相容性遙測、VSSVC 為磁碟區陰影複製、CrossDeviceService 為跨裝置同步。",
                    "若為 Defender 掃描開發專案目錄，可於 Windows 安全性將可信任建置目錄加入排除清單。",
                    "若為 SearchIndexer 持續狂寫，可於「索引選項 → 進階」重建索引。",
                    "若為 TiWorker / MoUsoCoreWorker / svchost 更新，建議等待 Windows 更新完成再重開機。")
            };
        }

        // 8. Browsers
        if (name == "arc" || ContainsAny(name, "chrome", "msedge", "firefox", "brave", "opera", "vivaldi"))
        {
            return lang switch
            {
                "zh-CN" => Make("网页浏览器", "浏览器缓存、IndexedDB 或后台标签页持续写入",
                    "高画质流媒体、网页 IndexedDB / Service Worker 或过多标签页的会话恢复存盘，每天可写入数十 GB。",
                    "在浏览器按 Shift+Esc 打开浏览器任务管理器，关闭异常占用资源的标签页或扩展。",
                    "关闭「预加载网页」与非必要的「关闭后继续运行后台应用」。",
                    "Firefox 用户可在 about:config 调高 browser.sessionstore.interval（如 60000 毫秒）。"),
                "en" => Make("Web Browser", "Browser Cache, IndexedDB, or Session Restore Heavy Writes",
                    "Streaming video buffers, chatty web apps writing IndexedDB/Service Workers, or frequent Session Restore saves can write tens of GB per day.",
                    "Press Shift+Esc inside the browser to open its Task Manager and close runaway tabs or extensions.",
                    "Disable page preloading and 'Continue running background apps when closed'.",
                    "On Firefox, increase browser.sessionstore.interval in about:config (e.g. 60000 ms)."),
                "ja" => Make("Web ブラウザ", "キャッシュ・IndexedDB・セッション復元による継続書き込み",
                    "動画ストリーミングや Web アプリの IndexedDB、多数タブのセッション自動保存により 1 日数十 GB 書き込むことがあります。",
                    "ブラウザ内で Shift+Esc を押し、負荷の高いタブや拡張機能を閉じてください。",
                    "ページのプリロードやバックグラウンド実行をオフにしてください。",
                    "Firefox では about:config の browser.sessionstore.interval を 60000 などに増やすと効果的です。"),
                "ko" => Make("웹 브라우저", "브라우저 캐시, IndexedDB 또는 세션 복원 지속 쓰기",
                    "고화질 스트리밍, IndexedDB/Service Worker 또는 다수 탭의 세션 자동 저장으로 하루 수십 GB가 기록될 수 있습니다.",
                    "브라우저에서 Shift+Esc를 눌러 작업 관리자를 열고 과부하 탭/확장 프로그램을 닫으세요.",
                    "페이지 미리 로드 및 백그라운드 앱 계속 실행 옵션을 끄세요.",
                    "Firefox는 about:config에서 browser.sessionstore.interval을 60000ms로 늘려보세요."),
                "de" => Make("Webbrowser", "Browser-Cache, IndexedDB oder Session-Restore-Schreiblast",
                    "Videostreams, IndexedDB/Service Worker oder häufiges Speichern offener Tabs erzeugen teils dutzende GB pro Tag.",
                    "Im Browser Shift+Esc drücken, um problematische Tabs oder Erweiterungen zu finden.",
                    "Seiten-Preloading und Hintergrund-Apps nach dem Schließen deaktivieren.",
                    "In Firefox unter about:config browser.sessionstore.interval erhöhen (z. B. 60000 ms)."),
                _ => Make("網頁瀏覽器", "瀏覽器快取、IndexedDB 或背景分頁持續寫入",
                    "瀏覽器在播放高畫質串流、網頁狂寫 IndexedDB / Service Worker，或開啟過多分頁頻繁儲存工作階段復原檔時，每天可輕鬆寫入數十 GB。",
                    "在瀏覽器內按 Shift+Esc 開啟工作管理員，找出異常吃資源的單一分頁或擴充功能並關閉。",
                    "關閉「預先載入網頁」與非必要的「關閉後繼續執行背景應用程式」。",
                    "Firefox 使用者可至 about:config 調高 browser.sessionstore.interval（例如改為 60000 毫秒）。")
            };
        }

        // Default generic diagnosis
        return lang switch
        {
            "zh-CN" => Make("一般程序异常写入", $"检测到 {name} 出现超出阈值的 SSD 写入行为",
                "此进程在短时间内写入大量数据，或长时间在后台持续写入。常见原因为报错日志循环、缓存损坏反复覆写、自动同步或后台索引。",
                "若当前为普通模式，建议点击左下角「切换管理员深度模式」直接抓出正在被狂写的确切文件路径。",
                "点击「打开程序位置」与「打开写入目录」，检查是否有异常膨胀的 .log / .tmp / .db 文件。",
                "可先点「暂停进程」观察总写速是否立刻归零，再决定重启或修改其设置。",
                "若确认是正常的下载/导出/备份任务，可点击「静音 1 小时」或「加入白名单」。"),
            "en" => Make("General Write Anomaly", $"Above-Threshold SSD Writes Detected for {name}",
                "This process either spiked rapidly or sustained heavy background disk writes. Typical causes include error log loops, corrupted cache thrashing, sync tools, or indexing.",
                "If in Standard Mode, click 'Switch to Admin ETW' on the bottom-left rail to pinpoint the exact file paths being written.",
                "Click 'Open App Folder' and 'Open Target Folder' to check for rapidly growing .log, .tmp, or .db files.",
                "Try 'Suspend' first to verify if total SSD write speed drops immediately before terminating or changing app settings.",
                "If this is expected activity (backup, export, game download), click 'Snooze 1h' or 'Whitelist'."),
            "ja" => Make("一般プロセス異常書き込み", $"{name} によるしきい値超過の SSD 書き込みを検出",
                "短時間の大量書き込み、または長時間のバックグラウンド書き込みが発生しています。ログ暴走・キャッシュ破損・自動同期・インデックス構築などが主な原因です。",
                "通常モードの場合は左下の「管理者 ETW モードへ切替」で正確なファイルパスを特定してください。",
                "「アプリの場所」「書込先フォルダ」から肥大化している .log / .tmp / .db ファイルを確認してください。",
                "まず「一時停止」で全体の書き込み速度が下がるか確認してから再起動や設定変更を行ってください。",
                "意図した作業（バックアップ・動画書き出し・ゲーム更新等）であれば「1時間ミュート」または「ホワイトリスト」へ登録できます。"),
            "ko" => Make("일반 프로세스 비정상 쓰기", $"{name}에서 임계치를 초과한 SSD 쓰기 감지",
                "단시간 대량 쓰기 또는 장시간 백그라운드 쓰기가 발생했습니다. 오류 로그 루프, 캐시 손상, 자동 백업/동기화 또는 인덱싱이 흔한 원인입니다.",
                "일반 모드라면 좌측 하단 '관리자 ETW 모드 전환'을 눌러 정확한 쓰기 파일 경로를 확인하세요.",
                "'프로그램 폴더'와 '쓰기 폴더 열기'로 비정상적으로 커진 .log / .tmp / .db 파일을 점검하세요.",
                "먼저 '일시중지'를 눌러 전체 SSD 쓰기 속도가 떨어지는지 확인한 뒤 종료 또는 설정을 변경하세요.",
                "정상 작업(백업, 내보내기, 게임 다운로드 등)이라면 '1시간 알림 끄기' 또는 '화이트리스트'에 추가하세요."),
            "de" => Make("Allgemeine Schreibanomalie", $"Schwellenwert-Überschreitung durch {name}",
                "Dieser Prozess schreibt kurzfristig sehr viel oder dauerhaft im Hintergrund (oft Log-Schleifen, Cache-Fehler, Sync oder Indexierung).",
                "Im Standardmodus links unten 'Admin-ETW-Modus starten' wählen, um exakte Dateipfade zu sehen.",
                "'App-Ordner' und 'Zielordner' öffnen und auf stark wachsende .log-, .tmp- oder .db-Dateien prüfen.",
                "Erst 'Pausieren' testen, um den Effekt auf die Gesamtschreibrate sicher zu beobachten.",
                "Bei erwünschter Aktivität (Backup, Download, Export) einfach '1 Std. stumm' oder 'Whitelist' wählen."),
            _ => Make("一般程式異常寫入", $"偵測到 {name} 出現超出門檻的 SSD 寫入行為",
                "此程式在短時間內寫入大量資料，或長時間在背景持續寫入 SSD。常見成因為錯誤重試日誌暴衝、快取損毀反覆覆寫、自動備份同步或背景索引。",
                "若目前為一般模式，建議點選左下角「切換管理員深度模式」直接抓出它正在狂寫的確切檔案路徑。",
                "點選「開啟程式位置」與「開啟寫入目錄」，確認目錄內是否有異常膨脹的 .log / .tmp / .db 檔案。",
                "可先點「暫停程序」觀察整體 SSD 寫速是否立刻下降，確認無異常影響後再決定重啟、修改設定或移除。",
                "若確認是正常作業（如剪輯輸出、備份、遊戲安裝），可點選「靜音 1 小時」或「加入白名單」。")
        };
    }

    private static void EnrichWithPathHeuristics(DiagnosisResult result, List<string> filePaths, string lang)
    {
        if (filePaths.Count == 0) return;

        bool hasLog = filePaths.Any(p =>
            !ContainsAny(p, "leveldb", "indexeddb", ".ldb") &&
            (p.EndsWith(".log", StringComparison.Ordinal) ||
             p.EndsWith(".etl", StringComparison.Ordinal) ||
             p.Contains(@"\logs\", StringComparison.Ordinal) ||
             p.Contains(@"\log\", StringComparison.Ordinal)));
        bool hasDbWal = filePaths.Any(p => p.EndsWith(".sqlite") || p.EndsWith(".sqlite-wal") || p.EndsWith(".db") || p.EndsWith(".db-wal") || p.EndsWith(".ldb") || p.Contains("leveldb") || p.Contains("indexeddb"));
        bool hasPagefile = filePaths.Any(p => p.Contains("pagefile.sys") || p.Contains("swapfile.sys"));
        bool hasCrashDump = filePaths.Any(p => p.EndsWith(".dmp") || p.Contains("crashdumps"));

        if (hasLog)
        {
            result.PathSignals.Add(lang switch
            {
                "zh-CN" => "[路径线索] 高频写入日志文件 (.log / .etl / Logs) → 高度疑似错误重试日志暴冲",
                "en" => "[Path Signal] Heavy log writes (.log / .etl / Logs) → Likely error retry log flood",
                "ja" => "[パス解析] ログファイル (.log / .etl / Logs) への高頻度書き込み → エラーリトライ暴走の疑い",
                "ko" => "[경로 단서] 로그 파일 (.log / .etl / Logs) 집중 쓰기 → 오류 재시도 로그 폭주 의심",
                "de" => "[Pfad-Signal] Häufige Log-Schreibvorgänge (.log / .etl) → Wahrscheinlich Fehler-Log-Flut",
                _ => "[路徑線索] 高頻寫入日誌檔 (.log / .etl / Logs) → 高度疑似錯誤重試日誌暴衝"
            });
        }

        if (hasDbWal)
        {
            result.PathSignals.Add(lang switch
            {
                "zh-CN" => "[路径线索] 高频写入本地数据库 / WAL (.sqlite / .db-wal / .ldb) → 疑似状态库频繁提交或损坏",
                "en" => "[Path Signal] Heavy local DB / WAL writes (.sqlite / .db-wal / .ldb) → Likely DB commit churn or corruption",
                "ja" => "[パス解析] ローカル DB / WAL (.sqlite / .db-wal / .ldb) への高頻度書き込み → DB コミット過多または破損",
                "ko" => "[경로 단서] 로컬 DB / WAL (.sqlite / .db-wal / .ldb) 집중 쓰기 → DB 과다 커밋 또는 손상 의심",
                "de" => "[Pfad-Signal] Häufige DB-/WAL-Schreibvorgänge (.sqlite / .db-wal) → DB-Commit-Schleife oder Defekt",
                _ => "[路徑線索] 高頻寫入本機資料庫 / WAL (.sqlite / .db-wal / .ldb) → 疑似狀態庫頻繁提交或損毀"
            });
        }

        if (hasPagefile)
        {
            result.PathSignals.Add(lang switch
            {
                "zh-CN" => "[路径线索] 正在写入虚拟内存交换文件 (pagefile.sys) → 物理内存不足！",
                "en" => "[Path Signal] Writing to virtual memory swap (pagefile.sys) → System RAM is exhausted!",
                "ja" => "[パス解析] 仮想メモリ (pagefile.sys) への書き込みを検出 → システム RAM 不足！",
                "ko" => "[경로 단서] 가상 메모리 스왑 파일 (pagefile.sys) 쓰기 감지 → 시스템 RAM 부족!",
                "de" => "[Pfad-Signal] Auslagerungsdatei (pagefile.sys) stark aktiv → System-RAM ausgelastet!",
                _ => "[路徑線索] 偵測到寫入虛擬記憶體交換檔 (pagefile.sys) → 系統 RAM 不足！"
            });
        }

        if (hasCrashDump)
        {
            result.PathSignals.Add(lang switch
            {
                "zh-CN" => "[路径线索] 正在持续生成崩溃转储 (.dmp) → 后台组件陷入崩溃重启循环！",
                "en" => "[Path Signal] Writing crash dumps (.dmp) → Background component is in a crash-restart loop!",
                "ja" => "[パス解析] クラッシュダンプ (.dmp) を連続生成 → クラッシュ再起動ループが発生中！",
                "ko" => "[경로 단서] 크래시 덤프 (.dmp) 생성 감지 → 백그라운드 충돌-재시작 루프 발생!",
                "de" => "[Pfad-Signal] Crash-Dumps (.dmp) werden geschrieben → Prozess steckt in Absturz-Schleife!",
                _ => "[路徑線索] 偵測到寫入崩潰傾印檔 (.dmp) → 程式正在反覆閃退重啟！"
            });
        }
    }

    private static void EnrichWithAiVerdict(DiagnosisResult result, AiAssessment ai, string lang)
    {
        if (ai.PredictedClass == AiBehaviorClass.SuspiciousMalicious && ai.Confidence >= 0.75f)
        {
            result.PathSignals.Insert(0, lang switch
            {
                "zh-CN" => $"[本地 AI 警告] 高度疑似恶意写入（置信度 {ai.Confidence:0%}，签名：{ai.SignatureTrust}）→ 疑似未签名程序大量覆写个人文件或向 Temp 释放可执行文件！",
                "en" => $"[Local AI Alert] Suspicious / Malicious Write Pattern ({ai.Confidence:0%} confidence, Signature: {ai.SignatureTrust}) → Possible ransomware document overwrite or unsigned Temp payload drop!",
                "ja" => $"[ローカル AI 警告] 悪意ある書き込みの疑い（信頼度 {ai.Confidence:0%}、署名：{ai.SignatureTrust}）→ 未署名プロセスによる個人ファイルの大量上書き・ランサムウェア挙動の可能性！",
                "ko" => $"[로컬 AI 경고] 악성 쓰기 의심 (신뢰도 {ai.Confidence:0%}, 서명: {ai.SignatureTrust}) → 미서명 프로세스의 개인 문서 대량 덮어쓰기 또는 Temp 실행 파일 생성 의심!",
                "de" => $"[Lokale KI-Warnung] Verdächtiges / bösartiges Schreibmuster ({ai.Confidence:0%}, Signatur: {ai.SignatureTrust}) → Möglicher Ransomware-Zugriff auf persönliche Dateien!",
                _ => $"[本地 AI 警告] 高度疑似惡意寫入（信心度 {ai.Confidence:0%}，簽章：{ai.SignatureTrust}）→ 疑似未簽章程式大量覆寫個人文件或在 Temp 釋放可執行檔！"
            });

            string urgentStep = lang switch
            {
                "zh-CN" => "【紧急】若你不认识此进程，请立刻点击「暂停进程」冻结它，检查下方被改写的个人文档路径，并执行 Windows 安全中心全盘扫描。",
                "en" => "[URGENT] If you do not recognize this process, click 'Suspend' immediately to freeze it, inspect the target files below, disconnect network if ransomware is suspected, and run a Windows Security scan.",
                "ja" => "【緊急】見覚えのないプロセスであれば直ちに「一時停止」で凍結し、下の書き込み先ファイルを確認のうえ、Windows セキュリティでフルスキャンを実行してください。",
                "ko" => "[긴급] 알 수 없는 프로세스라면 즉시 '일시중지'로 동결하고 아래 대상 파일 경로를 확인한 뒤 Windows 보안 전체 검사를 실행하세요.",
                "de" => "[DRINGEND] Falls der Prozess unbekannt ist, sofort 'Pausieren' klicken, betroffene Dateien prüfen und einen Windows-Security-Vollscan starten.",
                _ => "【緊急】若不認識此程式，請立刻點選「暫停程序」將其凍結，檢查下方被覆寫的個人文件路徑，必要時中斷網路並執行 Windows 安全性完整掃描。"
            };
            result.Countermeasures.Insert(0, urgentStep);
        }
    }

    private static DiagnosisResult Make(string category, string title, string summary, params string[] steps)
    {
        return new DiagnosisResult
        {
            Category = category,
            Title = title,
            RootCauseSummary = summary,
            Countermeasures = steps.ToList()
        };
    }

    private static bool ContainsAny(string source, params string[] keywords)
    {
        foreach (string kw in keywords)
        {
            if (source.Contains(kw, StringComparison.Ordinal))
                return true;
        }
        return false;
    }
}
