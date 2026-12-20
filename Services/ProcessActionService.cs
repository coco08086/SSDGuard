using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text;
using SSDGuard.Models;
using SSDGuard.Native;
using SSDGuard.Utils;

namespace SSDGuard.Services;

public static class ProcessActionService
{
    private static readonly HashSet<string> CriticalSystemProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "System", "Registry", "smss", "csrss", "wininit", "services", "lsass",
        "winlogon", "dwm", "Memory Compression", "fontdrvhost", "sihost", "Idle"
    };

    public static bool IsCriticalSystemProcess(string processName)
    {
        return CriticalSystemProcesses.Contains(processName);
    }

    public static (bool Success, string Message) OpenProcessLocation(string? executablePath)
    {
        if (string.IsNullOrWhiteSpace(executablePath) || !File.Exists(executablePath))
            return (false, "找不到該程式的可執行檔路徑（可能為系統核心或已結束的程序）。");

        try
        {
            Process.Start(new ProcessStartInfo
            {
                FileName = "explorer.exe",
                Arguments = $"/select,\"{executablePath}\"",
                UseShellExecute = true
            });
            return (true, $"已開啟程式所在資料夾：{Path.GetDirectoryName(executablePath)}");
        }
        catch (Exception ex)
        {
            return (false, $"開啟資料夾失敗：{ex.Message}");
        }
    }

    public static (bool Success, string Message) OpenTargetFileOrFolder(string? filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath))
            return (false, "尚無記錄到寫入檔案路徑（請切換至管理員深度模式）。");

        try
        {
            if (File.Exists(filePath))
            {
                Process.Start(new ProcessStartInfo
                {
                    FileName = "explorer.exe",
                    Arguments = $"/select,\"{filePath}\"",
                    UseShellExecute = true
                });
                return (true, $"已定位至檔案：{filePath}");
            }

            string? dir = Path.GetDirectoryName(filePath);
            if (!string.IsNullOrEmpty(dir) && Directory.Exists(dir))
            {
                Process.Start(new ProcessStartInfo
                {
                    FileName = "explorer.exe",
                    Arguments = $"\"{dir}\"",
                    UseShellExecute = true
                });
                return (true, $"該檔案已被暫存清理，已開啟其上層目錄：{dir}");
            }

            return (false, $"找不到路徑：{filePath}");
        }
        catch (Exception ex)
        {
            return (false, $"開啟目標目錄失敗：{ex.Message}");
        }
    }

    public static (bool Success, string Message) ToggleSuspend(int pid, string processName, bool currentlySuspended)
    {
        if (pid <= 4 || IsCriticalSystemProcess(processName))
            return (false, $"「{processName}」屬於 Windows 關鍵系統程序，基於安全考量禁止暫停。");

        return currentlySuspended
            ? Win32ProcessApi.ResumeProcess(pid)
            : Win32ProcessApi.SuspendProcess(pid);
    }

    public static (bool Success, string Message) LowerIoPriority(int pid, string processName)
    {
        if (pid <= 4 || IsCriticalSystemProcess(processName))
            return (false, $"「{processName}」屬於 Windows 關鍵系統程序，不建議調整其 I/O 優先權。");

        return Win32ProcessApi.SetProcessIoPriority(pid, veryLow: true);
    }

    public static (bool Success, string Message) TerminateProcess(int pid, string processName)
    {
        if (pid <= 4 || IsCriticalSystemProcess(processName))
            return (false, $"「{processName}」屬於 Windows 關鍵系統程序，基於安全考量禁止直接終止。");

        try
        {
            using var proc = Process.GetProcessById(pid);
            proc.Kill(entireProcessTree: false);
            return (true, $"已終止程序 {processName} (PID {pid})。");
        }
        catch (ArgumentException)
        {
            return (false, $"程序 {processName} (PID {pid}) 已不存在。");
        }
        catch (Exception ex)
        {
            return (false, $"終止程序失敗（可能需要系統管理員權限）：{ex.Message}");
        }
    }

    public static bool RelaunchAsAdministrator()
    {
        try
        {
            string exePath = Environment.ProcessPath ?? Process.GetCurrentProcess().MainModule?.FileName ?? "";
            if (string.IsNullOrEmpty(exePath)) return false;

            Process.Start(new ProcessStartInfo
            {
                FileName = exePath,
                Arguments = "--elevated-restart",
                UseShellExecute = true,
                Verb = "runas"
            });
            return true;
        }
        catch
        {
            // User declined UAC prompt
            return false;
        }
    }

    public static string BuildDiagnosticReport(
        string processName,
        int pid,
        string executablePath,
        double speedBytesPerSec,
        long last1MinBytes,
        long last1HourBytes,
        long todayTotalBytes,
        List<FileWriteStat> topFiles,
        DiagnosisResult diagnosis,
        MonitoringMode mode,
        AiAssessment? aiVerdict = null)
    {
        var sb = new StringBuilder();
        sb.AppendLine("=== SSDGuard 異常寫入診斷報告 ===");
        sb.AppendLine($"產生時間：{DateTime.Now:yyyy-MM-dd HH:mm:ss}");
        sb.AppendLine($"監控模式：{(mode == MonitoringMode.AdminEtw ? "管理員深度模式 (Kernel ETW 實際磁碟寫入)" : "一般模式 (Win32 Process I/O)")}");
        sb.AppendLine($"程式名稱：{processName} (PID: {pid})");
        sb.AppendLine($"程式路徑：{(string.IsNullOrEmpty(executablePath) ? "（未知）" : executablePath)}");
        sb.AppendLine($"即時寫速：{FormatHelper.FormatSpeed(speedBytesPerSec)}");
        sb.AppendLine($"近 1 分鐘寫入：{FormatHelper.FormatBytes(last1MinBytes)}");
        sb.AppendLine($"近 1 小時寫入：{FormatHelper.FormatBytes(last1HourBytes)}");
        sb.AppendLine($"今日累計寫入：{FormatHelper.FormatBytes(todayTotalBytes)}");
        sb.AppendLine();
        sb.AppendLine($"【自動診斷分類】{diagnosis.Category} — {diagnosis.Title}");
        if (aiVerdict != null)
        {
            string aiClassLabel = LocalizationService.T($"AiClass_{aiVerdict.PredictedClass}");
            sb.AppendLine($"【本地 AI 行為研判】{aiClassLabel}（信心度 {aiVerdict.Confidence:0.0%}｜習慣異常分 {aiVerdict.HabitAnomalyScore:0%}｜數位簽章 {aiVerdict.SignatureTrust}｜引擎 {aiVerdict.ActiveBackend}）");
        }
        sb.AppendLine($"【研判原因】{diagnosis.RootCauseSummary}");
        if (diagnosis.PathSignals.Count > 0)
        {
            sb.AppendLine("【偵測到的路徑特徵】");
            foreach (var sig in diagnosis.PathSignals)
                sb.AppendLine($"  - {sig}");
        }
        sb.AppendLine("【建議應對方式】");
        for (int i = 0; i < diagnosis.Countermeasures.Count; i++)
        {
            sb.AppendLine($"  {i + 1}. {diagnosis.Countermeasures[i]}");
        }
        if (topFiles.Count > 0)
        {
            sb.AppendLine();
            sb.AppendLine("【主要被寫入的檔案路徑（前 10 筆）】");
            foreach (var f in topFiles)
            {
                sb.AppendLine($"  - {FormatHelper.FormatBytes(f.TotalBytes)} ({f.WriteCount} 次) | {f.FilePath}");
            }
        }
        return sb.ToString();
    }
}
