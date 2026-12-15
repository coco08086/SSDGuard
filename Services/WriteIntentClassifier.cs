using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using SSDGuard.Models;

namespace SSDGuard.Services;

public class SmartIntentAssessment
{
    public WriteIntentKind DominantIntent { get; init; } = WriteIntentKind.Unknown;
    public string DominantLabel { get; init; } = string.Empty;
    public string DominantReason { get; init; } = string.Empty;
    public bool ShouldSuppressAlert { get; init; }
    public string SuppressionBadge { get; init; } = string.Empty;
    public bool IsHighRiskAnomaly { get; init; }
}

/// <summary>
/// Semantic write-purpose analyzer.
/// Inspects process identity + every written file path to determine WHERE data is written,
/// WHY it is being written, and whether an alert should be suppressed (e.g. normal setup/updater,
/// downloads, routine Windows cache flushes) or prioritized (log floods, crash dumps, WAL churn, replay buffers).
/// </summary>
public static class WriteIntentClassifier
{
    public static (WriteIntentKind Kind, string Label, string Reason) ClassifyFile(string processName, string filePath)
    {
        string proc = (processName ?? string.Empty).ToLowerInvariant();
        string p = (filePath ?? string.Empty).ToLowerInvariant();
        string ext = string.Empty;
        try { ext = Path.GetExtension(p); } catch { }

        // 1. Crash dumps (Critical)
        if (ext is ".dmp" or ".mdmp" or ".hdmp" || p.Contains(@"\crashdumps\") || p.Contains(@"\wer\report"))
            return Make(WriteIntentKind.CrashDump);

        // 2. Virtual memory / swap (RAM exhaustion)
        if (p.Contains("pagefile.sys") || p.Contains("swapfile.sys") || p.Contains("hiberfil.sys"))
            return Make(WriteIntentKind.MemorySwap);

        // 3. GPU Replay / DVR recording buffers (high SSD wear)
        if (ContainsAny(p, "shadowplay", "instant replay", "radeon relive", @"\amddvr", @"\nvidia\temp", "dvr_"))
            return Make(WriteIntentKind.ReplayBuffer);

        // 4. Logs / Telemetry / Diagnostics (classic SSD killer)
        if (ext is ".log" or ".etl" or ".evtx" ||
            ContainsAny(p, @"\logs\", @"\log\", @"\diagnostics\", @"\telemetry\", "debug.txt", "trace.txt", "output.txt", "nordsec", "threatprotection"))
            return Make(WriteIntentKind.LogOrTelemetry);

        // 5. Local Database / WAL / LevelDB / State DB
        if (ext is ".sqlite" or ".sqlite3" or ".sqlite-wal" or ".sqlite-shm" or ".db" or ".db-wal" or ".db-shm" or ".ldb" or ".sst" or ".vscdb" ||
            ContainsAny(p, "leveldb", "indexeddb", "workspacestorage", "globalstorage", "local storage", "session storage"))
            return Make(WriteIntentKind.DatabaseOrState);

        // 6. Software Installer / Updater / Package extraction (Usually legitimate one-time write!)
        if (IsInstallerOrUpdaterProcess(proc) ||
            ext is ".msi" or ".msp" or ".msu" or ".cab" or ".nupkg" or ".vsix" ||
            ContainsAny(p, @"\softwaredistribution\download\", @"\windows\installer\", @"\windows\winsxs\", @"\package cache\", @"\program files\", @"\program files (x86)\", @"\appdata\local\programs\", @"\winget\", @"\nuget\"))
            return Make(WriteIntentKind.InstallerOrUpdate);

        // 7. User Downloads / Games / Media Export (Usually legitimate user-initiated write!)
        if (ContainsAny(p, @"\downloads\", @"\videos\", @"\music\", @"\pictures\", @"\steamapps\", @"\epic games\", @"\gog galaxy\", @"\riot games\") ||
            ext is ".zip" or ".7z" or ".rar" or ".iso" or ".mp4" or ".mkv" or ".mov" or ".pak")
            return Make(WriteIntentKind.UserDownloadOrMedia);

        // 8. GPU Shader Cache
        if (ContainsAny(p, "shadercache", "dxcache", "glcache", "nv_cache", @"\amd\dxcache", @"\nvidia\dxcache"))
            return Make(WriteIntentKind.ShaderCache);

        // 9. Virtual Machine / Docker / WSL VHDX
        if (ext is ".vhdx" or ".vhd" or ".vmdk" or ".vdi" or ".qcow2" || ContainsAny(p, @"\docker\", @"\wsl\"))
            return Make(WriteIntentKind.VirtualDiskOrContainer);

        // 10. AI Editor / IDE Plugin / Workspace
        if (ContainsAny(p, @"\.gemini\", @"\antigravity\", @"\.vscode\", @"\.cursor\", @"\extensions\", "transcript", "extensionhost", @"\mcp\"))
            return Make(WriteIntentKind.AiWorkspaceOrPlugin);

        // 11. Windows NTFS Metadata & System Cache Manager Flush
        if (proc is "system" or "registry" ||
            ContainsAny(p, "$mft", "$logfile", "$usnjrnl", "$bitmap", "$extend", @"\windows\system32\config\", @"\windows\prefetch\"))
            return Make(WriteIntentKind.SystemMetadataFlush);

        // 12. Generic App Cache / Temp
        if (ext is ".tmp" or ".temp" or ".cache" ||
            ContainsAny(p, @"\cache\", @"\code cache\", @"\gpucache\", @"\temp\", @"\inetcache\"))
            return Make(WriteIntentKind.AppCacheOrTemp);

        return Make(WriteIntentKind.Unknown);
    }

    public static void AnnotateFiles(string processName, IEnumerable<FileWriteStat> files)
    {
        foreach (var f in files)
        {
            var (kind, label, reason) = ClassifyFile(processName, f.FilePath);
            f.IntentKind = kind;
            f.IntentLabel = label;
            f.IntentReason = reason;
        }
    }

    public static SmartIntentAssessment AssessProcess(
        string processName,
        string executablePath,
        IReadOnlyList<FileWriteStat> topFiles,
        double speedMBps,
        double last1MinMB,
        double last1HourMB,
        double todayGB,
        int consecutiveTrickleMinutes)
    {
        string proc = (processName ?? string.Empty).ToLowerInvariant();
        string exe = (executablePath ?? string.Empty).ToLowerInvariant();

        AnnotateFiles(processName ?? string.Empty, topFiles);

        // Compute dominant write intent by weighted bytes across top files
        WriteIntentKind dominant = WriteIntentKind.Unknown;
        long totalTrackedBytes = topFiles.Sum(f => f.TotalBytes);

        if (totalTrackedBytes > 0)
        {
            dominant = topFiles
                .GroupBy(f => f.IntentKind)
                .OrderByDescending(g => g.Sum(x => x.TotalBytes))
                .First().Key;
        }
        else
        {
            // Fallback heuristics when in Standard Mode (no ETW paths)
            if (IsInstallerOrUpdaterProcess(proc) || ContainsAny(exe, @"\installer\", @"\updater\", @"\setup"))
                dominant = WriteIntentKind.InstallerOrUpdate;
            else if (proc is "system" or "registry" or "memory compression")
                dominant = WriteIntentKind.SystemMetadataFlush;
            else if (ContainsAny(proc, "steam", "epicgameslauncher", "qbittorrent", "utorrent", "aria2", "idm", "obs64", "ffmpeg"))
                dominant = WriteIntentKind.UserDownloadOrMedia;
            else if (ContainsAny(proc, "nordvpn", "nordsec", "nvtelemetry", "amdcrashdefender"))
                dominant = WriteIntentKind.LogOrTelemetry;
            else if (ContainsAny(proc, "antigravity", "language_server", "cursor", "code"))
                dominant = WriteIntentKind.AiWorkspaceOrPlugin;
        }

        // Check if any high-risk intent makes up a significant share (>= 25% of written bytes)
        bool hasHighRiskPath = topFiles.Any(f =>
            f.IntentKind is WriteIntentKind.CrashDump or WriteIntentKind.LogOrTelemetry or WriteIntentKind.ReplayBuffer &&
            (totalTrackedBytes == 0 || f.TotalBytes >= totalTrackedBytes * 0.25));

        bool hasHeavySwap = topFiles.Any(f =>
            f.IntentKind == WriteIntentKind.MemorySwap &&
            f.TotalBytes >= 512L * 1024 * 1024); // >= 512 MB actual pagefile thrashing

        var (_, domLabel, domReason) = Make(dominant);

        // SMART SUPPRESSION RULES (Prevent noisy false-positive alerts!)
        // Rule A: Legitimate Software Installers / Updaters (e.g. setup.exe, updater.exe, msiexec, winget, TiWorker)
        // Suppress unless it's somehow writing crash dumps/logs or stuck continuously > 30 mins
        if ((IsInstallerOrUpdaterProcess(proc) || dominant == WriteIntentKind.InstallerOrUpdate) &&
            !hasHighRiskPath && consecutiveTrickleMinutes < 30)
        {
            return new SmartIntentAssessment
            {
                DominantIntent = WriteIntentKind.InstallerOrUpdate,
                DominantLabel = Make(WriteIntentKind.InstallerOrUpdate).Label,
                DominantReason = Make(WriteIntentKind.InstallerOrUpdate).Reason,
                ShouldSuppressAlert = true,
                SuppressionBadge = LocalizationService.T("IntentBadgeInstall")
            };
        }

        // Rule B: User-initiated Downloads / Game Installs / Video Exports
        if (dominant == WriteIntentKind.UserDownloadOrMedia && !hasHighRiskPath)
        {
            return new SmartIntentAssessment
            {
                DominantIntent = dominant,
                DominantLabel = domLabel,
                DominantReason = domReason,
                ShouldSuppressAlert = true,
                SuppressionBadge = LocalizationService.T("IntentBadgeDownload")
            };
        }

        // Rule C: Windows System (PID 4) routine Cache Manager / NTFS flush!
        // System (PID 4) naturally flushes dirty pages for all apps. Don't spam alerts on normal 2 GB daily flush!
        // Only alert for System when:
        //   1) Heavy pagefile.sys swap (>= 512 MB), OR
        //   2) Sustained abnormal speed >= 50 MB/s with high-risk files, OR
        //   3) Extreme daily system flush >= 15 GB/day.
        if (proc is "system" or "registry" or "memory compression")
        {
            if (hasHeavySwap)
            {
                return new SmartIntentAssessment
                {
                    DominantIntent = WriteIntentKind.MemorySwap,
                    DominantLabel = Make(WriteIntentKind.MemorySwap).Label,
                    DominantReason = Make(WriteIntentKind.MemorySwap).Reason,
                    ShouldSuppressAlert = false,
                    IsHighRiskAnomaly = true
                };
            }

            bool extremeSystemAnomaly = todayGB >= 15.0 || (speedMBps >= 60.0 && last1HourMB >= 3000.0);
            if (!extremeSystemAnomaly)
            {
                return new SmartIntentAssessment
                {
                    DominantIntent = WriteIntentKind.SystemMetadataFlush,
                    DominantLabel = Make(WriteIntentKind.SystemMetadataFlush).Label,
                    DominantReason = Make(WriteIntentKind.SystemMetadataFlush).Reason,
                    ShouldSuppressAlert = true,
                    SuppressionBadge = LocalizationService.T("IntentBadgeSystem")
                };
            }
        }

        // Rule D: Short-lived Shader Cache compilation (< 1 GB/hr) is normal when launching a game after driver update
        if (dominant == WriteIntentKind.ShaderCache && last1HourMB < 1024 && consecutiveTrickleMinutes < 10)
        {
            return new SmartIntentAssessment
            {
                DominantIntent = dominant,
                DominantLabel = domLabel,
                DominantReason = domReason,
                ShouldSuppressAlert = true,
                SuppressionBadge = LocalizationService.T("IntentBadgeShader")
            };
        }

        return new SmartIntentAssessment
        {
            DominantIntent = dominant,
            DominantLabel = domLabel,
            DominantReason = domReason,
            ShouldSuppressAlert = false,
            IsHighRiskAnomaly = hasHighRiskPath || dominant is WriteIntentKind.LogOrTelemetry or WriteIntentKind.CrashDump or WriteIntentKind.ReplayBuffer or WriteIntentKind.DatabaseOrState
        };
    }

    public static bool IsInstallerOrUpdaterProcess(string procLower)
    {
        return ContainsAny(procLower,
            "setup", "updater", "installer", "msiexec", "winget", "tiworker", "trustedinstaller",
            "update", "squirrel", "inno", "iscc", "choco", "scoop", "dotnet", "npm", "pnpm", "pip", "cargo", "rustc", "msbuild", "devenv");
    }

    private static (WriteIntentKind Kind, string Label, string Reason) Make(WriteIntentKind kind)
    {
        string key = kind.ToString();
        return (
            kind,
            LocalizationService.T($"IntentLabel_{key}"),
            LocalizationService.T($"IntentReason_{key}")
        );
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
