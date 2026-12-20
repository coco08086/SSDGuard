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
        string p = StripExtendedPrefix((filePath ?? string.Empty).ToLowerInvariant());
        string ext = string.Empty;
        try { ext = Path.GetExtension(p); } catch { }

        // 1. Crash dumps (Critical), excluding routine WER diagnostic .etl traces
        bool isWerEtl = ext == ".etl" && IsUnderDriveRoot(p, @"\programdata\microsoft\windows\wer\");
        if (ext is ".dmp" or ".mdmp" or ".hdmp" ||
            p.Contains(@"\crashdumps\", StringComparison.Ordinal) ||
            IsUnderDriveRoot(p, @"\windows\minidump\") ||
            IsExactDrivePath(p, @"\windows\memory.dmp") ||
            (!isWerEtl && p.Contains(@"\wer\report", StringComparison.Ordinal)))
            return Make(WriteIntentKind.CrashDump);

        // 2. Virtual memory / swap (RAM exhaustion)
        if (p.Contains("pagefile.sys", StringComparison.Ordinal) ||
            p.Contains("swapfile.sys", StringComparison.Ordinal) ||
            p.Contains("hiberfil.sys", StringComparison.Ordinal))
            return Make(WriteIntentKind.MemorySwap);

        // Routine WER temp ETLs are transient diagnostic caches, not crash dumps or app log floods.
        if (ext == ".etl" && IsUnderDriveRoot(p, @"\programdata\microsoft\windows\wer\temp\"))
            return Make(WriteIntentKind.AppCacheOrTemp);

        // LevelDB / IndexedDB WAL files (*.log) belong to DatabaseOrState, not LogOrTelemetry.
        if (ContainsAny(p, "leveldb", "indexeddb", ".ldb"))
            return Make(WriteIntentKind.DatabaseOrState);

        // 3. Prefer explicit log paths even inside a recorder's working directory.
        if (ext is ".log" or ".etl" or ".evtx" ||
            ContainsAny(p, @"\logs\", @"\log\", @"\diagnostics\", @"\telemetry\", "debug.txt", "trace.txt", "output.txt", "nordsec", "threatprotection"))
            return Make(WriteIntentKind.LogOrTelemetry);

        // 4. Screen replay buffers
        if (ContainsAny(p, "shadowplay", "instant replay", "radeon relive", @"\amddvr", @"\nvidia\temp", "dvr_"))
            return Make(WriteIntentKind.ReplayBuffer);

        if ((proc == "msmpeng" && (IsUnderDriveRoot(p, @"\programdata\microsoft\windows defender\scans\mpcache-") || p.Contains(@"\windows defender\scans\mpcache-", StringComparison.Ordinal))) ||
            (proc == "crossdeviceservice" && p.Contains(@"\tempstate\", StringComparison.Ordinal) && p.Contains(@"\remotesnippingthumbs\", StringComparison.Ordinal)) ||
            (IsDiscordClient(proc) && p.Contains(@"-phoenixdata\store\", StringComparison.Ordinal) &&
                Path.GetFileName(p) is "cache.sqlite" or "cache.sqlite-wal" or "cache.sqlite-shm"))
            return Make(WriteIntentKind.AppCacheOrTemp);

        // 5. Local Database / WAL / LevelDB / State DB
        if (ext is ".sqlite" or ".sqlite3" or ".sqlite-wal" or ".sqlite-shm" or ".sqlite-journal" or ".db" or ".db-wal" or ".db-shm" or ".db-journal" or ".ldb" or ".sst" or ".vscdb" ||
            p.EndsWith(".db.bak", StringComparison.Ordinal) || p.EndsWith(".db.bak-journal", StringComparison.Ordinal) ||
            ContainsAny(p, "workspacestorage", "globalstorage", "local storage", "session storage"))
            return Make(WriteIntentKind.DatabaseOrState);

        // 6. Software Installer / Updater / Package extraction (Usually legitimate one-time write!)
        if (IsInstallerOrUpdaterProcess(proc) ||
            ext is ".msi" or ".msp" or ".msu" or ".cab" or ".nupkg" or ".vsix" ||
            IsUnderDriveRoot(p, @"\windows\softwaredistribution\download\") ||
            IsUnderDriveRoot(p, @"\windows\installer\") ||
            IsUnderDriveRoot(p, @"\windows\winsxs\") ||
            IsUnderDriveRoot(p, @"\windows\servicing\") ||
            IsUnderDriveRoot(p, @"\programdata\microsoft\windows\apprepository\") ||
            IsUnderDriveRoot(p, @"\programdata\usoprivate\updatestore\") ||
            IsUnderDriveRoot(p, @"\programdata\microsoft\clicktorun\") ||
            IsUnderDriveRoot(p, @"\program files\") ||
            IsUnderDriveRoot(p, @"\program files (x86)\") ||
            ContainsAny(p, @"\package cache\", @"\appdata\local\programs\", @"\winget\", @"\nuget\"))
            return Make(WriteIntentKind.InstallerOrUpdate);

        // 7. User Downloads / Games / Media Export (Usually legitimate user-initiated write!)
        if (ContainsAny(p, @"\downloads\", @"\videos\", @"\music\", @"\pictures\", @"\steamapps\", @"\epic games\", @"\gog galaxy\", @"\riot games\") ||
            ext is ".zip" or ".7z" or ".rar" or ".iso" or ".mp4" or ".mkv" or ".mov" or ".webm" or ".m4v" or ".pak")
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

        // 11. Windows NTFS Metadata, VSS CoW & System Cache Manager Flush (anchored OS paths apply regardless of calling PID)
        if (proc is "system" or "registry" ||
            IsUnderDriveRoot(p, @"\system volume information\") ||
            IsRootNtfsMetadataFile(p, @"\$mft") ||
            IsRootNtfsMetadataFile(p, @"\$logfile") ||
            IsRootNtfsMetadataFile(p, @"\$usnjrnl") ||
            IsRootNtfsMetadataFile(p, @"\$bitmap") ||
            IsExactDrivePath(p, @"\$extend") ||
            IsUnderDriveRoot(p, @"\$extend\") ||
            IsUnderDriveRoot(p, @"\windows\system32\config\") ||
            IsUnderDriveRoot(p, @"\windows\prefetch\") ||
            IsUnderDriveRoot(p, @"\windows\servicestate\") ||
            IsUnderDriveRoot(p, @"\windows\system32\sru\"))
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
        int consecutiveTrickleMinutes,
        bool sustainedBurst = false)
    {
        string proc = (processName ?? string.Empty).ToLowerInvariant();
        string exe = StripExtendedPrefix((executablePath ?? string.Empty).ToLowerInvariant());

        AnnotateFiles(processName ?? string.Empty, topFiles);

        // RC-1: Only prefer RecentBytes when recent activity is meaningful (5% of 1m clamped to 512 KB..5 MB, or all tracked files are fresh)
        long recentTotal = topFiles.Sum(f => f.RecentBytes);
        long recentThreshold = Math.Clamp((long)(last1MinMB * 1024 * 1024 * 0.05), 512L * 1024, 5L * 1024 * 1024);
        bool allHaveRecent = topFiles.Count > 0 && topFiles.All(f => f.TotalBytes <= 0 || f.RecentBytes > 0);
        bool useRecentWeights = recentTotal > 0 && (recentTotal >= recentThreshold || allHaveRecent);
        long WeightOf(FileWriteStat f) => useRecentWeights ? f.RecentBytes : f.TotalBytes;
        long totalTrackedBytes = topFiles.Sum(WeightOf);

        bool isKernel = proc is "system" or "registry" or "memory compression";
        bool isOsMaint = IsVerifiedOsMaintenanceProcess(proc, exe);

        long rawRiskBytes = topFiles.Where(f =>
            f.IntentKind is WriteIntentKind.CrashDump or WriteIntentKind.LogOrTelemetry or WriteIntentKind.ReplayBuffer)
            .Sum(WeightOf);
        bool allowRoutineTraceDowngrade = isOsMaint && rawRiskBytes < 100L * 1024 * 1024;

        WriteIntentKind EffectiveIntentForDominant(FileWriteStat f)
        {
            if (allowRoutineTraceDowngrade && IsRoutineOsDiagnosticTrace(f.FilePath.ToLowerInvariant()))
                return WriteIntentKind.SystemMetadataFlush;
            return f.IntentKind;
        }

        WriteIntentKind dominant = WriteIntentKind.Unknown;
        if (totalTrackedBytes > 0)
        {
            dominant = topFiles
                .GroupBy(EffectiveIntentForDominant)
                .OrderByDescending(g => g.Sum(WeightOf))
                .First().Key;

            // RC-4: Exclude Volsnap SVI CoW / SystemMetadataFlush from distorting non-kernel process dominant intent (with 5 MB noise floor)
            if (!isKernel && proc != "vssvc")
            {
                var nonMetaFiles = topFiles.Where(f => EffectiveIntentForDominant(f) != WriteIntentKind.SystemMetadataFlush).ToList();
                long nonMetaSum = nonMetaFiles.Sum(WeightOf);
                if (nonMetaSum > 0 && (nonMetaSum >= 5L * 1024 * 1024 ||
                    (totalTrackedBytes < 5L * 1024 * 1024 && nonMetaSum >= totalTrackedBytes * 0.25)))
                {
                    dominant = nonMetaFiles
                        .GroupBy(EffectiveIntentForDominant)
                        .OrderByDescending(g => g.Sum(WeightOf))
                        .First().Key;
                }
            }
        }
        else
        {
            // Fallback heuristics when in Standard Mode (no ETW paths)
            if (IsInstallerOrUpdaterProcess(proc) || ContainsAny(exe, @"\installer\", @"\updater\", @"\setup"))
                dominant = WriteIntentKind.InstallerOrUpdate;
            else if (isKernel || proc == "vssvc")
                dominant = WriteIntentKind.SystemMetadataFlush;
            else if (ContainsAny(proc, "steam", "epicgameslauncher", "qbittorrent", "utorrent", "aria2", "idm") || proc == "yt-dlp")
                dominant = WriteIntentKind.UserDownloadOrMedia;
            else if (ContainsAny(proc, "nordvpn", "nordsec", "nvtelemetry", "amdcrashdefender"))
                dominant = WriteIntentKind.LogOrTelemetry;
            else if (ContainsAny(proc, "antigravity", "language_server", "cursor", "code"))
                dominant = WriteIntentKind.AiWorkspaceOrPlugin;
        }

        // RC-2: Minimum absolute byte floor (>= 10 MB & >= 25%, or CrashDump >= 10 MB) + bounded OS diagnostic trace handling
        long crashBytes = topFiles.Where(f => f.IntentKind == WriteIntentKind.CrashDump).Sum(WeightOf);
        long replayBytes = topFiles.Where(f => f.IntentKind == WriteIntentKind.ReplayBuffer).Sum(WeightOf);
        long riskBytes;
        if (isKernel)
        {
            long kernelLogBytes = topFiles.Where(f =>
                f.IntentKind == WriteIntentKind.LogOrTelemetry &&
                !IsUserCacheOrAppLogForKernel(f.FilePath.ToLowerInvariant()) &&
                (!allowRoutineTraceDowngrade || !IsRoutineOsDiagnosticTrace(f.FilePath.ToLowerInvariant())))
                .Sum(WeightOf);
            bool hasKernelCrash = crashBytes >= 20L * 1024 * 1024 && crashBytes >= totalTrackedBytes * 0.25;
            bool hasKernelLogFlood = kernelLogBytes >= 100L * 1024 * 1024 && kernelLogBytes >= totalTrackedBytes * 0.50;
            bool hasKernelReplay = replayBytes >= 10L * 1024 * 1024 && replayBytes >= totalTrackedBytes * 0.25;
            riskBytes = (hasKernelCrash ? crashBytes : 0) + (hasKernelLogFlood ? kernelLogBytes : 0) + (hasKernelReplay ? replayBytes : 0);
        }
        else
        {
            riskBytes = topFiles.Where(f =>
                f.IntentKind is WriteIntentKind.CrashDump or WriteIntentKind.LogOrTelemetry or WriteIntentKind.ReplayBuffer &&
                (!allowRoutineTraceDowngrade || !IsRoutineOsDiagnosticTrace(f.FilePath.ToLowerInvariant())))
                .Sum(WeightOf);
        }

        bool hasCrashDump = isKernel
            ? crashBytes >= 20L * 1024 * 1024 && crashBytes >= totalTrackedBytes * 0.25
            : crashBytes >= 10L * 1024 * 1024;
        bool hasHighRiskPath = isKernel
            ? riskBytes > 0
            : hasCrashDump || (riskBytes >= 10L * 1024 * 1024 && riskBytes >= totalTrackedBytes * 0.25);

        bool hasHeavySwap = topFiles.Any(f =>
            f.IntentKind == WriteIntentKind.MemorySwap &&
            Math.Max(f.RecentBytes, f.TotalBytes) >= 512L * 1024 * 1024); // >= 512 MB actual pagefile thrashing

        var (_, domLabel, domReason) = Make(dominant);

        // Rule C (evaluated BEFORE InstallerOrUpdate/DatabaseOrState): Windows Kernel (System PID 4 / Registry / Memory Compression)
        if (isKernel)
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

            if (hasCrashDump)
            {
                return new SmartIntentAssessment
                {
                    DominantIntent = WriteIntentKind.CrashDump,
                    DominantLabel = Make(WriteIntentKind.CrashDump).Label,
                    DominantReason = Make(WriteIntentKind.CrashDump).Reason,
                    ShouldSuppressAlert = false,
                    IsHighRiskAnomaly = true
                };
            }

            bool isSafeExtremeDominant = dominant is WriteIntentKind.UserDownloadOrMedia
                or WriteIntentKind.InstallerOrUpdate
                or WriteIntentKind.AppCacheOrTemp
                or WriteIntentKind.ShaderCache;
            bool extremeSystemAnomaly = hasHighRiskPath ||
                (!isSafeExtremeDominant && todayGB >= 50.0 && (speedMBps >= 60.0 || last1HourMB >= 6000.0));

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

            return new SmartIntentAssessment
            {
                DominantIntent = dominant,
                DominantLabel = domLabel,
                DominantReason = domReason,
                ShouldSuppressAlert = false,
                IsHighRiskAnomaly = true
            };
        }

        // Standard I/O has no target paths. Bound the exception by volume and require verified install paths.
        bool clips = proc == "discord_clips" && IsDiscordInstall(proc, exe);
        bool recorder = clips || proc is "obs64" or "obs32" or "ffmpeg";
        bool discord = IsDiscordClient(proc) && IsDiscordInstall(proc, exe);
        bool isMsMpEng = proc == "msmpeng" && (string.IsNullOrEmpty(exe) ||
            IsUnderDriveRoot(exe, @"\programdata\microsoft\windows defender\") ||
            IsUnderDriveRoot(exe, @"\program files\windows defender\"));
        bool isCrossDevice = proc == "crossdeviceservice" && (string.IsNullOrEmpty(exe) ||
            IsUnderDriveRoot(exe, @"\program files\windowsapps\microsoftwindows.crossdevice_"));
        bool isVssvc = proc == "vssvc" && (string.IsNullOrEmpty(exe) ||
            IsExactDrivePath(exe, @"\windows\system32\vssvc.exe") ||
            IsExactDrivePath(exe, @"\windows\syswow64\vssvc.exe"));
        bool knownOsCacheOrVss = isMsMpEng || isCrossDevice || isVssvc;

        if (recorder || discord || knownOsCacheOrVss)
        {
            bool expectedFiles = totalTrackedBytes == 0 ||
                (knownOsCacheOrVss
                    ? dominant is WriteIntentKind.AppCacheOrTemp or WriteIntentKind.SystemMetadataFlush or WriteIntentKind.Unknown
                    : dominant is WriteIntentKind.AppCacheOrTemp or WriteIntentKind.UserDownloadOrMedia);
            bool withinLimits = recorder
                ? last1MinMB < 1024 && last1HourMB < 12288 && todayGB < 64
                : (!sustainedBurst || isVssvc) && last1MinMB < 512 && last1HourMB < 4096 && todayGB < 16;
            if (expectedFiles && withinLimits && !hasHighRiskPath && !hasHeavySwap)
            {
                var intent = recorder
                    ? WriteIntentKind.UserDownloadOrMedia
                    : (isVssvc || dominant == WriteIntentKind.SystemMetadataFlush ? WriteIntentKind.SystemMetadataFlush : WriteIntentKind.AppCacheOrTemp);
                var (_, label, reason) = Make(intent);
                return new SmartIntentAssessment
                {
                    DominantIntent = intent,
                    DominantLabel = label,
                    DominantReason = reason,
                    ShouldSuppressAlert = true,
                    SuppressionBadge = LocalizationService.T(recorder
                        ? "IntentBadgeRecording"
                        : (isVssvc ? "IntentBadgeSystem" : "IntentBadgeCache"))
                };
            }
            // Do not fall through to the unbounded media/download exception.
            return new SmartIntentAssessment
            {
                DominantIntent = dominant,
                DominantLabel = domLabel,
                DominantReason = domReason,
                IsHighRiskAnomaly = !withinLimits || hasHeavySwap || hasHighRiskPath ||
                    dominant is WriteIntentKind.DatabaseOrState or WriteIntentKind.MemorySwap
            };
        }

        // RC-7a: CompatTelRunner & Windows Search Indexer bounded OS maintenance
        if (proc == "compattelrunner" && (string.IsNullOrEmpty(exe) ||
            IsExactDrivePath(exe, @"\windows\system32\compattelrunner.exe") ||
            IsExactDrivePath(exe, @"\windows\syswow64\compattelrunner.exe")))
        {
            bool expected = totalTrackedBytes == 0 ||
                dominant is WriteIntentKind.DatabaseOrState or WriteIntentKind.SystemMetadataFlush or WriteIntentKind.InstallerOrUpdate or WriteIntentKind.Unknown ||
                topFiles.All(f => IsUnderDriveRoot(f.FilePath.ToLowerInvariant(), @"\windows\appcompat\"));
            bool withinLimits = last1MinMB < 1024 && last1HourMB < 3072 && todayGB < 6 && !hasHighRiskPath && !hasHeavySwap;
            if (expected && withinLimits)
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
            return new SmartIntentAssessment
            {
                DominantIntent = dominant,
                DominantLabel = domLabel,
                DominantReason = domReason,
                IsHighRiskAnomaly = !withinLimits || hasHighRiskPath || hasHeavySwap
            };
        }

        if (proc is "searchindexer" or "searchprotocolhost" or "searchfilterhost" &&
            (string.IsNullOrEmpty(exe) ||
             IsUnderDriveRoot(exe, @"\windows\system32\") ||
             IsUnderDriveRoot(exe, @"\windows\syswow64\")))
        {
            bool expected = totalTrackedBytes == 0 ||
                dominant is WriteIntentKind.SystemMetadataFlush or WriteIntentKind.DatabaseOrState or WriteIntentKind.Unknown ||
                topFiles.All(f => IsUnderDriveRoot(f.FilePath.ToLowerInvariant(), @"\programdata\microsoft\search\data\"));
            bool withinLimits = last1MinMB < 512 && last1HourMB < 2048 && todayGB < 6 && !hasHighRiskPath && !hasHeavySwap;
            if (expected && withinLimits)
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
            return new SmartIntentAssessment
            {
                DominantIntent = dominant,
                DominantLabel = domLabel,
                DominantReason = domReason,
                IsHighRiskAnomaly = !withinLimits || hasHighRiskPath || hasHeavySwap
            };
        }

        // RC-7b: svchost Store/Windows Update & SystemMetadataFlush (not gated on consecutiveTrickleMinutes < 30)
        if (proc == "svchost" && (string.IsNullOrEmpty(exe) ||
            IsExactDrivePath(exe, @"\windows\system32\svchost.exe") ||
            IsExactDrivePath(exe, @"\windows\syswow64\svchost.exe")))
        {
            bool expected = totalTrackedBytes == 0 || dominant is WriteIntentKind.InstallerOrUpdate or WriteIntentKind.SystemMetadataFlush;
            bool withinLimits = last1MinMB < 1024 && last1HourMB < 4096 && todayGB < 12 && !hasHighRiskPath && !hasHeavySwap;
            if (expected && withinLimits)
            {
                var intent = totalTrackedBytes == 0 ? WriteIntentKind.SystemMetadataFlush : dominant;
                var (_, label, reason) = Make(intent);
                return new SmartIntentAssessment
                {
                    DominantIntent = intent,
                    DominantLabel = label,
                    DominantReason = reason,
                    ShouldSuppressAlert = true,
                    SuppressionBadge = LocalizationService.T(intent == WriteIntentKind.InstallerOrUpdate ? "IntentBadgeInstall" : "IntentBadgeSystem")
                };
            }
            return new SmartIntentAssessment
            {
                DominantIntent = dominant,
                DominantLabel = domLabel,
                DominantReason = domReason,
                IsHighRiskAnomaly = hasHighRiskPath || hasHeavySwap || !withinLimits ||
                    dominant is WriteIntentKind.CrashDump or WriteIntentKind.LogOrTelemetry or WriteIntentKind.DatabaseOrState
            };
        }

        // RC-7b: EAAntiCheat.GameService driver update/staging under anchored SystemTemp / Drivers / EA\AC (or pure VSS CoW)
        if (proc == "eaanticheat.gameservice" &&
            (IsUnderDriveRoot(exe, @"\program files\ea\ac\") || IsUnderDriveRoot(exe, @"\program files (x86)\ea\ac\")))
        {
            var nonMeta = topFiles.Where(f => EffectiveIntentForDominant(f) != WriteIntentKind.SystemMetadataFlush).ToList();
            long nonMetaSum = nonMeta.Sum(WeightOf);
            long stagingBytes = nonMeta.Where(f =>
            {
                string fp = StripExtendedPrefix(f.FilePath.ToLowerInvariant());
                return (IsUnderDriveRoot(fp, @"\windows\systemtemp\") ||
                        IsUnderDriveRoot(fp, @"\windows\system32\drivers\") ||
                        IsUnderDriveRoot(fp, @"\program files\ea\ac\") ||
                        IsUnderDriveRoot(fp, @"\program files (x86)\ea\ac\")) &&
                       f.IntentKind is not (WriteIntentKind.LogOrTelemetry or WriteIntentKind.CrashDump);
            }).Sum(WeightOf);

            bool pureVss = nonMetaSum == 0 && dominant == WriteIntentKind.SystemMetadataFlush;
            bool expected = totalTrackedBytes == 0 || pureVss || (nonMetaSum > 0 && stagingBytes >= nonMetaSum * 0.5);
            bool withinLimits = last1MinMB < 2048 && last1HourMB < 4096 && todayGB < 8 && !hasHighRiskPath && !hasHeavySwap;
            if (expected && withinLimits)
            {
                var intent = pureVss ? WriteIntentKind.SystemMetadataFlush : WriteIntentKind.InstallerOrUpdate;
                var (_, label, reason) = Make(intent);
                return new SmartIntentAssessment
                {
                    DominantIntent = intent,
                    DominantLabel = label,
                    DominantReason = reason,
                    ShouldSuppressAlert = true,
                    SuppressionBadge = LocalizationService.T(pureVss ? "IntentBadgeSystem" : "IntentBadgeInstall")
                };
            }
            return new SmartIntentAssessment
            {
                DominantIntent = dominant,
                DominantLabel = domLabel,
                DominantReason = domReason,
                IsHighRiskAnomaly = hasHighRiskPath || hasHeavySwap || !withinLimits
            };
        }

        // RC-7b: yt-dlp bounded PyInstaller _MEI extraction + media download (never masks DB/log/crash/replay)
        if (proc == "yt-dlp")
        {
            long meiBytes = topFiles
                .Where(f => f.FilePath.Contains(@"\_mei", StringComparison.OrdinalIgnoreCase))
                .Sum(WeightOf);
            bool isForbiddenDominant = dominant is WriteIntentKind.DatabaseOrState
                or WriteIntentKind.LogOrTelemetry
                or WriteIntentKind.CrashDump
                or WriteIntentKind.ReplayBuffer;
            bool expected = !isForbiddenDominant &&
                (totalTrackedBytes == 0 ||
                 dominant is WriteIntentKind.UserDownloadOrMedia or WriteIntentKind.AppCacheOrTemp or WriteIntentKind.SystemMetadataFlush ||
                 (dominant == WriteIntentKind.Unknown && meiBytes * 2 >= totalTrackedBytes));
            bool withinLimits = last1MinMB < 512 && last1HourMB < 2048 && todayGB < 8 && !hasHighRiskPath && !hasHeavySwap;
            if (expected && withinLimits)
            {
                return new SmartIntentAssessment
                {
                    DominantIntent = WriteIntentKind.UserDownloadOrMedia,
                    DominantLabel = Make(WriteIntentKind.UserDownloadOrMedia).Label,
                    DominantReason = Make(WriteIntentKind.UserDownloadOrMedia).Reason,
                    ShouldSuppressAlert = true,
                    SuppressionBadge = LocalizationService.T("IntentBadgeDownload")
                };
            }
            return new SmartIntentAssessment
            {
                DominantIntent = dominant,
                DominantLabel = domLabel,
                DominantReason = domReason,
                IsHighRiskAnomaly = hasHighRiskPath || hasHeavySwap || !withinLimits || isForbiddenDominant
            };
        }

        // SMART SUPPRESSION RULES (Prevent noisy false-positive alerts!)
        // Rule A: Legitimate Software Installers / Updaters (e.g. setup.exe, updater.exe, msiexec, winget, TiWorker)
        // Suppress unless it's somehow writing crash dumps/logs or stuck continuously > 30 mins
        if ((IsInstallerOrUpdaterProcess(proc) || dominant == WriteIntentKind.InstallerOrUpdate) &&
            !hasHighRiskPath && !hasHeavySwap && consecutiveTrickleMinutes < 30)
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
        if (dominant == WriteIntentKind.UserDownloadOrMedia && !hasHighRiskPath && !hasHeavySwap)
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

        // Rule D (RC-7c): Shader Cache compilation (< 2.5 GB/hr, < 6 GB/day, < 15 min trickle)
        if (dominant == WriteIntentKind.ShaderCache && !hasHighRiskPath && !hasHeavySwap &&
            last1HourMB < 2560 && todayGB < 6.0 && consecutiveTrickleMinutes < 15)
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

    private static string StripExtendedPrefix(string lowerPath)
    {
        if (lowerPath.StartsWith(@"\\?\unc\", StringComparison.Ordinal))
            return @"\\" + lowerPath[8..];
        if (lowerPath.StartsWith(@"\\?\", StringComparison.Ordinal))
            return lowerPath[4..];
        return lowerPath;
    }

    private static bool IsRootNtfsMetadataFile(string lowerPath, string metaName)
    {
        return IsExactDrivePath(lowerPath, metaName) ||
               IsUnderDriveRoot(lowerPath, metaName + ":");
    }

    private static bool IsUnderDriveRoot(string lowerPath, string relativePrefix)
    {
        if (string.IsNullOrEmpty(lowerPath) || string.IsNullOrEmpty(relativePrefix))
            return false;

        lowerPath = StripExtendedPrefix(lowerPath);

        if (lowerPath.Length >= 2 + relativePrefix.Length &&
            char.IsLetter(lowerPath[0]) && lowerPath[1] == ':' && lowerPath[2] == '\\' &&
            lowerPath.AsSpan(2).StartsWith(relativePrefix, StringComparison.Ordinal))
        {
            return true;
        }

        // Unmapped kernel NT paths (e.g. \SystemRoot\System32\... or \Windows\...)
        if (relativePrefix.StartsWith(@"\windows\", StringComparison.Ordinal) &&
            lowerPath.StartsWith(@"\systemroot\", StringComparison.Ordinal))
        {
            return lowerPath.AsSpan(@"\systemroot".Length)
                .StartsWith(relativePrefix.AsSpan(@"\windows".Length), StringComparison.Ordinal);
        }

        if (lowerPath.StartsWith(@"\", StringComparison.Ordinal) &&
            !lowerPath.StartsWith(@"\\", StringComparison.Ordinal) &&
            lowerPath.AsSpan().StartsWith(relativePrefix, StringComparison.Ordinal))
        {
            return true;
        }

        return false;
    }

    private static bool IsExactDrivePath(string lowerPath, string relativePath)
    {
        if (string.IsNullOrEmpty(lowerPath) || string.IsNullOrEmpty(relativePath))
            return false;

        lowerPath = StripExtendedPrefix(lowerPath);

        if (lowerPath.Length == 2 + relativePath.Length &&
            char.IsLetter(lowerPath[0]) && lowerPath[1] == ':' && lowerPath[2] == '\\' &&
            lowerPath.AsSpan(2).Equals(relativePath, StringComparison.Ordinal))
        {
            return true;
        }

        if (relativePath.StartsWith(@"\windows\", StringComparison.Ordinal) &&
            lowerPath.StartsWith(@"\systemroot\", StringComparison.Ordinal))
        {
            return lowerPath.AsSpan(@"\systemroot".Length)
                .Equals(relativePath.AsSpan(@"\windows".Length), StringComparison.Ordinal);
        }

        return lowerPath.Equals(relativePath, StringComparison.Ordinal);
    }

    private static bool IsVerifiedOsMaintenanceProcess(string proc, string exe)
    {
        if (proc is "system" or "registry" or "memory compression")
        {
            return string.IsNullOrEmpty(exe) ||
                   exe is "windows kernel / drivers (system)" or "windows kernel / idle" ||
                   IsUnderDriveRoot(exe, @"\windows\");
        }

        if (proc is "svchost" or "compattelrunner" or "vssvc" or "searchindexer" or "searchprotocolhost" or "searchfilterhost")
        {
            return string.IsNullOrEmpty(exe) ||
                   IsUnderDriveRoot(exe, @"\windows\system32\") ||
                   IsUnderDriveRoot(exe, @"\windows\syswow64\");
        }

        if (proc == "msmpeng")
        {
            return string.IsNullOrEmpty(exe) ||
                   IsUnderDriveRoot(exe, @"\programdata\microsoft\windows defender\") ||
                   IsUnderDriveRoot(exe, @"\program files\windows defender\");
        }

        if (proc == "crossdeviceservice")
        {
            return string.IsNullOrEmpty(exe) ||
                   IsUnderDriveRoot(exe, @"\program files\windowsapps\microsoftwindows.crossdevice_");
        }

        if (proc is "tiworker" or "trustedinstaller")
        {
            return string.IsNullOrEmpty(exe) ||
                   IsUnderDriveRoot(exe, @"\windows\winsxs\") ||
                   IsUnderDriveRoot(exe, @"\windows\servicing\") ||
                   IsUnderDriveRoot(exe, @"\windows\system32\");
        }

        if (proc is "mousocoreworker" or "usocoreworker")
        {
            return string.IsNullOrEmpty(exe) ||
                   IsUnderDriveRoot(exe, @"\windows\uus\") ||
                   IsUnderDriveRoot(exe, @"\windows\system32\");
        }

        return false;
    }

    private static bool IsRoutineOsDiagnosticTrace(string lowerPath)
    {
        return IsUnderDriveRoot(lowerPath, @"\windows\system32\winevt\logs\") ||
               IsUnderDriveRoot(lowerPath, @"\programdata\usoshared\") ||
               IsExactDrivePath(lowerPath, @"\windows\softwaredistribution\reportingevents.log") ||
               IsUnderDriveRoot(lowerPath, @"\windows\softwaredistribution\datastore\logs\") ||
               IsUnderDriveRoot(lowerPath, @"\windows\system32\sru\") ||
               IsUnderDriveRoot(lowerPath, @"\programdata\microsoft\windows\wer\temp\wpr_initiated_diagtrackminilogger_") ||
               (IsUnderDriveRoot(lowerPath, @"\programdata\microsoft\windows\wer\reportqueue\") &&
                lowerPath.EndsWith(".etl", StringComparison.Ordinal)) ||
               IsUnderDriveRoot(lowerPath, @"\programdata\microsoft\search\data\");
    }

    private static bool IsUserCacheOrAppLogForKernel(string lowerPath)
    {
        lowerPath = StripExtendedPrefix(lowerPath);
        if (IsUnderDriveRoot(lowerPath, @"\windows\temp\"))
            return true;

        if (ContainsAny(lowerPath,
            @"\appdata\local\temp\",
            @"\appdata\locallow\",
            @"\local\temp\",
            @"\cache\",
            @"\cache_data\",
            @"\code cache\",
            @"\gpucache\",
            @"\shadercache\",
            @"\discord\",
            @"\steam\",
            @"\unity\",
            @"\oculus\",
            @"\inetcache\"))
            return true;

        int localIdx = lowerPath.IndexOf(@"\appdata\local\", StringComparison.Ordinal);
        if (localIdx >= 0)
        {
            string rest = lowerPath[(localIdx + @"\appdata\local\".Length)..];
            if (rest.Contains(@"\cache", StringComparison.Ordinal))
                return true;
        }

        return false;
    }

    private static bool IsDiscordClient(string proc) => proc is "discord" or "discordptb" or "discordcanary";

    private static bool IsDiscordInstall(string proc, string exe)
    {
        if (Path.GetFileName(exe) != proc + ".exe") return false;
        string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData).ToLowerInvariant();
        if (local.Length == 0 || !exe.StartsWith(local + @"\", StringComparison.Ordinal)) return false;
        string[] parts = exe[(local.Length + 1)..].Split('\\');
        if (parts.Length < 3 || !IsDiscordClient(parts[0]) ||
            !(parts[1].StartsWith("app-") || parts[1].StartsWith("phoenix-"))) return false;
        return proc == "discord_clips"
            ? parts.Length == 6 && parts[2] == "modules" && parts[3].StartsWith("discord_clips-") && parts[4] == proc
            : parts.Length == 3 && parts[0] == proc;
    }

    public static bool IsInstallerOrUpdaterProcess(string procLower)
    {
        if (procLower is "mousocoreworker" or "usocoreworker" or "usoclient" or "wuauclt" or
            "dism" or "dismhost" or "waasmedicagent" or "windowspackagemanagerserver" or
            "officeclicktorun" or "clicktorun" or "onedrivesetup" or "edgeupdate" or
            "microsoftedgeupdate" or "googleupdate" or "steamcmd")
            return true;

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
