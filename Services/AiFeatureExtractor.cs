using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using SSDGuard.Models;
using SSDGuard.Native;

namespace SSDGuard.Services;

/// <summary>
/// Extracts the exact 24-dimensional normalized feature vector expected by Assets/ssdguard_classifier.onnx.
/// </summary>
public static class AiFeatureExtractor
{
    public const int FeatureCount = 24;

    private static readonly string[] KnownGameProcesses =
    [
        "steam", "r5apex", "r5apex_dx12", "vrchat", "epicgameslauncher", "riotclient",
        "valorant", "cs2", "dota2", "genshinimpact", "starrail", "eldenring", "cyberpunk2077",
        "league of legends", "overwatch", "minecraft", "javaw", "gta5", "battle.net", "ea", "ubisoft"
    ];

    private static readonly string[] PersonalDocExtensions =
    [
        ".docx", ".doc", ".xlsx", ".xls", ".pptx", ".ppt", ".pdf",
        ".jpg", ".jpeg", ".png", ".heic", ".raw", ".psd", ".txt", ".md",
        ".enc", ".locked", ".crypt", ".encrypted", ".crypted"
    ];

    private static readonly string[] ExecutableDropExtensions =
    [
        ".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".scr", ".sys"
    ];

    public static (float[] Features, SignatureInfo Signature, float HabitScore, int RecentDocs, int RecentDrops) Extract(
        string processName,
        string executablePath,
        IReadOnlyList<FileWriteStat> files,
        double speedMBps,
        double writeOpsPerSec,
        double last1MinMB,
        double last1HourMB,
        double todayGB,
        int consecutiveTrickleMinutes,
        HistoryStore? history,
        SignatureInfo? signatureOverride = null)
    {
        var f = new float[FeatureCount];
        string proc = (processName ?? string.Empty).ToLowerInvariant();
        string exe = (executablePath ?? string.Empty).ToLowerInvariant();

        var sig = signatureOverride ?? SignatureVerifier.Verify(executablePath, processName);
        float habitScore = PersonalHabitBaseline.ComputeAnomalyScore(
            history, proc, last1MinMB, last1HourMB, todayGB * 1024.0);

        // [0..5] Rate, cumulative volume, IOPS, sustained trickle
        f[0] = Clamp01(Math.Log10(1.0 + Math.Max(0, speedMBps)) / 3.0);
        f[1] = Clamp01(Math.Log10(1.0 + Math.Max(0, last1MinMB)) / 3.5);
        f[2] = Clamp01(Math.Log10(1.0 + Math.Max(0, last1HourMB)) / 4.2);
        f[3] = Clamp01(Math.Log10(1.0 + Math.Max(0, todayGB)) / 2.2);
        f[4] = Clamp01(Math.Log10(1.0 + Math.Max(0, writeOpsPerSec)) / 3.5);
        f[5] = Clamp01(consecutiveTrickleMinutes / 30.0);

        // [6..8] Authenticode signature trust
        f[6] = sig.Trust == SignatureTrustLevel.Microsoft ? 1f : 0f;
        f[7] = sig.Trust is SignatureTrustLevel.TrustedVendor or SignatureTrustLevel.OtherSigned ? 1f : 0f;
        f[8] = sig.Trust == SignatureTrustLevel.Unsigned ? 1f : 0f;

        // [9] Distinct file breadth
        f[9] = Clamp01(files.Count / 64.0);

        // [10..19] Weighted path-share features (prefer recent 5-min bytes when available)
        bool useRecent = files.Any(x => x.RecentBytes > 0);
        long Weight(FileWriteStat x) => Math.Max(1, useRecent ? x.RecentBytes : x.TotalBytes);
        double totalWeight = files.Sum(x => (double)Weight(x));

        int recentDocs = 0, recentDrops = 0;
        double wInstall = 0, wGame = 0, wSysCache = 0, wLog = 0, wCrash = 0, wDb = 0, wReplay = 0, wSwap = 0, wDocs = 0, wTempSusp = 0;

        if (totalWeight > 0)
        {
            foreach (var file in files)
            {
                double w = Weight(file);
                string p = (file.FilePath ?? string.Empty).ToLowerInvariant();
                string ext = string.Empty;
                try { ext = Path.GetExtension(p); } catch { }

                var kind = file.IntentKind != WriteIntentKind.Unknown
                    ? file.IntentKind
                    : WriteIntentClassifier.ClassifyFile(processName ?? string.Empty, file.FilePath ?? string.Empty).Kind;

                // Malicious / ransomware personal-document overwrite signal
                bool inPersonalDir = p.Contains(@"\documents\") || p.Contains(@"\desktop\") || p.Contains(@"\pictures\") || p.Contains(@"\onedrive\");
                if (inPersonalDir && PersonalDocExtensions.Contains(ext))
                {
                    if (file.RecentBytes > 0) recentDocs++;
                    wDocs += w;
                    continue;
                }

                // Unsigned executable/script drops into Temp / AppData
                bool inTemp = p.Contains(@"\temp\") || p.Contains(@"\tmp\");
                if (sig.Trust == SignatureTrustLevel.Unsigned && inTemp && ExecutableDropExtensions.Contains(ext))
                {
                    if (file.RecentBytes > 0) recentDrops++;
                    wTempSusp += w;
                    continue;
                }

                // Game directories / caches
                bool inGamePath = p.Contains(@"\steamapps\") || p.Contains(@"\epic games\") || p.Contains(@"\riot games\") ||
                                  p.Contains(@"\vrchat\") || p.Contains(@"\apex") || ext is ".pak" or ".vpk" or ".unity3d";
                if (inGamePath || kind == WriteIntentKind.ShaderCache)
                {
                    wGame += w;
                    continue;
                }

                switch (kind)
                {
                    case WriteIntentKind.InstallerOrUpdate: wInstall += w; break;
                    case WriteIntentKind.SystemMetadataFlush:
                    case WriteIntentKind.AppCacheOrTemp:
                    case WriteIntentKind.UserDownloadOrMedia: wSysCache += w; break;
                    case WriteIntentKind.LogOrTelemetry: wLog += w; break;
                    case WriteIntentKind.CrashDump: wCrash += w; break;
                    case WriteIntentKind.DatabaseOrState:
                    case WriteIntentKind.AiWorkspaceOrPlugin: wDb += w; break;
                    case WriteIntentKind.ReplayBuffer: wReplay += w; break;
                    case WriteIntentKind.MemorySwap: wSwap += w; break;
                    default:
                        if (sig.Trust == SignatureTrustLevel.Unsigned && inTemp) wTempSusp += w;
                        else wSysCache += w * 0.5;
                        break;
                }
            }

            f[10] = Clamp01(wInstall / totalWeight);
            f[11] = Clamp01(wGame / totalWeight);
            f[12] = Clamp01(wSysCache / totalWeight);
            f[13] = Clamp01(wLog / totalWeight);
            f[14] = Clamp01(wCrash / totalWeight);
            f[15] = Clamp01(wDb / totalWeight);
            f[16] = Clamp01(wReplay / totalWeight);
            f[17] = Clamp01(wSwap / totalWeight);
            f[18] = Clamp01(wDocs / totalWeight);
            f[19] = Clamp01(wTempSusp / totalWeight);
        }

        // [20..22] Process archetype priors
        bool isInstaller = WriteIntentClassifier.IsInstallerOrUpdaterProcess(proc) || exe.Contains(@"\installer\") || exe.Contains(@"\updater\");
        bool isGame = IsGameProcess(proc, exe);
        bool isSystem = proc is "system" or "registry" or "memory compression" or "svchost" or "msmpeng" or "searchindexer" or "crossdeviceservice" or "vssvc";

        f[20] = isInstaller ? 1f : 0f;
        f[21] = isGame ? 1f : 0f;
        f[22] = isSystem ? 1f : 0f;

        // [23] Learned personal habit baseline deviation
        f[23] = habitScore;

        return (f, sig, habitScore, recentDocs, recentDrops);
    }

    public static bool IsGameProcess(string procLower, string exeLower)
    {
        if (exeLower.Contains(@"\steamapps\") || exeLower.Contains(@"\epic games\") ||
            exeLower.Contains(@"\riot games\") || exeLower.Contains(@"\vrchat\"))
            return true;

        foreach (string g in KnownGameProcesses)
        {
            if (procLower.Contains(g, StringComparison.Ordinal))
                return true;
        }
        return false;
    }

    private static float Clamp01(double v) => (float)Math.Clamp(v, 0.0, 1.0);
}
