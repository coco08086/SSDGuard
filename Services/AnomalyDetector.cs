using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using SSDGuard.Models;
using SSDGuard.Utils;

namespace SSDGuard.Services;

/// <summary>
/// Evaluates per-process write telemetry for both Burst spikes and Stealth slow-cook writes.
/// Enforces cooldowns, escalation, whitelist, and temporary snoozes.
/// </summary>
public class AnomalyDetector
{
    private readonly ConcurrentDictionary<string, DateTime> _snoozedUntil = new(StringComparer.OrdinalIgnoreCase);

    public void SnoozeProcess(string processName, TimeSpan duration)
    {
        _snoozedUntil[processName] = DateTime.Now.Add(duration);
    }

    public bool IsSnoozed(string processName)
    {
        if (_snoozedUntil.TryGetValue(processName, out var until))
        {
            if (DateTime.Now < until) return true;
            _snoozedUntil.TryRemove(processName, out _);
        }
        return false;
    }

    public bool IsWhitelisted(string processName, AppConfig config)
    {
        if (string.Equals(processName, "SSDGuard", StringComparison.OrdinalIgnoreCase))
            return true;

        return config.Whitelist.Any(w =>
            string.Equals(w.Trim(), processName, StringComparison.OrdinalIgnoreCase));
    }

    public AnomalyAlert? Evaluate(
        ProcessWriteTracker tracker,
        AppConfig config,
        int sampleIntervalSeconds,
        LocalAiInferenceService? aiService = null,
        HistoryStore? history = null)
    {
        double speedMBps = tracker.WriteBytesPerSec / (1024.0 * 1024.0);
        double last1MinMB = tracker.Last1MinBytes / (1024.0 * 1024.0);
        double last1HourMB = tracker.Last1HourBytes / (1024.0 * 1024.0);
        double todayGB = tracker.TodayTotalBytes / (1024.0 * 1024.0 * 1024.0);
        double dailyLimit = config.StealthDailyGB * 1024 * 1024 * 1024;

        // Track consecutive burst duration
        if (speedMBps >= config.BurstSpeedMBps)
        {
            tracker.ConsecutiveBurstSeconds += sampleIntervalSeconds;
        }
        else
        {
            tracker.ConsecutiveBurstSeconds = 0;
        }

        // Track sustained background trickle (checked every 60s)
        var now = DateTime.Now;
        if ((now - tracker.LastTrickleCheck).TotalSeconds >= 60)
        {
            tracker.LastTrickleCheck = now;
            if (last1MinMB >= config.SustainedTrickleMBPerMin)
            {
                tracker.ConsecutiveTrickleMinutes++;
            }
            else
            {
                tracker.ConsecutiveTrickleMinutes = 0;
                tracker.TrickleReported = false;
            }
        }

        if (IsWhitelisted(tracker.ProcessName, config))
        {
            tracker.CurrentStatus = AlertSeverity.Info;
            tracker.CurrentStatusText = LocalizationService.T("StateWhitelisted");
            return null;
        }

        // History and rolling totals can stay above threshold long after the writer stops.
        if (tracker.WriteBytesPerSec <= 0 && tracker.Last1MinBytes == 0)
        {
            tracker.CurrentStatus = AlertSeverity.Info;
            tracker.CurrentStatusText = LocalizationService.T("StateNormal");
            return null;
        }

        var habit = history == null ? null : BehaviorPolicy.Track(history, tracker);
        bool observing = habit?.ObserveUntilUtc > DateTime.UtcNow;
        double ratio = BehaviorPolicy.Ratio(habit, last1HourMB, todayGB * 1024);
        bool unusual = ratio >= 4 && (last1HourMB >= 100 || todayGB * 1024 >= 200);
        bool extreme = last1MinMB >= 4096 || last1HourMB >= 32768 || todayGB >= 128;
        if (habit != null && (unusual || extreme)) habit.FreezeToday = true;
        if (!extreme && IsSnoozed(tracker.ProcessName))
        {
            if (habit != null) habit.FreezeToday = true;
            tracker.CurrentStatus = AlertSeverity.Info;
            tracker.CurrentStatusText = LocalizationService.T("StateSnoozed");
            return null;
        }

        // Determine if any anomaly condition is met
        AnomalyType? triggeredType = null;
        AlertSeverity severity = AlertSeverity.Info;
        string triggerReason = string.Empty;

        if (tracker.ConsecutiveBurstSeconds >= config.BurstDurationSeconds)
        {
            triggeredType = AnomalyType.BurstSpeed;
            severity = speedMBps >= config.BurstSpeedMBps * 3 ? AlertSeverity.Critical : AlertSeverity.Warning;
            triggerReason = LocalizationService.T("ReasonBurstSpeed", tracker.ConsecutiveBurstSeconds, speedMBps, config.BurstSpeedMBps);
        }
        else if (last1MinMB >= config.BurstPerMinuteMB)
        {
            triggeredType = AnomalyType.BurstVolumePerMinute;
            severity = last1MinMB >= config.BurstPerMinuteMB * 2.5 ? AlertSeverity.Critical : AlertSeverity.Warning;
            triggerReason = LocalizationService.T("ReasonBurstMin", last1MinMB, config.BurstPerMinuteMB);
        }
        else if (tracker.TodayTotalBytes >= dailyLimit &&
                 (tracker.RestoredDailyBytes < dailyLimit || tracker.TodayTotalBytes - tracker.RestoredDailyBytes >= dailyLimit))
        {
            triggeredType = AnomalyType.StealthDaily;
            severity = todayGB >= config.StealthDailyGB * 2.5 ? AlertSeverity.Critical : AlertSeverity.Warning;
            triggerReason = LocalizationService.T("ReasonStealthDay", todayGB, config.StealthDailyGB);
        }
        else if (last1HourMB >= config.StealthHourlyMB)
        {
            triggeredType = AnomalyType.StealthHourly;
            severity = last1HourMB >= config.StealthHourlyMB * 2.5 ? AlertSeverity.Critical : AlertSeverity.Warning;
            triggerReason = LocalizationService.T("ReasonStealthHour", last1HourMB, config.StealthHourlyMB);
        }
        else if (tracker.ConsecutiveTrickleMinutes >= config.SustainedTrickleMinutes)
        {
            triggeredType = AnomalyType.StealthSustainedTrickle;
            severity = AlertSeverity.Warning;
            triggerReason = LocalizationService.T("ReasonStealthTrickle", tracker.ConsecutiveTrickleMinutes, config.SustainedTrickleMBPerMin);
        }

        if (extreme || (config.EnableSmartFilter && unusual))
        {
            triggeredType ??= last1HourMB >= 100 ? AnomalyType.StealthHourly : AnomalyType.StealthDaily;
            severity = AlertSeverity.Critical;
            triggerReason = (extreme ? BehaviorPolicy.Text("超過極端寫入上限", "Extreme write limit reached")
                : BehaviorPolicy.Text($"寫入量達個人基準 {ratio:0.0} 倍", $"Writes at {ratio:0.0}× baseline")) + " " + triggerReason;
        }

        bool aiReady = config.EnableLocalAi && aiService is { IsEnabled: true, IsLoaded: true };
        AiAssessment? aiVerdict = null;

        if (triggeredType == null)
        {
            bool softElevated = speedMBps >= config.BurstSpeedMBps * 0.5 || last1MinMB >= config.BurstPerMinuteMB * 0.5;
            bool shouldProbeAi = aiReady && (softElevated ||
                (tracker.WriteBytesPerSec > 0 && !tracker.WrittenFiles.IsEmpty && (now - tracker.LastAiEvalTime).TotalSeconds >= 3));

            List<FileWriteStat>? softTop = null;
            if (shouldProbeAi)
            {
                softTop = BuildAssessmentFiles(tracker);
                aiVerdict = aiService!.Evaluate(
                    tracker.ProcessName, tracker.ExecutablePath, softTop,
                    speedMBps, tracker.WriteOpsPerSec, last1MinMB, last1HourMB, todayGB,
                    tracker.ConsecutiveTrickleMinutes, history);
                tracker.LastAiAssessment = aiVerdict;
                tracker.LastAiEvalTime = now;

                // Proactive ransomware / unsigned mass document-overwrite catch even below normal burst thresholds
                if (aiVerdict is { CanEscalate: true } &&
                    last1MinMB >= 5.0)
                {
                    triggeredType = AnomalyType.BurstVolumePerMinute;
                    severity = AlertSeverity.Critical;
                    triggerReason = LocalizationService.T("ReasonAiMalicious", aiVerdict.Confidence * 100.0, last1MinMB);
                }
            }

            if (triggeredType == null)
            {
                // Soft elevated indicator without firing an alert
                if (softElevated)
                {
                    softTop ??= BuildAssessmentFiles(tracker);
                    var softIntent = WriteIntentClassifier.AssessProcess(
                        tracker.ProcessName, tracker.ExecutablePath, softTop,
                        speedMBps, last1MinMB, last1HourMB, todayGB, tracker.ConsecutiveTrickleMinutes);

                    if (config.EnableSmartFilter && softIntent.ShouldSuppressAlert)
                    {
                        tracker.CurrentStatus = AlertSeverity.Info;
                        tracker.CurrentStatusText = softIntent.SuppressionBadge;
                    }
                    else
                    {
                        tracker.CurrentStatus = AlertSeverity.Warning;
                        tracker.CurrentStatusText = LocalizationService.T("StateElevated");
                    }
                }
                else
                {
                    tracker.CurrentStatus = AlertSeverity.Info;
                    tracker.CurrentStatusText = LocalizationService.T("StateNormal");
                }
                return null;
            }
        }

        // SMART INTENT EVALUATION: inspect WHERE and WHY it is writing before alerting!
        var assessmentTopFiles = BuildAssessmentFiles(tracker);
        var topFiles = assessmentTopFiles.Take(8).ToList();
        var assessment = WriteIntentClassifier.AssessProcess(
            tracker.ProcessName, tracker.ExecutablePath, assessmentTopFiles,
            speedMBps, last1MinMB, last1HourMB, todayGB, tracker.ConsecutiveTrickleMinutes,
            triggeredType == AnomalyType.BurstSpeed);

        if (aiReady && aiVerdict == null)
        {
            aiVerdict = aiService!.Evaluate(
                tracker.ProcessName, tracker.ExecutablePath, assessmentTopFiles,
                speedMBps, tracker.WriteOpsPerSec, last1MinMB, last1HourMB, todayGB,
                tracker.ConsecutiveTrickleMinutes, history);
            tracker.LastAiAssessment = aiVerdict;
            tracker.LastAiEvalTime = now;
        }

        bool aiMalicious = aiVerdict is { CanEscalate: true };

        var primary = assessmentTopFiles.Where(f => f.RecentBytes > 0).OrderByDescending(f => f.RecentBytes).FirstOrDefault();
        var representative = assessmentTopFiles.FirstOrDefault(f => f.RecentBytes > 0 &&
            f.IntentKind == assessment.DominantIntent && !f.FilePath.EndsWith(".tmp", StringComparison.OrdinalIgnoreCase)) ?? primary;
        string key = BehaviorPolicy.Key(assessment.DominantIntent, triggeredType.Value, representative);
        string? feedback = tracker.ImageKnown && key.Length > 0 ? habit?.Feedback.GetValueOrDefault(key) : null;
        bool loop = primary?.IntentKind is WriteIntentKind.LogOrTelemetry or WriteIntentKind.CrashDump
            or WriteIntentKind.DatabaseOrState or WriteIntentKind.AiWorkspaceOrPlugin &&
            BehaviorPolicy.Loop(tracker, primary);
        bool flagged = feedback == "abnormal";
        bool protect = aiMalicious || extreme || (config.EnableSmartFilter && (unusual || flagged || loop));
        bool risky = assessment.IsHighRiskAnomaly || assessmentTopFiles.Any(f => f.RecentBytes > 0 &&
            f.IntentKind is WriteIntentKind.CrashDump or WriteIntentKind.LogOrTelemetry or WriteIntentKind.MemorySwap or WriteIntentKind.ReplayBuffer);
        bool reviewing = observing && config.EnableSmartFilter;
        if (habit != null && (protect || risky || reviewing || feedback == "install")) habit.FreezeToday = true;
        if (protect)
        {
            severity = AlertSeverity.Critical;
        }
        else if (!reviewing && config.EnableSmartFilter && assessment.ShouldSuppressAlert && !(habit?.SmartTrust == true && risky))
        {
            tracker.CurrentStatus = AlertSeverity.Info;
            tracker.CurrentStatusText = assessment.SuppressionBadge;
            return null;
        }

        // A model classification alone must never discard a rule-based alert.
        // Escalate to Critical if high-risk intent (CrashDump / ReplayBuffer / LogFlood)
        if (assessment.IsHighRiskAnomaly && severity == AlertSeverity.Warning &&
            (assessment.DominantIntent == WriteIntentKind.CrashDump || assessment.DominantIntent == WriteIntentKind.ReplayBuffer))
        {
            severity = AlertSeverity.Critical;
        }

        bool routineVolume = !protect && !reviewing && !risky && config.EnableSmartFilter && config.RecordRoutineWarningsOnly &&
            !assessment.IsHighRiskAnomaly && last1HourMB < 2048 && todayGB < 8 &&
            IsRoutineVolume(tracker.ProcessName, triggeredType, last1MinMB, assessmentTopFiles);

        bool trusted = !protect && !reviewing && !risky && config.EnableSmartFilter &&
            tracker.ImageKnown && key.Length > 0 && triggeredType != AnomalyType.BurstSpeed &&
            last1MinMB < 512 && last1HourMB < 2048 && todayGB < 8 &&
            (feedback == "normal" || (feedback == "install" && assessment.DominantIntent is
                WriteIntentKind.InstallerOrUpdate or WriteIntentKind.AiWorkspaceOrPlugin) ||
             (habit?.SmartTrust == true && habit.SampleDays >= 7 && ratio <= 2 &&
                assessment.DominantIntent is WriteIntentKind.InstallerOrUpdate or WriteIntentKind.AppCacheOrTemp
                    or WriteIntentKind.ShaderCache or WriteIntentKind.UserDownloadOrMedia));

        if (routineVolume || trusted)
            severity = AlertSeverity.Info;
        else if (!protect && !reviewing && !risky && config.EnableSmartFilter && config.RecordRoutineWarningsOnly &&
            severity == AlertSeverity.Warning && !assessment.IsHighRiskAnomaly &&
            triggeredType != AnomalyType.BurstSpeed)
        {
            severity = AlertSeverity.Info;
        }

        if (habit != null && severity != AlertSeverity.Info)
            habit.FreezeToday = true;
        tracker.CurrentStatus = severity;
        tracker.CurrentStatusText = aiMalicious
            ? LocalizationService.T("AiBadgeMalicious")
            : LocalizationService.T(severity switch
            {
                AlertSeverity.Info => "StateRecorded",
                AlertSeverity.Critical => "StateCritical",
                _ => "StateAnomaly"
            });

        // Only fresh writes can generate an event. A silent record must never delay a real warning.
        if (tracker.WriteBytesPerSec <= 0) return null;
        bool promoted = (tracker.LastAlertSeverity == AlertSeverity.Info && severity != AlertSeverity.Info) ||
            (protect && tracker.LastAlertSeverity == AlertSeverity.Warning);
        if (!promoted && triggeredType == AnomalyType.StealthSustainedTrickle && tracker.TrickleReported)
            return null;

        if (!promoted && tracker.LastAlertTime.HasValue)
        {
            double minsSinceLast = (now - tracker.LastAlertTime.Value).TotalMinutes;
            long growth = tracker.TodayTotalBytes - tracker.BytesAtLastAlert;
            if (growth <= 0) return null;
            bool doubledSinceLast = growth >= Math.Max(tracker.BytesAtLastAlert, 200L * 1024 * 1024);
            if (minsSinceLast < config.AlertCooldownMinutes && !doubledSinceLast)
                return null;

            // Cooldown expiry alone cannot re-arm an already exceeded cumulative threshold.
            double repeatMB = triggeredType switch
            {
                AnomalyType.StealthDaily => config.StealthDailyGB * 1024,
                AnomalyType.StealthHourly => config.StealthHourlyMB,
                _ => 0
            };
            if (tracker.BytesAtLastAlert >= repeatMB * 1024 * 1024 && growth < repeatMB * 1024 * 1024)
                return null;
        }

        tracker.LastAlertTime = now;
        tracker.BytesAtLastAlert = tracker.TodayTotalBytes;
        tracker.LastAlertSeverity = severity;
        if (triggeredType == AnomalyType.StealthSustainedTrickle) tracker.TrickleReported = true;
        if (severity != AlertSeverity.Info) tracker.AnomalyCountToday++;

        var diagnosis = DiagnosisEngine.Analyze(tracker.ProcessName, tracker.ExecutablePath, topFiles, aiVerdict);
        string enrichedReason = assessment.DominantIntent != WriteIntentKind.Unknown
            ? $"[{assessment.DominantLabel}] {triggerReason}"
            : triggerReason;
        string context = extreme ? "" :
            loop ? BehaviorPolicy.Text("同一檔案反覆寫入", "Repeated writes to one file") :
            flagged ? BehaviorPolicy.Text("曾標記為異常", "Previously flagged") :
            reviewing ? BehaviorPolicy.Text("程式變更後觀察中", "Monitoring changed executable") :
            trusted ? BehaviorPolicy.Text("符合信任條件", "Matches trusted behavior") :
            routineVolume ? BehaviorPolicy.Text("符合快取或安裝特徵", "Cache or extension installation") : "";
        if (habit != null && habit.SampleDays >= 7 && ratio >= 4 && config.EnableSmartFilter)
            enrichedReason += BehaviorPolicy.Text($"（日均 {habit.MeanDailyMB:N0} MB，小時基準 {habit.PeakHourlyMB:N0} MB）",
                $" (daily mean {habit.MeanDailyMB:N0} MB, hourly baseline {habit.PeakHourlyMB:N0} MB)");
        if (context.Length > 0) enrichedReason = $"[{context}] {enrichedReason}";
        if (aiMalicious && aiVerdict != null)
        {
            string aiTag = LocalizationService.T($"AiClass_{aiVerdict.PredictedClass}");
            enrichedReason = $"[AI: {aiTag}] {enrichedReason}";
        }

        return new AnomalyAlert
        {
            BehaviorKey = key,
            ImageStamp = tracker.ImageKnown ? habit?.ImageStamp ?? 0 : 0,
            Timestamp = now,
            ProcessName = tracker.ProcessName,
            Pid = tracker.LatestPid,
            ExecutablePath = tracker.ExecutablePath,
            AnomalyType = triggeredType.Value,
            Severity = severity,
            TriggerReason = enrichedReason,
            CurrentSpeedMBps = Math.Round(speedMBps, 2),
            Last1MinMB = Math.Round(last1MinMB, 2),
            Last1HourMB = Math.Round(last1HourMB, 2),
            TodayTotalMB = Math.Round(tracker.TodayTotalBytes / (1024.0 * 1024.0), 2),
            TopFiles = topFiles,
            Diagnosis = diagnosis,
            AiVerdict = aiVerdict
        };
    }

    private static List<FileWriteStat> BuildAssessmentFiles(ProcessWriteTracker tracker)
    {
        var byRecent = tracker.GetTopFiles(10, preferRecent: true);
        var byTotal = tracker.GetTopFiles(10, preferRecent: false);
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var merged = new List<FileWriteStat>(byRecent.Count + byTotal.Count);
        foreach (var f in byRecent)
        {
            if (seen.Add(f.FilePath)) merged.Add(f);
        }
        foreach (var f in byTotal)
        {
            if (seen.Add(f.FilePath)) merged.Add(f);
        }
        return merged;
    }

    private static bool IsRoutineVolume(string name, AnomalyType? type, double minuteMB, IEnumerable<FileWriteStat> files)
    {
        bool chrome = name.Equals("chrome", StringComparison.OrdinalIgnoreCase) &&
            type == AnomalyType.StealthHourly && minuteMB < 150;
        bool code = name.Equals("Code", StringComparison.OrdinalIgnoreCase) &&
            type == AnomalyType.BurstVolumePerMinute && minuteMB < 512;
        if (!chrome && !code) return false;

        long total = 0, matched = 0;
        int count = 0;
        foreach (var file in files)
        {
            if (file.RecentBytes <= 0) continue;
            if (file.IntentKind is WriteIntentKind.CrashDump or WriteIntentKind.LogOrTelemetry
                or WriteIntentKind.ReplayBuffer or WriteIntentKind.MemorySwap) return false;
            total += file.RecentBytes;
            string path = file.FilePath.ToLowerInvariant();
            if (chrome)
            {
                if (!path.Contains(@"\appdata\local\google\chrome\user data\") ||
                    !path.Contains(@"\cache\cache_data\"))
                {
                    if (path.Contains(@"\appdata\local\temp\") && path.EndsWith(".tmp")) continue;
                    return false;
                }
            }
            else
            {
                const string marker = @"\.vscode\extensions\.";
                int index = path.IndexOf(marker, StringComparison.Ordinal);
                if (index < 0) continue;
                string staging = path[(index + marker.Length)..].Split('\\')[0];
                if (!Guid.TryParseExact(staging, "D", out _) ||
                    !(path.EndsWith(".exe") || path.EndsWith(".dll") || path.EndsWith(".js"))) continue;
            }
            matched += file.RecentBytes;
            count++;
        }
        // Chrome may write a large temporary file alongside multiple cache entries.
        return count >= 2 && matched >= 1024 * 1024 && matched >= total * (chrome ? 0.25 : 0.75);
    }
}
