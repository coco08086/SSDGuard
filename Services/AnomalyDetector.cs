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

        // Skip alerts if whitelisted or snoozed (still keep metrics updated)
        if (IsWhitelisted(tracker.ProcessName, config) || IsSnoozed(tracker.ProcessName))
        {
            tracker.CurrentStatus = AlertSeverity.Info;
            tracker.CurrentStatusText = IsWhitelisted(tracker.ProcessName, config)
                ? LocalizationService.T("StateWhitelisted")
                : LocalizationService.T("StateSnoozed");
            return null;
        }

        // History and rolling totals can stay above threshold long after the writer stops.
        if (tracker.WriteBytesPerSec <= 0 && tracker.Last1MinBytes == 0)
        {
            tracker.CurrentStatus = AlertSeverity.Info;
            tracker.CurrentStatusText = LocalizationService.T("StateNormal");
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
                if (aiVerdict != null &&
                    aiVerdict.PredictedClass == AiBehaviorClass.SuspiciousMalicious &&
                    aiVerdict.Confidence >= 0.85f &&
                    string.Equals(aiVerdict.SignatureTrust, "Unsigned", StringComparison.OrdinalIgnoreCase) &&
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
                    else if (config.EnableSmartFilter && aiVerdict is { PredictedClass: AiBehaviorClass.GameRequired, Confidence: >= 0.80f })
                    {
                        tracker.CurrentStatus = AlertSeverity.Info;
                        tracker.CurrentStatusText = LocalizationService.T("AiBadgeGame");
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

        bool aiMalicious = aiVerdict != null &&
                           aiVerdict.PredictedClass == AiBehaviorClass.SuspiciousMalicious &&
                           aiVerdict.Confidence >= 0.75f &&
                           !string.Equals(aiVerdict.SignatureTrust, "Microsoft", StringComparison.OrdinalIgnoreCase);

        if (aiMalicious)
        {
            severity = AlertSeverity.Critical;
        }
        else if (config.EnableSmartFilter && assessment.ShouldSuppressAlert)
        {
            tracker.CurrentStatus = AlertSeverity.Info;
            tracker.CurrentStatusText = assessment.SuppressionBadge;
            return null;
        }
        else if (config.EnableSmartFilter && !assessment.IsHighRiskAnomaly && aiVerdict != null)
        {
            if (aiVerdict.PredictedClass == AiBehaviorClass.GameRequired && aiVerdict.Confidence >= 0.80f)
            {
                tracker.CurrentStatus = AlertSeverity.Info;
                tracker.CurrentStatusText = LocalizationService.T("AiBadgeGame");
                return null;
            }
            if (aiVerdict.PredictedClass == AiBehaviorClass.NormalInstall && aiVerdict.Confidence >= 0.85f &&
                aiVerdict.SignatureTrust is "Microsoft" or "TrustedVendor" or "OtherSigned")
            {
                tracker.CurrentStatus = AlertSeverity.Info;
                tracker.CurrentStatusText = LocalizationService.T("AiBadgeInstall");
                return null;
            }
        }

        // Escalate to Critical if high-risk intent (CrashDump / ReplayBuffer / LogFlood)
        if (assessment.IsHighRiskAnomaly && severity == AlertSeverity.Warning &&
            (assessment.DominantIntent == WriteIntentKind.CrashDump || assessment.DominantIntent == WriteIntentKind.ReplayBuffer))
        {
            severity = AlertSeverity.Critical;
        }

        if (!aiMalicious && config.EnableSmartFilter && config.RecordRoutineWarningsOnly &&
            severity == AlertSeverity.Warning && !assessment.IsHighRiskAnomaly &&
            triggeredType != AnomalyType.BurstSpeed)
        {
            severity = AlertSeverity.Info;
        }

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
        bool promoted = tracker.LastAlertSeverity == AlertSeverity.Info && severity != AlertSeverity.Info;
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
        if (aiVerdict != null && (aiMalicious || aiVerdict.PredictedClass == AiBehaviorClass.AbnormalWear))
        {
            string aiTag = LocalizationService.T($"AiClass_{aiVerdict.PredictedClass}");
            enrichedReason = $"[AI: {aiTag} {aiVerdict.Confidence:0%}] {enrichedReason}";
        }

        return new AnomalyAlert
        {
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
}
