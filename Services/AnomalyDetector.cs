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

    public AnomalyAlert? Evaluate(ProcessWriteTracker tracker, AppConfig config, int sampleIntervalSeconds)
    {
        double speedMBps = tracker.WriteBytesPerSec / (1024.0 * 1024.0);
        double last1MinMB = tracker.Last1MinBytes / (1024.0 * 1024.0);
        double last1HourMB = tracker.Last1HourBytes / (1024.0 * 1024.0);
        double todayGB = tracker.TodayTotalBytes / (1024.0 * 1024.0 * 1024.0);

        // Track consecutive burst duration
        if (speedMBps >= config.BurstSpeedMBps)
        {
            tracker.ConsecutiveBurstSeconds += sampleIntervalSeconds;
        }
        else
        {
            tracker.ConsecutiveBurstSeconds = Math.Max(0, tracker.ConsecutiveBurstSeconds - sampleIntervalSeconds);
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
        else if (todayGB >= config.StealthDailyGB)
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

        if (triggeredType == null)
        {
            // Soft elevated indicator without firing an alert
            if (speedMBps >= config.BurstSpeedMBps * 0.5 || last1MinMB >= config.BurstPerMinuteMB * 0.5)
            {
                var softTop = tracker.GetTopFiles(6);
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

        // SMART INTENT EVALUATION: inspect WHERE and WHY it is writing before alerting!
        var topFiles = tracker.GetTopFiles(8);
        var assessment = WriteIntentClassifier.AssessProcess(
            tracker.ProcessName, tracker.ExecutablePath, topFiles,
            speedMBps, last1MinMB, last1HourMB, todayGB, tracker.ConsecutiveTrickleMinutes);

        if (config.EnableSmartFilter && assessment.ShouldSuppressAlert)
        {
            tracker.CurrentStatus = AlertSeverity.Info;
            tracker.CurrentStatusText = assessment.SuppressionBadge;
            return null;
        }

        // Escalate to Critical if high-risk intent (CrashDump / ReplayBuffer / LogFlood)
        if (assessment.IsHighRiskAnomaly && severity == AlertSeverity.Warning &&
            (assessment.DominantIntent == WriteIntentKind.CrashDump || assessment.DominantIntent == WriteIntentKind.ReplayBuffer))
        {
            severity = AlertSeverity.Critical;
        }

        tracker.CurrentStatus = severity;
        tracker.CurrentStatusText = severity == AlertSeverity.Critical
            ? LocalizationService.T("StateCritical")
            : LocalizationService.T("StateAnomaly");

        // Cooldown check (re-trigger early only if written bytes doubled since last alert!)
        if (tracker.LastAlertTime.HasValue)
        {
            double minsSinceLast = (now - tracker.LastAlertTime.Value).TotalMinutes;
            bool doubledSinceLast = tracker.TodayTotalBytes >= Math.Max(tracker.BytesAtLastAlert * 2, tracker.BytesAtLastAlert + 200L * 1024 * 1024);
            if (minsSinceLast < config.AlertCooldownMinutes && !doubledSinceLast)
            {
                return null;
            }
        }

        tracker.LastAlertTime = now;
        tracker.BytesAtLastAlert = tracker.TodayTotalBytes;
        tracker.AnomalyCountToday++;

        var diagnosis = DiagnosisEngine.Analyze(tracker.ProcessName, tracker.ExecutablePath, topFiles);
        string enrichedReason = assessment.DominantIntent != WriteIntentKind.Unknown
            ? $"[{assessment.DominantLabel}] {triggerReason}"
            : triggerReason;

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
            Diagnosis = diagnosis
        };
    }
}
