using System;
using System.Collections.Generic;
using SSDGuard.Models;

namespace SSDGuard.Services;

/// <summary>
/// Online Welford running-baseline tracker that learns each process's normal daily/hourly
/// write habits on THIS specific machine and outputs a [0..1] habit anomaly score.
/// </summary>
public static class PersonalHabitBaseline
{
    public static void RecordDayRollover(HistoryStore history)
    {
        history.ProcessBaselines ??= new(StringComparer.OrdinalIgnoreCase);

        foreach (var kv in history.TodayProcesses)
        {
            double dailyMB = kv.Value.TotalBytes / (1024.0 * 1024.0);
            if (dailyMB < 1.0) continue;

            if (!history.ProcessBaselines.TryGetValue(kv.Key, out var stat))
            {
                stat = new ProcessBaselineStat();
                history.ProcessBaselines[kv.Key] = stat;
            }

            stat.SampleDays++;
            double delta = dailyMB - stat.MeanDailyMB;
            stat.MeanDailyMB += delta / stat.SampleDays;
            double delta2 = dailyMB - stat.MeanDailyMB;
            stat.M2DailyMB += delta * delta2;
        }
    }

    public static void ObserveHourlyPeak(HistoryStore history, string processKey, double last1HourMB)
    {
        if (last1HourMB < 20.0) return;
        history.ProcessBaselines ??= new(StringComparer.OrdinalIgnoreCase);

        if (!history.ProcessBaselines.TryGetValue(processKey, out var stat))
        {
            stat = new ProcessBaselineStat { PeakHourlyMB = last1HourMB };
            history.ProcessBaselines[processKey] = stat;
            return;
        }

        // Exponentially decayed peak so one old spike doesn't permanently distort the baseline
        if (last1HourMB > stat.PeakHourlyMB)
            stat.PeakHourlyMB = stat.PeakHourlyMB * 0.7 + last1HourMB * 0.3;
    }

    /// <summary>
    /// Computes normalized [0..1] deviation from this process's learned normal habit.
    /// Higher score = far more aggressive writing than this PC normally sees from this process.
    /// </summary>
    public static float ComputeAnomalyScore(
        HistoryStore? history,
        string processKey,
        double last1MinMB,
        double last1HourMB,
        double todayMB)
    {
        if (history?.ProcessBaselines == null || !history.ProcessBaselines.TryGetValue(processKey, out var stat) || stat.SampleDays < 2)
        {
            // Cold start heuristic: mild score scaling with raw volume
            double cold = Math.Log10(1.0 + last1MinMB * 2.0 + last1HourMB * 0.25) / 3.5;
            return (float)Math.Clamp(cold, 0.0, 0.85);
        }

        double variance = stat.SampleDays > 1 ? stat.M2DailyMB / (stat.SampleDays - 1) : 0;
        double stdDev = Math.Max(Math.Sqrt(variance), Math.Max(150.0, stat.MeanDailyMB * 0.35));
        double zDaily = Math.Max(0.0, (todayMB - stat.MeanDailyMB) / stdDev);

        double hourlyRatio = stat.PeakHourlyMB > 50.0 ? last1HourMB / stat.PeakHourlyMB : last1HourMB / 300.0;
        double combined = Math.Max(zDaily / 4.5, Math.Max(0.0, (hourlyRatio - 0.8) / 2.2));
        return (float)Math.Clamp(combined, 0.0, 1.0);
    }
}
