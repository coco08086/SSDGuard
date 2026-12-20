using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;

namespace SSDGuard.Models;

public readonly struct TimedWriteSample
{
    public DateTime Timestamp { get; }
    public long DeltaBytes { get; }
    public long DeltaOps { get; }

    public TimedWriteSample(DateTime timestamp, long deltaBytes, long deltaOps)
    {
        Timestamp = timestamp;
        DeltaBytes = deltaBytes;
        DeltaOps = deltaOps;
    }
}

public class ProcessWriteTracker
{
    internal DateTime NextImageCheckUtc;
    internal bool ImageKnown;
    public string ProcessKey { get; } // Normalized process name (e.g. "nordvpn-service")
    public string ProcessName { get; set; }
    public int LatestPid { get; set; }
    public HashSet<int> ActivePids { get; } = new();
    public string ExecutablePath { get; set; } = string.Empty;
    public bool IsRunning { get; set; } = true;
    public bool IsSuspended { get; set; }
    public bool IsAccessDenied { get; set; }
    public DateTime FirstSeen { get; set; } = DateTime.Now;
    public DateTime LastSeen { get; set; } = DateTime.Now;

    // Live metrics
    public double WriteBytesPerSec { get; set; }
    public double WriteOpsPerSec { get; set; }
    public long Last1MinBytes { get; set; }
    public long Last1HourBytes { get; set; }
    public long InferredBytes { get; set; }
    public long TodayTotalBytes { get; set; }
    public long RestoredDailyBytes { get; set; }
    public long SessionTotalBytes { get; set; }
    public int AnomalyCountToday { get; set; }

    // Continuous burst / trickle counters
    public int ConsecutiveBurstSeconds { get; set; }
    public int ConsecutiveTrickleMinutes { get; set; }
    public DateTime LastTrickleCheck { get; set; } = DateTime.Now;

    // Alert state
    public DateTime? LastAlertTime { get; set; }
    public long BytesAtLastAlert { get; set; }
    public AlertSeverity? LastAlertSeverity { get; set; }
    public bool TrickleReported { get; set; }
    public AlertSeverity CurrentStatus { get; set; } = AlertSeverity.Info;
    public string CurrentStatusText { get; set; } = "正常";

    // Latest local AI classification verdict (in-memory only)
    public AiAssessment? LastAiAssessment { get; set; }
    public DateTime LastAiEvalTime { get; set; } = DateTime.MinValue;

    // Sliding window samples (kept up to 1 hour)
    public Queue<TimedWriteSample> Samples { get; } = new();

    // Exact file paths written (populated in Admin ETW mode)
    public ConcurrentDictionary<string, FileWriteStat> WrittenFiles { get; } = new(StringComparer.OrdinalIgnoreCase);
    // Sliding 5-minute recent bytes per file path so fresh anomalies aren't masked by older normal writes
    public ConcurrentDictionary<string, Queue<(DateTime Time, long Bytes)>> RecentFileSamples { get; } = new(StringComparer.OrdinalIgnoreCase);

    public ProcessWriteTracker(string processName, int pid)
    {
        ProcessName = processName;
        ProcessKey = processName.ToLowerInvariant();
        LatestPid = pid;
        if (pid >= 0) ActivePids.Add(pid);
    }

    public void RecordFileWrite(string filePath, long deltaBytes, long deltaOps, DateTime now)
    {
        var q = RecentFileSamples.GetOrAdd(filePath, _ => new Queue<(DateTime, long)>());
        long recentSum = 0;
        DateTime cutoff = now.AddMinutes(-5);
        lock (q)
        {
            q.Enqueue((now, deltaBytes));
            while (q.Count > 0 && q.Peek().Time < cutoff)
                q.Dequeue();
            foreach (var item in q)
                recentSum += item.Bytes;
        }

        WrittenFiles.AddOrUpdate(
            filePath,
            _ => new FileWriteStat
            {
                FilePath = filePath,
                TotalBytes = deltaBytes,
                RecentBytes = recentSum,
                WriteCount = deltaOps,
                LastWriteTime = now
            },
            (_, existing) =>
            {
                existing.TotalBytes += deltaBytes;
                existing.RecentBytes = recentSum;
                existing.WriteCount += deltaOps;
                existing.LastWriteTime = now;
                return existing;
            });
    }

    public List<FileWriteStat> GetTopFiles(int maxCount = 8, bool preferRecent = true)
    {
        DateTime cutoff = DateTime.Now.AddMinutes(-5);
        var items = new List<FileWriteStat>();

        foreach (var f in WrittenFiles.Values)
        {
            long recent = 0;
            if (RecentFileSamples.TryGetValue(f.FilePath, out var q))
            {
                lock (q)
                {
                    while (q.Count > 0 && q.Peek().Time < cutoff)
                        q.Dequeue();
                    foreach (var s in q) recent += s.Bytes;
                }
            }
            else if (f.RecentBytes > 0 && f.LastWriteTime >= cutoff)
            {
                recent = f.RecentBytes;
            }

            items.Add(new FileWriteStat
            {
                FilePath = f.FilePath,
                TotalBytes = f.TotalBytes,
                RecentBytes = recent,
                WriteCount = f.WriteCount,
                LastWriteTime = f.LastWriteTime
            });
        }

        return (preferRecent
                ? items.OrderByDescending(f => f.RecentBytes).ThenByDescending(f => f.TotalBytes)
                : items.OrderByDescending(f => f.TotalBytes))
            .Take(maxCount)
            .ToList();
    }
}

public class ProcessSnapshotView
{
    public long SampleStarted { get; init; }
    public string ProcessKey { get; init; } = string.Empty;
    public string ProcessName { get; init; } = string.Empty;
    public int Pid { get; init; }
    public string ExecutablePath { get; init; } = string.Empty;
    public bool IsRunning { get; init; }
    public bool IsSuspended { get; init; }
    public bool IsWhitelisted { get; init; }
    public bool IsSnoozed { get; init; }
    public double WriteBytesPerSec { get; init; }
    public double WriteOpsPerSec { get; init; }
    public long Last1MinBytes { get; init; }
    public long Last1HourBytes { get; init; }
    public long InferredBytes { get; init; }
    public long TodayTotalBytes { get; init; }
    public int AnomalyCountToday { get; init; }
    public AlertSeverity Status { get; init; }
    public string StatusText { get; init; } = "正常";
    public string TopFilePath { get; init; } = string.Empty;
    public List<FileWriteStat> TopFiles { get; init; } = new();
    public AiAssessment? AiVerdict { get; init; }

    public string SpeedDisplay => Utils.FormatHelper.FormatSpeed(WriteBytesPerSec);
    public string Last1MinDisplay => Utils.FormatHelper.FormatBytes(Last1MinBytes);
    public string Last1HourDisplay => Utils.FormatHelper.FormatBytes(Last1HourBytes);
    public string TodayTotalDisplay => Utils.FormatHelper.FormatBytes(TodayTotalBytes);
    public string TopFileShort => string.IsNullOrEmpty(TopFilePath)
        ? Services.LocalizationService.T("NeedAdminPath")
        : Utils.FormatHelper.ShortenPath(TopFilePath, 46);
    public string StateBadge => IsSuspended ? Services.LocalizationService.T("StateSuspended")
        : IsWhitelisted ? Services.LocalizationService.T("StateWhitelisted")
        : IsSnoozed ? Services.LocalizationService.T("StateSnoozed")
        : !IsRunning ? Services.LocalizationService.T("StateExited")
        : StatusText;
}
