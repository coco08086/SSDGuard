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

    // Sliding window samples (kept up to 1 hour)
    public Queue<TimedWriteSample> Samples { get; } = new();

    // Exact file paths written (populated in Admin ETW mode)
    public ConcurrentDictionary<string, FileWriteStat> WrittenFiles { get; } = new(StringComparer.OrdinalIgnoreCase);

    public ProcessWriteTracker(string processName, int pid)
    {
        ProcessName = processName;
        ProcessKey = processName.ToLowerInvariant();
        LatestPid = pid;
        if (pid >= 0) ActivePids.Add(pid);
    }

    public List<FileWriteStat> GetTopFiles(int maxCount = 8)
    {
        return WrittenFiles.Values
            .OrderByDescending(f => f.TotalBytes)
            .Take(maxCount)
            .Select(f => new FileWriteStat
            {
                FilePath = f.FilePath,
                TotalBytes = f.TotalBytes,
                WriteCount = f.WriteCount,
                LastWriteTime = f.LastWriteTime
            })
            .ToList();
    }
}

public class ProcessSnapshotView
{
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
    public long TodayTotalBytes { get; init; }
    public int AnomalyCountToday { get; init; }
    public AlertSeverity Status { get; init; }
    public string StatusText { get; init; } = "正常";
    public string TopFilePath { get; init; } = string.Empty;
    public List<FileWriteStat> TopFiles { get; init; } = new();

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
