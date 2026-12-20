using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using SSDGuard.Models;
using SSDGuard.Native;

namespace SSDGuard.Services;

public class MonitorTickSnapshot
{
    public MonitoringMode Mode { get; init; }
    public bool IsPaused { get; init; }
    public string? ModeNote { get; init; }
    public double TotalWriteBytesPerSec { get; init; }
    public long TodayTotalBytes { get; init; }
    public long Last1HourTotalBytes { get; init; }
    public int TodayAnomalyCount { get; init; }
    public int ActiveProcessCount { get; init; }
    public List<double> SpeedHistoryMBps { get; init; } = new();
    public List<ProcessSnapshotView> Processes { get; init; } = new();
}

/// <summary>
/// Central background monitoring coordinator.
/// Automatically starts Admin ETW DiskIO mode when elevated (with seamless fallback),
/// or Standard GetProcessIoCounters mode when non-elevated.
/// </summary>
public sealed class MonitorCoordinator : IDisposable
{
    private const int SampleIntervalSeconds = 1;
    private const int SparklinePoints = 120 / SampleIntervalSeconds;

    private readonly StorageService _storage;
    private readonly StandardIoMonitor _standardMonitor = new();
    private readonly EtwDiskMonitor _etwMonitor = new();
    private readonly AnomalyDetector _detector = new();
    public LocalAiInferenceService AiService { get; } = new();

    private long _sampleStarted;
    private readonly object _stateLock = new();
    private readonly Dictionary<string, ProcessWriteTracker> _trackers = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<int, (string Name, string Path)> _pidPathCache = new();
    private readonly Queue<double> _speedHistoryMBps = new();

    private CancellationTokenSource? _cts;
    private Task? _loopTask;
    private DateTime _lastPersistTime = DateTime.Now;
    private DateTime _lastEtwRetryTime = DateTime.MinValue;
    private DateTime _lastBaselineUpdate = DateTime.MinValue;
    private bool _etwIntended;
    private bool _historyDirty;
    private bool _disposed;

    public AppConfig Config { get; private set; }
    public HistoryStore History { get; private set; }
    public MonitoringMode ActiveMode { get; private set; } = MonitoringMode.StandardIo;
    public string? ModeStatusNote { get; private set; }
    public bool IsPaused { get; set; }

    public event Action<MonitorTickSnapshot>? SnapshotUpdated;
    public event Action<AnomalyAlert>? AnomalyDetected;

    public MonitorCoordinator(StorageService storage)
    {
        _storage = storage;
        Config = _storage.LoadConfig();
        History = _storage.LoadHistory();
        foreach (var pair in History.SnoozesUtc)
            if (pair.Value > DateTime.UtcNow) _detector.SnoozeProcess(pair.Key, pair.Value - DateTime.UtcNow);

        // Hydrate today's totals into trackers so restarts preserve daily totals
        foreach (var kv in History.TodayProcesses)
        {
            var t = new ProcessWriteTracker(kv.Value.ProcessName, -1)
            {
                ExecutablePath = kv.Value.ExecutablePath,
                TodayTotalBytes = kv.Value.TotalBytes,
                // A restored daily total is not new activity.
                RestoredDailyBytes = kv.Value.TotalBytes,
                AnomalyCountToday = kv.Value.AnomalyCount,
                IsRunning = false,
                LastSeen = kv.Value.LastSeen
            };
            _trackers[t.ProcessKey] = t;
        }

        for (int i = 0; i < SparklinePoints; i++)
            _speedHistoryMBps.Enqueue(0);
    }

    public void Start()
    {
        if (_cts != null) return;

        _etwMonitor.ShouldMonitorSsdOnly = () => Config.OnlyMonitorSsd;

        bool aiEnabled = Config.EnableLocalAi;
        var aiPref = Config.AiDevicePreference;
        if (aiEnabled && AiService.IsModelDownloaded)
        {
            _ = Task.Run(() => AiService.Configure(true, aiPref));
        }
        else if (aiEnabled)
        {
            // Model was not downloaded yet (or deleted); keep AI safely unloaded until user triggers download
            AiService.Configure(false, aiPref);
        }

        bool isAdmin = Win32ProcessApi.IsRunningAsAdministrator();
        if (isAdmin)
        {
            _etwIntended = true;
            if (_etwMonitor.TryStart())
            {
                ActiveMode = MonitoringMode.AdminEtw;
                ModeStatusNote = LocalizationService.T("ModeNoteEtw");
            }
            else
            {
                ActiveMode = MonitoringMode.StandardIo;
                ModeStatusNote = LocalizationService.T("ModeNoteFallback", _etwMonitor.LastError ?? "");
            }
        }
        else
        {
            ActiveMode = MonitoringMode.StandardIo;
            ModeStatusNote = LocalizationService.T("ModeNoteStd");
        }

        _cts = new CancellationTokenSource();
        _loopTask = Task.Run(() => MonitorLoopAsync(_cts.Token));
    }

    private async Task MonitorLoopAsync(CancellationToken ct)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(SampleIntervalSeconds));
        try
        {
            // Initial quick tick
            SampleOnce();

            while (await timer.WaitForNextTickAsync(ct))
            {
                if (!IsPaused)
                {
                    SampleOnce();
                }
                else
                {
                    PublishSnapshotOnly();
                }
            }
        }
        catch (OperationCanceledException)
        {
            // Clean exit
        }
    }

    private void SampleOnce()
    {
        long sampleStarted = DateTime.UtcNow.ToFileTimeUtc();
        var now = DateTime.Now;
        var alertsToRaise = new List<AnomalyAlert>();
        MonitorTickSnapshot snapshot;

        // Check date rollover at midnight
        string todayKey = now.ToString("yyyy-MM-dd");
        lock (_stateLock)
        {
            if (!string.Equals(History.DateKey, todayKey, StringComparison.Ordinal))
            {
                RollOverDay(todayKey);
            }
        }

        // Self-healing ETW session recovery if interrupted by another profiler/tool
        if (_etwIntended && !_etwMonitor.IsRunning && (now - _lastEtwRetryTime).TotalSeconds >= 20)
        {
            _lastEtwRetryTime = now;
            if (_etwMonitor.TryStart())
            {
                ActiveMode = MonitoringMode.AdminEtw;
                ModeStatusNote = LocalizationService.T("ModeNoteEtw");
            }
            else
            {
                ActiveMode = MonitoringMode.StandardIo;
                ModeStatusNote = LocalizationService.T("ModeNoteFallback", _etwMonitor.LastError ?? "");
            }
        }

        if (ActiveMode == MonitoringMode.AdminEtw && _etwMonitor.IsRunning)
        {
            var etwBatch = _etwMonitor.DrainBatch();
            var runningProcMap = CaptureRunningProcessMap();

            lock (_stateLock)
            {
                // Mark running status & refresh PIDs
                foreach (var tracker in _trackers.Values)
                {
                    tracker.ActivePids.Clear();
                    tracker.IsRunning = false;
                }

                foreach (var kv in runningProcMap)
                {
                    var tracker = GetOrCreateTracker(kv.Key, kv.Value.Pid, kv.Value.Path);
                    tracker.IsRunning = true;
                    tracker.LatestPid = kv.Value.Pid;
                    tracker.ActivePids.UnionWith(kv.Value.AllPids);
                    if (!string.IsNullOrEmpty(kv.Value.Path))
                        tracker.ExecutablePath = kv.Value.Path;
                }

                // Apply ETW disk write deltas (grouped by process name)
                var deltaByKey = new Dictionary<string, (long Bytes, long Inferred, long Ops, int Pid, string Name, string Path, Dictionary<string, (long Bytes, long Ops)> Files)>(StringComparer.OrdinalIgnoreCase);
                foreach (var item in etwBatch.Values)
                {
                    string key = item.ProcessName.ToLowerInvariant();
                    if (!deltaByKey.TryGetValue(key, out var agg))
                    {
                        agg = (0, 0, 0, item.Pid, item.ProcessName, item.ExecutablePath, new Dictionary<string, (long, long)>(StringComparer.OrdinalIgnoreCase));
                    }
                    agg.Bytes += item.DeltaBytes;
                    agg.Inferred += item.InferredBytes;
                    agg.Ops += item.DeltaOps;
                    if (string.IsNullOrEmpty(agg.Path) && !string.IsNullOrEmpty(item.ExecutablePath))
                        agg.Path = item.ExecutablePath;
                    foreach (var f in item.FileDeltas)
                    {
                        if (agg.Files.TryGetValue(f.Key, out var ef))
                            agg.Files[f.Key] = (ef.Bytes + f.Value.Bytes, ef.Ops + f.Value.Ops);
                        else
                            agg.Files[f.Key] = f.Value;
                    }
                    deltaByKey[key] = agg;
                }

                foreach (var kv in deltaByKey)
                {
                    var agg = kv.Value;
                    var tracker = GetOrCreateTracker(agg.Name, agg.Pid, agg.Path);
                    tracker.LastSeen = now;
                    if (agg.Pid >= 0) tracker.LatestPid = agg.Pid;
                    if (agg.Pid == 4) tracker.IsRunning = true;

                    tracker.InferredBytes += agg.Inferred;
                    foreach (var f in agg.Files)
                    {
                        tracker.RecordFileWrite(f.Key, f.Value.Bytes, f.Value.Ops, now);

                        // Cap dictionary size per process to keep RAM flat
                        if (tracker.WrittenFiles.Count > 250)
                        {
                            TrimWrittenFiles(tracker);
                        }
                    }

                    ApplySampleToTracker(tracker, agg.Bytes, agg.Ops, now);
                }

                // Advance trackers that had 0 writes this interval
                bool updateBaselines = (now - _lastBaselineUpdate).TotalMinutes >= 5;
                if (updateBaselines) _lastBaselineUpdate = now;

                foreach (var tracker in _trackers.Values)
                {
                    if (!deltaByKey.ContainsKey(tracker.ProcessKey))
                    {
                        ApplySampleToTracker(tracker, 0, 0, now);
                    }

                    if (updateBaselines && tracker.Last1HourBytes >= 20L * 1024 * 1024)
                    {
                        PersonalHabitBaseline.ObserveHourlyPeak(History, tracker.ProcessKey, tracker.Last1HourBytes / (1024.0 * 1024.0));
                        _historyDirty = true;
                    }

                    if (tracker.WriteBytesPerSec > 0 || tracker.Last1MinBytes > 0 || tracker.Last1HourBytes > 0 || tracker.TodayTotalBytes > 0)
                    {
                        var alert = _detector.Evaluate(tracker, Config, SampleIntervalSeconds, AiService, History);
                        if (alert != null) alertsToRaise.Add(alert);
                    }
                }

                _sampleStarted = sampleStarted;
                snapshot = BuildSnapshotLocked(alertsToRaise);
            }
        }
        else
        {
            // Standard Non-Admin mode
            var deltas = _standardMonitor.PollDeltas();
            var aggByKey = new Dictionary<string, (long Bytes, long Ops, int LatestPid, List<int> Pids, string Name, string Path)>(StringComparer.OrdinalIgnoreCase);

            foreach (var d in deltas)
            {
                string key = d.ProcessName.ToLowerInvariant();
                if (!aggByKey.TryGetValue(key, out var agg))
                {
                    agg = (0, 0, d.Pid, new List<int>(), d.ProcessName, d.ExecutablePath);
                }
                agg.Bytes += d.DeltaBytes;
                agg.Ops += d.DeltaOps;
                agg.Pids.Add(d.Pid);
                if (d.DeltaBytes > 0 || agg.LatestPid <= 0)
                    agg.LatestPid = d.Pid;
                if (string.IsNullOrEmpty(agg.Path) && !string.IsNullOrEmpty(d.ExecutablePath))
                    agg.Path = d.ExecutablePath;
                aggByKey[key] = agg;
            }

            lock (_stateLock)
            {
                foreach (var tracker in _trackers.Values)
                {
                    tracker.ActivePids.Clear();
                    tracker.IsRunning = false;
                }

                foreach (var kv in aggByKey)
                {
                    var agg = kv.Value;
                    var tracker = GetOrCreateTracker(agg.Name, agg.LatestPid, agg.Path);
                    tracker.IsRunning = true;
                    tracker.LatestPid = agg.LatestPid;
                    tracker.ActivePids.UnionWith(agg.Pids);
                    if (!string.IsNullOrEmpty(agg.Path))
                        tracker.ExecutablePath = agg.Path;
                    if (agg.Bytes > 0) tracker.LastSeen = now;

                    ApplySampleToTracker(tracker, agg.Bytes, agg.Ops, now);
                }

                bool updateBaselinesStd = (now - _lastBaselineUpdate).TotalMinutes >= 5;
                if (updateBaselinesStd) _lastBaselineUpdate = now;

                foreach (var tracker in _trackers.Values)
                {
                    if (!aggByKey.ContainsKey(tracker.ProcessKey))
                    {
                        ApplySampleToTracker(tracker, 0, 0, now);
                    }

                    if (updateBaselinesStd && tracker.Last1HourBytes >= 20L * 1024 * 1024)
                    {
                        PersonalHabitBaseline.ObserveHourlyPeak(History, tracker.ProcessKey, tracker.Last1HourBytes / (1024.0 * 1024.0));
                        _historyDirty = true;
                    }

                    if (tracker.WriteBytesPerSec > 0 || tracker.Last1MinBytes > 0 || tracker.Last1HourBytes > 0 || tracker.TodayTotalBytes > 0)
                    {
                        var alert = _detector.Evaluate(tracker, Config, SampleIntervalSeconds, AiService, History);
                        if (alert != null) alertsToRaise.Add(alert);
                    }
                }

                _sampleStarted = sampleStarted;
                snapshot = BuildSnapshotLocked(alertsToRaise);
            }
        }

        // Persist sparingly (max once every 15 minutes unless an alert happened)
        if (alertsToRaise.Count > 0 || (_historyDirty && (now - _lastPersistTime).TotalMinutes >= 15))
        {
            PersistHistoryNow();
        }

        SnapshotUpdated?.Invoke(snapshot);

        foreach (var alert in alertsToRaise)
        {
            AnomalyDetected?.Invoke(alert);
        }
    }

    private void PublishSnapshotOnly()
    {
        MonitorTickSnapshot snapshot;
        lock (_stateLock)
        {
            snapshot = BuildSnapshotLocked(new List<AnomalyAlert>());
        }
        SnapshotUpdated?.Invoke(snapshot);
    }

    private ProcessWriteTracker GetOrCreateTracker(string processName, int pid, string exePath)
    {
        string key = processName.ToLowerInvariant();
        if (!_trackers.TryGetValue(key, out var tracker))
        {
            tracker = new ProcessWriteTracker(processName, pid)
            {
                ExecutablePath = exePath
            };
            _trackers[key] = tracker;
        }
        else if (!string.IsNullOrEmpty(exePath))
        {
            if (string.IsNullOrEmpty(tracker.ExecutablePath))
            {
                tracker.ExecutablePath = exePath;
            }
            else
            {
                string newExeName = System.IO.Path.GetFileNameWithoutExtension(exePath);
                string oldExeName = System.IO.Path.GetFileNameWithoutExtension(tracker.ExecutablePath);
                if (string.Equals(newExeName, processName, StringComparison.OrdinalIgnoreCase) &&
                    !string.Equals(oldExeName, processName, StringComparison.OrdinalIgnoreCase))
                {
                    tracker.ExecutablePath = exePath;
                }
            }
        }
        return tracker;
    }

    private void ApplySampleToTracker(ProcessWriteTracker tracker, long deltaBytes, long deltaOps, DateTime now)
    {
        tracker.WriteBytesPerSec = deltaBytes / (double)SampleIntervalSeconds;
        tracker.WriteOpsPerSec = deltaOps / (double)SampleIntervalSeconds;

        if (deltaBytes > 0 || deltaOps > 0)
        {
            tracker.TodayTotalBytes += deltaBytes;
            tracker.SessionTotalBytes += deltaBytes;
            tracker.Samples.Enqueue(new TimedWriteSample(now, deltaBytes, deltaOps));
            _historyDirty = true;

            // Keep HistoryStore TodayProcesses in sync
            if (!History.TodayProcesses.TryGetValue(tracker.ProcessKey, out var summary))
            {
                summary = new DailyProcessSummary
                {
                    ProcessName = tracker.ProcessName,
                    ExecutablePath = tracker.ExecutablePath
                };
                History.TodayProcesses[tracker.ProcessKey] = summary;
            }
            summary.TotalBytes = tracker.TodayTotalBytes;
            summary.LastSeen = now;
            if (!string.IsNullOrEmpty(tracker.ExecutablePath))
                summary.ExecutablePath = tracker.ExecutablePath;
            if (tracker.WrittenFiles.Count > 0)
            {
                summary.TopPaths = tracker.GetTopFiles(3).Select(f => f.FilePath).ToList();
            }
        }

        // Expire samples older than 1 hour & compute rolling 1-min and 1-hour windows
        DateTime cutoff1Hour = now.AddHours(-1);
        DateTime cutoff1Min = now.AddMinutes(-1);

        while (tracker.Samples.Count > 0 && tracker.Samples.Peek().Timestamp <= cutoff1Hour)
        {
            tracker.Samples.Dequeue();
        }

        long sum1Min = 0;
        long sum1Hour = 0;
        foreach (var s in tracker.Samples)
        {
            sum1Hour += s.DeltaBytes;
            if (s.Timestamp > cutoff1Min)
                sum1Min += s.DeltaBytes;
        }

        tracker.Last1MinBytes = sum1Min;
        tracker.Last1HourBytes = sum1Hour;
    }

    private MonitorTickSnapshot BuildSnapshotLocked(List<AnomalyAlert> newAlerts)
    {
        foreach (var alert in newAlerts)
        {
            History.RecentAlerts.Insert(0, alert);
            if (alert.Severity != AlertSeverity.Info &&
                History.TodayProcesses.TryGetValue(alert.ProcessName.ToLowerInvariant(), out var sum))
            {
                sum.AnomalyCount++;
            }
        }

        double totalSpeed = 0;
        long todayTotal = 0;
        long last1HourTotal = 0;
        int activeCount = 0;
        var views = new List<ProcessSnapshotView>();

        foreach (var t in _trackers.Values)
        {
            if (string.Equals(t.ProcessName, "SSDGuard", StringComparison.OrdinalIgnoreCase))
                continue;

            totalSpeed += t.WriteBytesPerSec;
            todayTotal += t.TodayTotalBytes;
            last1HourTotal += t.Last1HourBytes;
            if (t.IsRunning) activeCount++;

            // Show running processes from the baseline scan, before their first write.
            if (t.IsRunning || t.TodayTotalBytes > 0 || t.WriteBytesPerSec > 0 || t.Last1HourBytes > 0 || t.IsSuspended)
            {
                var topFiles = t.WrittenFiles.IsEmpty ? new List<FileWriteStat>() : t.GetTopFiles(8);
                views.Add(new ProcessSnapshotView
                {
                    ProcessKey = t.ProcessKey,
                    ProcessName = t.ProcessName,
                    Pid = t.LatestPid,
                    SampleStarted = _sampleStarted,
                    ExecutablePath = t.ExecutablePath,
                    IsRunning = t.IsRunning,
                    IsSuspended = t.IsSuspended,
                    IsWhitelisted = _detector.IsWhitelisted(t.ProcessName, Config),
                    IsSnoozed = _detector.IsSnoozed(t.ProcessName),
                    WriteBytesPerSec = t.WriteBytesPerSec,
                    WriteOpsPerSec = t.WriteOpsPerSec,
                    Last1MinBytes = t.Last1MinBytes,
                    Last1HourBytes = t.Last1HourBytes,
                    InferredBytes = t.InferredBytes,
                    TodayTotalBytes = t.TodayTotalBytes,
                    AnomalyCountToday = t.AnomalyCountToday,
                    Status = t.TodayTotalBytes == 0 && t.Last1HourBytes == 0 ? AlertSeverity.Info : t.CurrentStatus,
                    StatusText = t.TodayTotalBytes == 0 && t.Last1HourBytes == 0 ? LocalizationService.T("StateNormal") : t.CurrentStatusText,
                    TopFilePath = topFiles.Count > 0 ? topFiles[0].FilePath : string.Empty,
                    TopFiles = topFiles,
                    AiVerdict = Config.EnableLocalAi ? t.LastAiAssessment : null
                });
            }
        }

        _speedHistoryMBps.Enqueue(totalSpeed / (1024.0 * 1024.0));
        while (_speedHistoryMBps.Count > SparklinePoints)
            _speedHistoryMBps.Dequeue();

        int todayAlerts = History.RecentAlerts.Count(a => a.Severity != AlertSeverity.Info && a.Timestamp.Date == DateTime.Today);

        return new MonitorTickSnapshot
        {
            Mode = ActiveMode,
            IsPaused = IsPaused,
            ModeNote = ModeStatusNote,
            TotalWriteBytesPerSec = totalSpeed,
            TodayTotalBytes = todayTotal,
            Last1HourTotalBytes = last1HourTotal,
            TodayAnomalyCount = todayAlerts,
            ActiveProcessCount = activeCount,
            SpeedHistoryMBps = _speedHistoryMBps.ToList(),
            Processes = views
        };
    }

    private void RollOverDay(string newDateKey)
    {
        PersonalHabitBaseline.RecordDayRollover(History);

        long prevTotal = History.TodayProcesses.Values.Sum(p => p.TotalBytes);
        if (prevTotal > 0 && !string.IsNullOrEmpty(History.DateKey))
            History.DailyTotalBytesByDate[History.DateKey] = prevTotal;

        History.DateKey = newDateKey;
        History.TodayProcesses.Clear();

        foreach (var t in _trackers.Values)
        {
            t.TodayTotalBytes = 0;
            t.RestoredDailyBytes = 0;
            t.AnomalyCountToday = 0;
            t.BytesAtLastAlert = 0;
            t.LastAlertTime = null;
            t.LastAlertSeverity = null;
            t.TrickleReported = false;
        }
        _historyDirty = true;
    }

    private Dictionary<string, (int Pid, string Path, List<int> AllPids)> CaptureRunningProcessMap()
    {
        var map = new Dictionary<string, (int Pid, string Path, List<int> AllPids)>(StringComparer.OrdinalIgnoreCase);
        var alivePids = new HashSet<int>();
        try
        {
            foreach (var proc in Process.GetProcesses())
            {
                try
                {
                    string name = proc.ProcessName;
                    int pid = proc.Id;
                    alivePids.Add(pid);
                    if (!map.TryGetValue(name, out var entry))
                    {
                        if (!_pidPathCache.TryGetValue(pid, out var cached) ||
                            !string.Equals(cached.Name, name, StringComparison.OrdinalIgnoreCase))
                        {
                            string path = Win32ProcessApi.TryGetProcessPath(pid) ?? string.Empty;
                            cached = (name, path);
                            _pidPathCache[pid] = cached;
                        }
                        entry = (pid, cached.Path, new List<int> { pid });
                        map[name] = entry;
                    }
                    else
                    {
                        entry.AllPids.Add(pid);
                    }
                }
                catch { }
                finally
                {
                    proc.Dispose();
                }
            }

            // Prune exited PIDs from cache periodically
            if (_pidPathCache.Count > alivePids.Count + 64)
            {
                var dead = _pidPathCache.Keys.Where(id => !alivePids.Contains(id)).ToList();
                foreach (int id in dead) _pidPathCache.Remove(id);
            }
        }
        catch { }

        return map;
    }

    private static void TrimWrittenFiles(ProcessWriteTracker tracker)
    {
        var toRemove = tracker.WrittenFiles.Values
            .OrderBy(f => f.LastWriteTime)
            .ThenBy(f => f.TotalBytes)
            .Take(80)
            .Select(f => f.FilePath)
            .ToList();
        foreach (var key in toRemove)
        {
            tracker.WrittenFiles.TryRemove(key, out _);
            tracker.RecentFileSamples.TryRemove(key, out _);
        }
    }

    public Dictionary<string, long> GetDailyHistoryWithToday()
    {
        lock (_stateLock)
        {
            var dict = new Dictionary<string, long>(History.DailyTotalBytesByDate, StringComparer.Ordinal);
            long todaySum = 0;
            foreach (var t in _trackers.Values)
            {
                if (!string.Equals(t.ProcessName, "SSDGuard", StringComparison.OrdinalIgnoreCase))
                    todaySum += t.TodayTotalBytes;
            }
            dict[History.DateKey] = todaySum;
            return dict;
        }
    }

    public void UpdateConfig(AppConfig newConfig)
    {
        bool aiChanged;
        lock (_stateLock)
        {
            Config = newConfig;
            aiChanged = AiService.IsEnabled != newConfig.EnableLocalAi ||
                        AiService.ConfiguredPreference != newConfig.AiDevicePreference;
            if (!newConfig.EnableLocalAi)
            {
                foreach (var t in _trackers.Values)
                    t.LastAiAssessment = null;
            }
        }
        _storage.SaveConfig(newConfig);

        if (aiChanged)
        {
            if (newConfig.EnableLocalAi && !AiService.IsModelDownloaded)
                AiService.Configure(false, newConfig.AiDevicePreference);
            else
                AiService.Configure(newConfig.EnableLocalAi, newConfig.AiDevicePreference);
        }
    }

    public async Task<(bool Success, string? ErrorMessage)> ConfigureAiWithDownloadAsync(
        bool enabled,
        AiExecutionDevice preference,
        IProgress<int>? downloadProgress = null)
    {
        if (!enabled)
        {
            lock (_stateLock)
            {
                Config.EnableLocalAi = false;
                Config.AiDevicePreference = preference;
                foreach (var t in _trackers.Values)
                    t.LastAiAssessment = null;
            }
            _storage.SaveConfig(Config);
            AiService.Configure(false, preference);
            return (true, null);
        }

        if (!AiService.IsModelDownloaded)
        {
            var dl = await AiModelManager.EnsureModelDownloadedAsync(downloadProgress);
            if (!dl.Success)
            {
                lock (_stateLock)
                {
                    Config.EnableLocalAi = false;
                    Config.AiDevicePreference = preference;
                }
                _storage.SaveConfig(Config);
                AiService.Configure(false, preference);
                return (false, dl.ErrorMessage);
            }
        }

        lock (_stateLock)
        {
            Config.EnableLocalAi = true;
            Config.AiDevicePreference = preference;
        }
        _storage.SaveConfig(Config);

        bool loaded = await Task.Run(() => AiService.Configure(true, preference));
        return (loaded, loaded ? null : AiService.LastError);
    }

    public bool DeleteLocalAiModel()
    {
        lock (_stateLock)
        {
            Config.EnableLocalAi = false;
            foreach (var t in _trackers.Values)
                t.LastAiAssessment = null;
        }
        AiService.Configure(false, Config.AiDevicePreference);
        _storage.SaveConfig(Config);
        return AiModelManager.DeleteLocalModel();
    }

    public AiAssessment? EvaluateProcessAiOnDemand(ProcessSnapshotView proc)
    {
        if (!Config.EnableLocalAi || !AiService.IsLoaded)
            return null;

        int trickleMins = 0;
        lock (_stateLock)
        {
            if (_trackers.TryGetValue(proc.ProcessKey, out var tracker))
                trickleMins = tracker.ConsecutiveTrickleMinutes;
        }

        var verdict = AiService.Evaluate(
            proc.ProcessName,
            proc.ExecutablePath,
            proc.TopFiles,
            proc.WriteBytesPerSec / (1024.0 * 1024.0),
            proc.WriteOpsPerSec,
            proc.Last1MinBytes / (1024.0 * 1024.0),
            proc.Last1HourBytes / (1024.0 * 1024.0),
            proc.TodayTotalBytes / (1024.0 * 1024.0 * 1024.0),
            trickleMins,
            History);

        if (verdict != null)
        {
            lock (_stateLock)
            {
                if (_trackers.TryGetValue(proc.ProcessKey, out var tracker))
                {
                    tracker.LastAiAssessment = verdict;
                    tracker.LastAiEvalTime = DateTime.Now;
                }
            }
        }
        return verdict;
    }

    public (int Days, double Daily, double Hourly, bool Trusted, DateTime Until, int Rules, bool Frozen) HabitSummary(string name)
    {
        lock (_stateLock)
        {
            if (!History.ProcessBaselines.TryGetValue(name.ToLowerInvariant(), out var s)) return default;
            return (s.SampleDays, s.MeanDailyMB, s.PeakHourlyMB, s.SmartTrust, s.ObserveUntilUtc, s.Feedback.Count, s.FreezeToday);
        }
    }

    public bool UpdateHabit(string name, string action, AnomalyAlert? alert = null)
    {
        lock (_stateLock)
        {
            string key = name.ToLowerInvariant();
            if (!History.ProcessBaselines.TryGetValue(key, out var s))
                History.ProcessBaselines[key] = s = new();
            if (action == "reset")
                History.ProcessBaselines[key] = new() { FreezeToday = true };
            else if (action is "trust" or "remove")
            {
                if (action == "trust") RemoveFromWhitelist(name);
                s.SmartTrust = action == "trust";
            }
            else
            {
                if (alert == null || alert.ImageStamp == 0 || alert.ImageStamp != s.ImageStamp ||
                    string.IsNullOrEmpty(alert.BehaviorKey) ||
                    !string.Equals(alert.ExecutablePath, s.ImagePath, StringComparison.OrdinalIgnoreCase)) return false;
                if (action == "clear") s.Feedback.Remove(alert.BehaviorKey);
                else
                {
                    if (s.Feedback.Count >= 32 && !s.Feedback.ContainsKey(alert.BehaviorKey))
                        s.Feedback.Remove(s.Feedback.Keys.First());
                    s.Feedback[alert.BehaviorKey] = action;
                    if (action is "abnormal" or "install") s.FreezeToday = true;
                }
                if (_trackers.TryGetValue(key, out var t)) t.LastAlertTime = null;
            }
            PersistHistoryNow();
            return true;
        }
    }

    public void AddToWhitelist(string processName)
    {
        lock (_stateLock)
        {
            if (!Config.Whitelist.Any(w => w.Equals(processName, StringComparison.OrdinalIgnoreCase)))
            {
                Config.Whitelist.Add(processName);
                _storage.SaveConfig(Config);
            }
        }
    }

    public void RemoveFromWhitelist(string processName)
    {
        if (string.Equals(processName, "SSDGuard", StringComparison.OrdinalIgnoreCase)) return;
        lock (_stateLock)
        {
            Config.Whitelist.RemoveAll(w => w.Equals(processName, StringComparison.OrdinalIgnoreCase));
            _storage.SaveConfig(Config);
        }
    }

    public void SnoozeProcess(string processName, TimeSpan duration)
    {
        lock (_stateLock)
        {
            _detector.SnoozeProcess(processName, duration);
            if (duration > TimeSpan.Zero) History.SnoozesUtc[processName.ToLowerInvariant()] = DateTime.UtcNow + duration;
            else History.SnoozesUtc.Remove(processName.ToLowerInvariant());
            PersistHistoryNow();
        }
    }

    public void MarkSuspended(string processKey, bool suspended)
    {
        lock (_stateLock)
        {
            if (_trackers.TryGetValue(processKey, out var tracker))
            {
                tracker.IsSuspended = suspended;
            }
        }
    }

    public List<AnomalyAlert> GetRecentAlerts()
    {
        lock (_stateLock)
        {
            return History.RecentAlerts.ToList();
        }
    }

    public void ClearAlerts()
    {
        lock (_stateLock)
        {
            History.RecentAlerts.Clear();
            _historyDirty = true;
        }
        PersistHistoryNow();
    }

    public void PersistHistoryNow()
    {
        lock (_stateLock)
        {
            _storage.SaveHistory(History);
            _lastPersistTime = DateTime.Now;
            _historyDirty = false;
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;

        try { _cts?.Cancel(); } catch { }
        try { _loopTask?.Wait(1500); } catch { }
        _etwMonitor.Dispose();
        AiService.Dispose();
        PersistHistoryNow();
        _cts?.Dispose();
    }
}
