using System;
using System.IO;
using System.Linq;
using System.Text.Json;
using SSDGuard.Models;

namespace SSDGuard.Services;

/// <summary>
/// Ultra-low-write JSON storage for config and daily/alert history.
/// Never writes continuously so SSDGuard itself has near-zero SSD wear.
/// </summary>
public class StorageService
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true
    };

    public string DataDirectory { get; }
    public string ConfigPath => Path.Combine(DataDirectory, "config.json");
    public string HistoryPath => Path.Combine(DataDirectory, "history.json");

    public StorageService() : this(Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SSDGuard")) { }

    internal StorageService(string directory)
    {
        DataDirectory = directory;
        Directory.CreateDirectory(DataDirectory);
    }

    public AppConfig LoadConfig()
    {
        try
        {
            if (File.Exists(ConfigPath))
            {
                string json = File.ReadAllText(ConfigPath);
                var cfg = JsonSerializer.Deserialize<AppConfig>(json, JsonOptions);
                if (cfg != null)
                {
                    cfg.Whitelist ??= new() { "SSDGuard" };
                    if (!cfg.Whitelist.Exists(w => w.Equals("SSDGuard", StringComparison.OrdinalIgnoreCase)))
                        cfg.Whitelist.Add("SSDGuard");
                    return cfg;
                }
            }
        }
        catch
        {
            // Fall back to defaults if corrupted
        }

        return new AppConfig();
    }

    public void SaveConfig(AppConfig config)
    {
        try
        {
            Directory.CreateDirectory(DataDirectory);
            string json = JsonSerializer.Serialize(config, JsonOptions);
            File.WriteAllText(ConfigPath, json);
        }
        catch
        {
            // Non-fatal
        }
    }

    public HistoryStore LoadHistory()
    {
        string todayKey = DateTime.Now.ToString("yyyy-MM-dd");
        try
        {
            if (File.Exists(HistoryPath))
            {
                string json = File.ReadAllText(HistoryPath);
                var store = JsonSerializer.Deserialize<HistoryStore>(json, JsonOptions);
                if (store != null)
                {
                    store.TodayProcesses ??= new(StringComparer.OrdinalIgnoreCase);
                    store.DailyTotalBytesByDate ??= new();
                    store.ProcessBaselines ??= new(StringComparer.OrdinalIgnoreCase);
                    store.RecentAlerts ??= new();
                    store.SnoozesUtc ??= new();
                    foreach (var stat in store.ProcessBaselines.Values)
                    {
                        stat.Feedback ??= new();
                        stat.DailySamples ??= new();
                    }

                    // Roll over day if needed
                    if (!string.Equals(store.DateKey, todayKey, StringComparison.Ordinal))
                    {
                        PersonalHabitBaseline.RecordDayRollover(store);

                        long prevTotal = 0;
                        foreach (var p in store.TodayProcesses.Values)
                            prevTotal += p.TotalBytes;
                        if (prevTotal > 0 && !string.IsNullOrEmpty(store.DateKey))
                            store.DailyTotalBytesByDate[store.DateKey] = prevTotal;

                        store.DateKey = todayKey;
                        store.TodayProcesses.Clear();
                    }
                    return store;
                }
            }
        }
        catch
        {
            // Fall back to empty store
        }

        return new HistoryStore { DateKey = todayKey };
    }

    public void SaveHistory(HistoryStore history)
    {
        try
        {
            Directory.CreateDirectory(DataDirectory);
            // Keep at most 120 recent alerts & 30 days of totals; strip verbose Diagnosis prose
            // (re-generated live in the active UI language) so history.json stays ultra-slim (< 20 KB)
            if (history.RecentAlerts.Count > 120)
            {
                history.RecentAlerts.RemoveRange(120, history.RecentAlerts.Count - 120);
            }

            var slimStore = new HistoryStore
            {
                DateKey = history.DateKey,
                SnoozesUtc = history.SnoozesUtc.Where(x => x.Value > DateTime.UtcNow)
                    .ToDictionary(x => x.Key, x => x.Value),
                TodayProcesses = history.TodayProcesses,
                DailyTotalBytesByDate = history.DailyTotalBytesByDate
                    .OrderByDescending(kv => kv.Key)
                    .Take(35)
                    .ToDictionary(kv => kv.Key, kv => kv.Value),
                ProcessBaselines = (history.ProcessBaselines ?? new())
                    .OrderByDescending(kv => kv.Value.SmartTrust || kv.Value.Feedback.Count > 0)
                    .ThenByDescending(kv => kv.Value.SampleDays)
                    .ThenByDescending(kv => kv.Value.MeanDailyMB + kv.Value.PeakHourlyMB)
                    .Take(Math.Max(200, history.ProcessBaselines?.Values.Count(s => s.SmartTrust || s.Feedback.Count > 0) ?? 0))
                    .ToDictionary(kv => kv.Key, kv => kv.Value, StringComparer.OrdinalIgnoreCase),
                RecentAlerts = history.RecentAlerts.Select(a => new AnomalyAlert
                {
                    BehaviorKey = a.BehaviorKey,
                    ImageStamp = a.ImageStamp,
                    Id = a.Id,
                    Timestamp = a.Timestamp,
                    ProcessName = a.ProcessName,
                    Pid = a.Pid,
                    ExecutablePath = a.ExecutablePath,
                    AnomalyType = a.AnomalyType,
                    Severity = a.Severity,
                    TriggerReason = a.TriggerReason,
                    CurrentSpeedMBps = a.CurrentSpeedMBps,
                    Last1MinMB = a.Last1MinMB,
                    Last1HourMB = a.Last1HourMB,
                    TodayTotalMB = a.TodayTotalMB,
                    Acknowledged = a.Acknowledged,
                    TopFiles = a.TopFiles.Take(6).Select(f => new FileWriteStat
                    {
                        FilePath = f.FilePath,
                        TotalBytes = f.TotalBytes,
                        RecentBytes = f.RecentBytes,
                        WriteCount = f.WriteCount,
                        LastWriteTime = f.LastWriteTime
                    }).ToList(),
                    Diagnosis = new DiagnosisResult
                    {
                        Category = a.Diagnosis.Category,
                        Title = a.Diagnosis.Title
                    }
                }).ToList()
            };

            string json = JsonSerializer.Serialize(slimStore, JsonOptions);
            File.WriteAllText(HistoryPath, json);
        }
        catch
        {
            // Non-fatal
        }
    }
}
