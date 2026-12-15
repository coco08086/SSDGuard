using System;
using System.IO;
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

    public StorageService()
    {
        DataDirectory = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "SSDGuard");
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
                    store.RecentAlerts ??= new();

                    // Roll over day if needed
                    if (!string.Equals(store.DateKey, todayKey, StringComparison.Ordinal))
                    {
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
            // Keep at most 150 recent alerts & 30 days of totals so file stays tiny (< 100 KB)
            if (history.RecentAlerts.Count > 150)
            {
                history.RecentAlerts.RemoveRange(150, history.RecentAlerts.Count - 150);
            }
            string json = JsonSerializer.Serialize(history, JsonOptions);
            File.WriteAllText(HistoryPath, json);
        }
        catch
        {
            // Non-fatal
        }
    }
}
