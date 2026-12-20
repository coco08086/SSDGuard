using System;
using System.IO;
using SSDGuard.Models;

namespace SSDGuard.Services;

internal static class BehaviorPolicy
{
    public static string Text(string zh, string en) => LocalizationService.CurrentLanguage.StartsWith("zh") ? zh : en;

    public static ProcessBaselineStat Track(HistoryStore history, ProcessWriteTracker t)
    {
        if (!history.ProcessBaselines.TryGetValue(t.ProcessKey, out var s))
            history.ProcessBaselines[t.ProcessKey] = s = new();
        var now = DateTime.UtcNow;
        string path = t.ExecutablePath ?? "";
        if (now < t.NextImageCheckUtc && s.ImageStamp != 0 &&
            string.Equals(path, s.ImagePath, StringComparison.OrdinalIgnoreCase)) return s;
        t.ImageKnown = false;
        if (path.Length < 3 || path[1] != ':' || path[2] != '\\') return s;
        t.NextImageCheckUtc = now.AddMinutes(1);
        try
        {
            var image = new FileInfo(path);
            if (!image.Exists) return s;
            long stamp = image.LastWriteTimeUtc.Ticks;
            if (s.ImageStamp != 0 && (stamp != s.ImageStamp ||
                !string.Equals(path, s.ImagePath, StringComparison.OrdinalIgnoreCase)))
            {
                s.ObserveUntilUtc = now.AddHours(24);
                s.FreezeToday = true;
                s.Feedback.Clear();
            }
            s.ImageStamp = stamp;
            s.ImagePath = path;
            t.ImageKnown = true;
            if (s.ObserveUntilUtc > now) s.FreezeToday = true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException) { }
        return s;
    }

    public static string Key(WriteIntentKind intent, AnomalyType type, FileWriteStat? file)
    {
        if (file == null || file.RecentBytes <= 0 || intent == WriteIntentKind.Unknown) return "";
        string path = file.FilePath.ToLowerInvariant();
        int slash = path.LastIndexOf('\\');
        if (slash < 2) return "";
        return $"{intent}|{type}|{path[..slash]}|{Path.GetExtension(path)}";
    }

    public static bool Loop(ProcessWriteTracker t, FileWriteStat? file)
    {
        if (file == null || file.RecentBytes < 50L * 1024 * 1024 ||
            !t.RecentFileSamples.TryGetValue(file.FilePath, out var q)) return false;
        lock (q)
        {
            var cutoff = DateTime.Now.AddMinutes(-5);
            DateTime first = DateTime.MaxValue, last = DateTime.MinValue;
            int count = 0;
            foreach (var sample in q)
            {
                if (sample.Time < cutoff || sample.Bytes <= 0) continue;
                if (sample.Time < first) first = sample.Time;
                if (sample.Time > last) last = sample.Time;
                count++;
            }
            return count >= 30 && (last - first).TotalMinutes >= 2;
        }
    }

    public static double Ratio(ProcessBaselineStat? s, double hour, double day)
    {
        if (s == null || s.SampleDays < 7) return 0;
        return Math.Max(day / Math.Max(50, s.MeanDailyMB),
            s.PeakHourlyMB > 0 ? hour / Math.Max(50, s.PeakHourlyMB) : 0);
    }
}
