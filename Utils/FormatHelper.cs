using System;
using System.IO;

namespace SSDGuard.Utils;

public static class FormatHelper
{
    public static string FormatBytes(long bytes)
    {
        if (bytes < 0) bytes = 0;
        double val = bytes;
        if (val < 1024) return $"{val:0} B";
        val /= 1024.0;
        if (val < 1024) return $"{val:0.0} KB";
        val /= 1024.0;
        if (val < 1024) return $"{val:0.00} MB";
        val /= 1024.0;
        if (val < 1024) return $"{val:0.00} GB";
        val /= 1024.0;
        return $"{val:0.00} TB";
    }

    public static string FormatSpeed(double bytesPerSec)
    {
        if (bytesPerSec < 1) return "0 B/s";
        if (bytesPerSec < 1024) return $"{bytesPerSec:0} B/s";
        double kb = bytesPerSec / 1024.0;
        if (kb < 1024) return $"{kb:0.0} KB/s";
        double mb = kb / 1024.0;
        if (mb < 1024) return $"{mb:0.00} MB/s";
        double gb = mb / 1024.0;
        return $"{gb:0.00} GB/s";
    }

    public static string ShortenPath(string path, int maxLength)
    {
        if (string.IsNullOrEmpty(path) || path.Length <= maxLength)
            return path;

        try
        {
            string fileName = Path.GetFileName(path);
            if (fileName.Length >= maxLength - 4)
                return "..." + fileName[^(maxLength - 4)..];

            int remaining = maxLength - fileName.Length - 5;
            if (remaining <= 3) return "...\\" + fileName;

            return path[..remaining] + "...\\" + fileName;
        }
        catch
        {
            return "..." + path[^(maxLength - 3)..];
        }
    }

    public static string FormatAnomalyType(Models.AnomalyType type) => type switch
    {
        Models.AnomalyType.BurstSpeed => Services.LocalizationService.T("AnomalyBurstSpeed"),
        Models.AnomalyType.BurstVolumePerMinute => Services.LocalizationService.T("AnomalyBurstMin"),
        Models.AnomalyType.StealthHourly => Services.LocalizationService.T("AnomalyStealthHour"),
        Models.AnomalyType.StealthDaily => Services.LocalizationService.T("AnomalyStealthDay"),
        Models.AnomalyType.StealthSustainedTrickle => Services.LocalizationService.T("AnomalyStealthTrickle"),
        _ => Services.LocalizationService.T("StateAnomaly")
    };
}
