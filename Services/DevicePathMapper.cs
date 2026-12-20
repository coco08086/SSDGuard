using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

namespace SSDGuard.Services;

/// <summary>
/// Maps Windows NT device paths (e.g. \Device\HarddiskVolume3\foo) to normal drive paths (C:\foo).
/// </summary>
public static class DevicePathMapper
{
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern uint QueryDosDevice(string lpDeviceName, StringBuilder lpTargetPath, uint ucchMax);

    private static readonly object _lock = new();
    private static List<(string DevicePrefix, string DriveLetter)> _mappings = new();
    private static DateTime _lastRefresh = DateTime.MinValue;

    public static string NormalizePath(string? rawPath)
    {
        if (string.IsNullOrWhiteSpace(rawPath)) return string.Empty;

        string path = rawPath.Trim();
        if (path.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase))
            path = @"\\" + path[8..];
        else if (path.StartsWith(@"\\?\", StringComparison.OrdinalIgnoreCase))
            path = path[4..];

        if (path.Length >= 2 && path[1] == ':')
            return path;

        RefreshIfNeeded();

        if (path.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase))
        {
            foreach (var (devicePrefix, driveLetter) in _mappings)
            {
                if (path.StartsWith(devicePrefix, StringComparison.OrdinalIgnoreCase))
                {
                    string rest = path[devicePrefix.Length..];
                    if (rest.Length == 0 || rest[0] == '\\')
                        return driveLetter + rest;
                }
            }
        }
        else if (path.StartsWith(@"\", StringComparison.Ordinal) && !path.StartsWith(@"\\", StringComparison.Ordinal))
        {
            // Sometimes DiskIO FileName omits drive prefix and starts at root like \Users\...
            // Leave as-is if volume unknown, or return clean path.
            return path;
        }

        return path;
    }

    private static void RefreshIfNeeded()
    {
        if ((DateTime.UtcNow - _lastRefresh).TotalMinutes < 10 && _mappings.Count > 0)
            return;

        lock (_lock)
        {
            if ((DateTime.UtcNow - _lastRefresh).TotalMinutes < 10 && _mappings.Count > 0)
                return;

            var list = new List<(string, string)>();
            var sb = new StringBuilder(1024);

            foreach (string drive in Environment.GetLogicalDrives())
            {
                string letter = drive.TrimEnd('\\'); // e.g. "C:"
                sb.Clear();
                uint len = QueryDosDevice(letter, sb, (uint)sb.Capacity);
                if (len > 0)
                {
                    string target = sb.ToString();
                    int nullIdx = target.IndexOf('\0');
                    if (nullIdx >= 0) target = target[..nullIdx];
                    if (!string.IsNullOrEmpty(target))
                    {
                        list.Add((target, letter));
                    }
                }
            }

            list.Sort((a, b) => b.Item1.Length.CompareTo(a.Item1.Length));
            _mappings = list;
            _lastRefresh = DateTime.UtcNow;
        }
    }
}
