using System;
using System.Collections.Generic;
using System.Diagnostics;
using SSDGuard.Native;

namespace SSDGuard.Services;

public readonly struct ProcessWriteDelta
{
    public int Pid { get; init; }
    public string ProcessName { get; init; }
    public string ExecutablePath { get; init; }
    public long DeltaBytes { get; init; }
    public long DeltaOps { get; init; }
    public bool IsRunning { get; init; }
}

/// <summary>
/// Non-admin per-process write monitor using Win32 GetProcessIoCounters.
/// Zero disk footprint, locale-independent, works under standard user privileges.
/// </summary>
public class StandardIoMonitor
{
    private readonly Dictionary<int, (string Name, ulong LastWriteBytes, ulong LastWriteOps, DateTime StartHint, string Path)> _prevByPid = new();
    private bool _primed;

    public List<ProcessWriteDelta> PollDeltas()
    {
        var results = new List<ProcessWriteDelta>();
        var currentPids = new HashSet<int>();

        Process[] processes;
        try
        {
            processes = Process.GetProcesses();
        }
        catch
        {
            return results;
        }

        foreach (var proc in processes)
        {
            try
            {
                int pid = proc.Id;
                if (pid <= 4) continue;
                currentPids.Add(pid);

                string name = proc.ProcessName;
                if (!Win32ProcessApi.TryGetProcessIoCounters(pid, out var counters, out var exePath))
                {
                    continue;
                }

                ulong currBytes = counters.WriteTransferCount;
                ulong currOps = counters.WriteOperationCount;
                string resolvedPath = exePath ?? string.Empty;

                if (_prevByPid.TryGetValue(pid, out var prev) &&
                    string.Equals(prev.Name, name, StringComparison.OrdinalIgnoreCase))
                {
                    long deltaBytes = currBytes >= prev.LastWriteBytes
                        ? (long)Math.Min(currBytes - prev.LastWriteBytes, (ulong)long.MaxValue)
                        : 0;
                    long deltaOps = currOps >= prev.LastWriteOps
                        ? (long)Math.Min(currOps - prev.LastWriteOps, (ulong)long.MaxValue)
                        : 0;

                    if (string.IsNullOrEmpty(resolvedPath))
                        resolvedPath = prev.Path;

                    _prevByPid[pid] = (name, currBytes, currOps, prev.StartHint, resolvedPath);

                    results.Add(new ProcessWriteDelta
                    {
                        Pid = pid,
                        ProcessName = name,
                        ExecutablePath = resolvedPath,
                        DeltaBytes = _primed ? deltaBytes : 0,
                        DeltaOps = _primed ? deltaOps : 0,
                        IsRunning = true
                    });
                }
                else
                {
                    // Newly seen process: if monitor is already primed, its initial accumulated bytes since launch
                    // could be huge if it started before us; only treat as baseline on first sight.
                    _prevByPid[pid] = (name, currBytes, currOps, DateTime.UtcNow, resolvedPath);
                    results.Add(new ProcessWriteDelta
                    {
                        Pid = pid,
                        ProcessName = name,
                        ExecutablePath = resolvedPath,
                        DeltaBytes = 0,
                        DeltaOps = 0,
                        IsRunning = true
                    });
                }
            }
            catch
            {
                // Process exited or access denied
            }
            finally
            {
                proc.Dispose();
            }
        }

        // Remove exited PIDs
        var stalePids = new List<int>();
        foreach (int pid in _prevByPid.Keys)
        {
            if (!currentPids.Contains(pid))
                stalePids.Add(pid);
        }
        foreach (int pid in stalePids)
        {
            _prevByPid.Remove(pid);
        }

        _primed = true;
        return results;
    }
}
