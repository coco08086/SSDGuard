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
    private readonly Dictionary<int, (string Name, ulong LastWriteBytes, ulong LastWriteOps, long Created, string Path)> _prevByPid = new();
    private long _previousPoll;

    internal static (long Bytes, long Ops) CalculateDelta(long previousPoll, long created,
        ulong bytes, ulong ops, (long Created, ulong Bytes, ulong Ops)? previous)
    {
        if (previousPoll == 0) return default;
        if (previous is { } old && old.Created == created)
            return (Difference(bytes, old.Bytes), Difference(ops, old.Ops));

        // Only count lifetime totals for writers born since the previous poll.
        return created > previousPoll ? (Difference(bytes, 0), Difference(ops, 0)) : default;

        static long Difference(ulong current, ulong prior) =>
            current > prior ? (long)Math.Min(current - prior, (ulong)long.MaxValue) : 0;
    }

    public List<ProcessWriteDelta> PollDeltas()
    {
        var results = new List<ProcessWriteDelta>();
        var currentPids = new HashSet<int>();

        long pollStart = DateTime.UtcNow.ToFileTimeUtc();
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
                if (!Win32ProcessApi.TryGetProcessIoCounters(pid, out var counters, out var exePath, out long created))
                {
                    continue;
                }

                ulong currBytes = counters.WriteTransferCount;
                ulong currOps = counters.WriteOperationCount;
                string resolvedPath = exePath ?? string.Empty;

                bool known = _prevByPid.TryGetValue(pid, out var prev) &&
                    string.Equals(prev.Name, name, StringComparison.OrdinalIgnoreCase);
                var delta = CalculateDelta(_previousPoll, created, currBytes, currOps,
                    known ? (prev.Created, prev.LastWriteBytes, prev.LastWriteOps) : null);

                if (known && prev.Created == created && string.IsNullOrEmpty(resolvedPath))
                    resolvedPath = prev.Path ?? string.Empty;

                _prevByPid[pid] = (name, currBytes, currOps, created, resolvedPath);
                results.Add(new ProcessWriteDelta
                {
                    Pid = pid,
                    ProcessName = name,
                    ExecutablePath = resolvedPath,
                    DeltaBytes = delta.Bytes,
                    DeltaOps = delta.Ops,
                    IsRunning = true
                });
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

        _previousPoll = pollStart;
        return results;
    }
}
