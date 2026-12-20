using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Session;
using SSDGuard.Native;

namespace SSDGuard.Services;

public class EtwWriteBatchItem
{
    public int Pid { get; set; }
    public string ProcessName { get; set; } = string.Empty;
    public string ExecutablePath { get; set; } = string.Empty;
    public long InferredBytes { get; set; }
    public long DeltaBytes { get; set; }
    public long DeltaOps { get; set; }
    public Dictionary<string, (long Bytes, long Ops)> FileDeltas { get; } = new(StringComparer.OrdinalIgnoreCase);
}

/// <summary>
/// Admin-mode real-time Kernel ETW DiskIO + FileIO monitor.
/// Tracks actual disk write bytes, exact file paths, and System/Driver (PID 4) writes.
/// </summary>
public sealed class EtwDiskMonitor : IDisposable
{
    private const string SessionName = "SSDGuard_DiskMonitor";

    private TraceEventSession? _session;
    private Task? _processingTask;
    private readonly object _batchLock = new();
    private Dictionary<int, EtwWriteBatchItem> _pendingByPid = new();
    private readonly ConcurrentDictionary<int, (string Name, string Path, DateTime LastChecked)> _procInfoCache = new();
    private readonly BufferedWriteAttributor _attributor = new();
    private readonly int _selfPid = Environment.ProcessId;
    private bool _disposed;

    public bool IsRunning { get; private set; }
    public string? LastError { get; private set; }
    public Func<bool>? ShouldMonitorSsdOnly { get; set; }

    public bool TryStart()
    {
        if (IsRunning) return true;

        // Try isolated custom SystemLogger session first (Win8+), then fall back to NT Kernel Logger if needed
        if (TryStartWithSessionName(SessionName))
            return true;

        string? firstError = LastError;
        if (TryStartWithSessionName(KernelTraceEventParser.KernelSessionName))
            return true;

        LastError = firstError ?? LastError;
        return false;
    }

    private bool TryStartWithSessionName(string sessionName)
    {
        try
        {
            // Clean up any orphaned session with the same name
            if (sessionName == SessionName)
                CleanupStaleSession();

            _session = new TraceEventSession(sessionName)
            {
                StopOnDispose = true,
                BufferSizeMB = 32
            };

            _session.EnableKernelProvider(
                KernelTraceEventParser.Keywords.DiskIO |
                KernelTraceEventParser.Keywords.DiskFileIO |
                KernelTraceEventParser.Keywords.FileIO |
                KernelTraceEventParser.Keywords.FileIOInit |
                KernelTraceEventParser.Keywords.Process);

            // Track which real user-mode process dirtied each file so delayed System (PID 4) cache flushes
            // in DiskIOWrite are accurately attributed back to the real app (Antigravity, Discord, QQ, Spotify, etc.).
            _session.Source.Kernel.FileIOWrite += data =>
            {
                int writerPid = data.ProcessID;
                if (writerPid <= 4 || writerPid == _selfPid || data.IoSize <= 0) return;

                string filePath = DevicePathMapper.NormalizePath(data.FileName);
                if (BufferedWriteAttributor.IsProtectedKernelPath(filePath)) return;

                string writerName = ResolveProcessName(writerPid, data.ProcessName, out string writerExe);
                _attributor.RecordUserFileWrite(data.FileKey, filePath, writerPid, writerName, writerExe);
            };

            _session.Source.Kernel.DiskIOWrite += data =>
            {
                int pid = data.ProcessID;
                long size = data.TransferSize;
                if (size <= 0) return;

                string filePath = DevicePathMapper.NormalizePath(data.FileName);

                // Optional SSD-only filter: ignore HDD / USB removable writes when enabled
                if (ShouldMonitorSsdOnly?.Invoke() == true &&
                    !DiskTopologyService.ShouldIncludeSsdWrite(data.DiskNumber, filePath))
                    return;

                string procName;
                string exePath;
                bool inferred = false;
                if (pid <= 4 && _attributor.TryResolveFlushedWriter(pid, data.FileKey, filePath, out var attributed))
                {
                    if (attributed.Pid == _selfPid) return;
                    inferred = true;
                    pid = attributed.Pid;
                    procName = attributed.ProcessName;
                    exePath = attributed.ExecutablePath;
                }
                else
                {
                    procName = ResolveProcessName(pid, data.ProcessName, out exePath);
                }

                lock (_batchLock)
                {
                    if (!_pendingByPid.TryGetValue(pid, out var item))
                    {
                        item = new EtwWriteBatchItem
                        {
                            Pid = pid,
                            ProcessName = procName,
                            ExecutablePath = exePath
                        };
                        _pendingByPid[pid] = item;
                    }

                    item.DeltaBytes += size;
                    if (inferred) item.InferredBytes += size;
                    item.DeltaOps += 1;

                    if (!string.IsNullOrEmpty(filePath))
                    {
                        if (item.FileDeltas.TryGetValue(filePath, out var existing))
                        {
                            item.FileDeltas[filePath] = (existing.Bytes + size, existing.Ops + 1);
                        }
                        else if (item.FileDeltas.Count < 128) // cap per-interval distinct files per pid
                        {
                            item.FileDeltas[filePath] = (size, 1);
                        }
                    }
                }
            };

            _session.Source.Kernel.ProcessStart += data =>
            {
                string name = !string.IsNullOrWhiteSpace(data.ProcessName) ? data.ProcessName : $"PID_{data.ProcessID}";
                if (name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                    name = name[..^4];
                string path = Win32ProcessApi.TryGetProcessPath(data.ProcessID) ?? data.ImageFileName ?? string.Empty;
                _procInfoCache[data.ProcessID] = (name, path, DateTime.UtcNow);
            };

            _session.Source.Kernel.ProcessStop += data =>
            {
                _procInfoCache.TryRemove(data.ProcessID, out _);
            };

            IsRunning = true;
            LastError = null;

            _processingTask = Task.Factory.StartNew(() =>
            {
                try
                {
                    _session?.Source.Process();
                }
                catch (Exception ex)
                {
                    if (!_disposed)
                    {
                        LastError = ex.Message;
                    }
                }
                finally
                {
                    IsRunning = false;
                }
            }, TaskCreationOptions.LongRunning);

            return true;
        }
        catch (Exception ex)
        {
            LastError = ex.Message;
            IsRunning = false;
            StopInternal();
            return false;
        }
    }

    public Dictionary<int, EtwWriteBatchItem> DrainBatch()
    {
        lock (_batchLock)
        {
            var drained = _pendingByPid;
            _pendingByPid = new Dictionary<int, EtwWriteBatchItem>();
            return drained;
        }
    }

    private string ResolveProcessName(int pid, string? etwName, out string exePath)
    {
        if (pid == 4)
        {
            exePath = "Windows Kernel / Drivers (System)";
            return "System";
        }
        if (pid <= 0)
        {
            exePath = "Windows Kernel / Idle";
            return "System";
        }

        string normalizedEtwName = etwName ?? string.Empty;
        if (normalizedEtwName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            normalizedEtwName = normalizedEtwName[..^4];

        if (_procInfoCache.TryGetValue(pid, out var cached) &&
            (DateTime.UtcNow - cached.LastChecked).TotalSeconds < 60 &&
            (string.IsNullOrWhiteSpace(normalizedEtwName) ||
             string.Equals(cached.Name, normalizedEtwName, StringComparison.OrdinalIgnoreCase)))
        {
            exePath = cached.Path;
            return cached.Name;
        }

        string name = normalizedEtwName;
        string path = Win32ProcessApi.TryGetProcessPath(pid) ?? string.Empty;

        if (string.IsNullOrWhiteSpace(name))
        {
            try
            {
                using var proc = Process.GetProcessById(pid);
                name = proc.ProcessName;
            }
            catch
            {
                name = !string.IsNullOrEmpty(path)
                    ? System.IO.Path.GetFileNameWithoutExtension(path)
                    : $"PID_{pid}";
            }
        }

        _procInfoCache[pid] = (name, path, DateTime.UtcNow);
        exePath = path;
        return name;
    }

    private static void CleanupStaleSession()
    {
        try
        {
            var existing = TraceEventSession.GetActiveSession(SessionName);
            existing?.Dispose();
        }
        catch
        {
            // Ignore cleanup errors
        }
    }

    private void StopInternal()
    {
        try
        {
            _session?.Stop(noThrow: true);
        }
        catch { }

        try
        {
            _session?.Dispose();
        }
        catch { }

        _session = null;
        IsRunning = false;
        _attributor.Clear();
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        StopInternal();
    }
}
