using System;
using System.Collections.Concurrent;

namespace SSDGuard.Services;

public readonly record struct AttributedWriter(int Pid, string ProcessName, string ExecutablePath, long TimestampTicks,
    string FilePath, long ConflictUntil = 0);

/// <summary>
/// Correlates user-mode FileIOWrite events (where the real calling PID is known)
/// with delayed Kernel DiskIOWrite flushes (which Windows Cache Manager attributes to System PID 4 / -1).
/// Keeps genuine kernel/NTFS/pagefile/hive writes attributed to System (PID 4).
/// </summary>
public sealed class BufferedWriteAttributor
{
    private const int DefaultTtlSeconds = 90;
    private const int MaxEntries = 4096;

    private readonly ConcurrentDictionary<ulong, AttributedWriter> _byFileKey = new();
    private readonly ConcurrentDictionary<string, AttributedWriter> _byPath = new(StringComparer.OrdinalIgnoreCase);
    private readonly long _ttlTicks;
    private long _lastPruneTicks;

    public BufferedWriteAttributor(int ttlSeconds = DefaultTtlSeconds)
    {
        _ttlTicks = TimeSpan.FromSeconds(Math.Max(5, ttlSeconds)).Ticks;
    }

    public void RecordUserFileWrite(
        ulong fileKey,
        string normalizedPath,
        int pid,
        string processName,
        string executablePath,
        long? nowTicksOverride = null)
    {
        if (pid <= 4 || string.IsNullOrWhiteSpace(processName)) return;
        if (IsProtectedKernelPath(normalizedPath)) return;

        long nowTicks = nowTicksOverride ?? DateTime.UtcNow.Ticks;
        var entry = new AttributedWriter(pid, processName, executablePath ?? string.Empty, nowTicks, normalizedPath);

        if (fileKey != 0)
            Remember(_byFileKey, fileKey, entry);

        if (!string.IsNullOrEmpty(normalizedPath))
            Remember(_byPath, normalizedPath, entry);

        if (_byFileKey.Count > MaxEntries || _byPath.Count > MaxEntries)
            PruneExpired(nowTicks);
    }

    // A flush can contain bytes from multiple writers. Keep the previous
    // writer's expiry even if the newest PID writes again before the flush.
    private void Remember<TKey>(ConcurrentDictionary<TKey, AttributedWriter> index,
        TKey key, AttributedWriter entry) where TKey : notnull
    {
        index.AddOrUpdate(key, static (_, state) => state.Entry, static (_, old, state) =>
        {
            var next = state.Entry;
            long until = old.ConflictUntil;
            if (old.Pid != next.Pid || old.ProcessName != next.ProcessName)
                until = Math.Max(until, old.TimestampTicks + state.Ttl);
            return next with { ConflictUntil = until };
        }, (Entry: entry, Ttl: _ttlTicks));
    }

    public bool TryResolveFlushedWriter(
        int diskIoPid,
        ulong fileKey,
        string normalizedPath,
        out AttributedWriter writer,
        long? nowTicksOverride = null)
    {
        writer = default;

        // Only re-attribute kernel lazy-writer / unattributed disk flushes (PID 4, PID 0, PID -1)
        if (diskIoPid > 4) return false;
        if (IsProtectedKernelPath(normalizedPath)) return false;

        long nowTicks = nowTicksOverride ?? DateTime.UtcNow.Ticks;

        AttributedWriter byKey = default, byPath = default;
        bool hasKey = fileKey != 0 && _byFileKey.TryGetValue(fileKey, out byKey)
            && nowTicks - byKey.TimestampTicks <= _ttlTicks;
        bool hasPath = !string.IsNullOrEmpty(normalizedPath) && _byPath.TryGetValue(normalizedPath, out byPath)
            && nowTicks - byPath.TimestampTicks <= _ttlTicks;
        if (!hasKey && !hasPath) return false;
        if (hasKey && !string.IsNullOrEmpty(normalizedPath) && !string.IsNullOrEmpty(byKey.FilePath)
            && !StringComparer.OrdinalIgnoreCase.Equals(byKey.FilePath, normalizedPath)) return false;

        // A key-only flush can still refer to a shared path.
        if (!hasPath && hasKey && !string.IsNullOrEmpty(byKey.FilePath))
            hasPath = _byPath.TryGetValue(byKey.FilePath, out byPath)
                && nowTicks - byPath.TimestampTicks <= _ttlTicks;
        if (hasKey && hasPath && byKey.Pid != byPath.Pid) return false;
        if ((hasKey && ((byKey.ConflictUntil != 0 && byKey.ConflictUntil >= nowTicks) || byKey.TimestampTicks > nowTicks))
            || (hasPath && ((byPath.ConflictUntil != 0 && byPath.ConflictUntil >= nowTicks) || byPath.TimestampTicks > nowTicks))) return false;

        writer = hasKey ? byKey : byPath;
        return true;
    }

    public void RemoveByPid(int pid)
    {
        // Keep brief attribution window for processes that wrote buffered data and exited moments before flush;
        // expired entries are automatically pruned by TTL.
    }

    public void Clear()
    {
        _byFileKey.Clear();
        _byPath.Clear();
    }

    public static bool IsProtectedKernelPath(string? normalizedPath)
    {
        if (string.IsNullOrWhiteSpace(normalizedPath)) return false;

        string p = normalizedPath.Trim().ToLowerInvariant();
        if (p.StartsWith(@"\\?\unc\", StringComparison.Ordinal))
            p = @"\\" + p[8..];
        else if (p.StartsWith(@"\\?\", StringComparison.Ordinal))
            p = p[4..];

        // Pagefile / swapfile / hiberfil always belong to System
        if (p.EndsWith(@"\pagefile.sys", StringComparison.Ordinal) ||
            p.EndsWith(@"\swapfile.sys", StringComparison.Ordinal) ||
            p.EndsWith(@"\hiberfil.sys", StringComparison.Ordinal))
            return true;

        // Drive-root NTFS metadata ($Mft, $LogFile, $UsnJrnl, $Bitmap, $Extend, etc.)
        if (p.Length >= 4 && p[1] == ':' && p[2] == '\\' && p[3] == '$')
            return true;
        if (p.StartsWith(@"\$", StringComparison.Ordinal))
            return true;

        // System Volume Information (VSS CoW) & Registry hives stay under System/Registry
        if (p.Length >= 3 && p[1] == ':' && p[2] == '\\')
        {
            string rest = p[2..];
            if (rest.StartsWith(@"\system volume information\", StringComparison.Ordinal) ||
                rest.StartsWith(@"\windows\system32\config\", StringComparison.Ordinal))
                return true;
        }

        return false;
    }

    private void PruneExpired(long nowTicks)
    {
        if (nowTicks - _lastPruneTicks < TimeSpan.FromSeconds(15).Ticks) return;
        _lastPruneTicks = nowTicks;

        foreach (var kv in _byFileKey)
        {
            if (nowTicks - kv.Value.TimestampTicks > _ttlTicks)
                _byFileKey.TryRemove(kv.Key, out _);
        }

        foreach (var kv in _byPath)
        {
            if (nowTicks - kv.Value.TimestampTicks > _ttlTicks)
                _byPath.TryRemove(kv.Key, out _);
        }
    }
}
