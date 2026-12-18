using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;

namespace SSDGuard.Services;

public enum PhysicalMediaKind
{
    Unknown,
    NvmeSsd,
    SataSsd,
    Hdd,
    UsbRemovable
}

public class PhysicalDiskInfo
{
    public int DiskNumber { get; set; }
    public string Model { get; set; } = "Unknown Drive";
    public PhysicalMediaKind MediaKind { get; set; } = PhysicalMediaKind.Unknown;
    public int BusType { get; set; }
    public bool IsSsd => MediaKind is PhysicalMediaKind.NvmeSsd or PhysicalMediaKind.SataSsd;
    public List<string> DriveLetters { get; } = new();
    public long TotalCapacityBytes { get; set; }
    public long FreeSpaceBytes { get; set; }

    public string MediaBadge => MediaKind switch
    {
        PhysicalMediaKind.NvmeSsd => "NVMe SSD",
        PhysicalMediaKind.SataSsd => "SATA SSD",
        PhysicalMediaKind.Hdd => "HDD",
        PhysicalMediaKind.UsbRemovable => "USB / Removable",
        _ => "Disk"
    };
}

/// <summary>
/// Maps Windows drive letters (C:, D:) and physical DiskNumbers to SSD vs HDD vs USB media types
/// using pure Win32 DeviceIoControl (no WMI overhead, works without admin for basic topology).
/// </summary>
public static class DiskTopologyService
{
    private const uint FILE_SHARE_READ = 0x00000001;
    private const uint FILE_SHARE_WRITE = 0x00000002;
    private const uint OPEN_EXISTING = 3;
    private const uint IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS = 0x00560000;
    private const uint IOCTL_STORAGE_QUERY_PROPERTY = 0x002D1400;

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr CreateFile(
        string lpFileName, uint dwDesiredAccess, uint dwShareMode,
        IntPtr lpSecurityAttributes, uint dwCreationDisposition,
        uint dwFlagsAndAttributes, IntPtr hTemplateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DeviceIoControl(
        IntPtr hDevice, uint dwIoControlCode,
        IntPtr lpInBuffer, int nInBufferSize,
        IntPtr lpOutBuffer, int nOutBufferSize,
        out int lpBytesReturned, IntPtr lpOverlapped);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    [StructLayout(LayoutKind.Sequential)]
    private struct STORAGE_PROPERTY_QUERY
    {
        public int PropertyId;
        public int QueryType;
        public byte AdditionalParameters;
    }

    // Fixed header of winioctl.h STORAGE_DEVICE_DESCRIPTOR. Both BOOLEAN fields
    // are one byte: RemovableMedia is at byte 10, CommandQueueing at byte 11.
    [StructLayout(LayoutKind.Sequential)]
    internal struct StorageDeviceDescriptor
    {
        public uint Version;
        public uint Size;
        public byte DeviceType;
        public byte DeviceTypeModifier;
        public byte RemovableMedia;
        public byte CommandQueueing;
        public int VendorIdOffset;
        public int ProductIdOffset;
        public int ProductRevisionOffset;
        public int SerialNumberOffset;
        public int BusType;
        public uint RawPropertiesLength;

        public readonly PhysicalMediaKind Classify(bool removableHint, bool? incursSeekPenalty, string model)
        {
            if (removableHint || RemovableMedia != 0 || BusType is 7 or 12) // USB / SD
                return PhysicalMediaKind.UsbRemovable;
            if (BusType == 17) return PhysicalMediaKind.NvmeSsd;
            if (incursSeekPenalty == true) return PhysicalMediaKind.Hdd;
            if (incursSeekPenalty == false) return PhysicalMediaKind.SataSsd;
            if (model.Contains("NVMe", StringComparison.OrdinalIgnoreCase)) return PhysicalMediaKind.NvmeSsd;
            if (model.Contains("SSD", StringComparison.OrdinalIgnoreCase)) return PhysicalMediaKind.SataSsd;
            return PhysicalMediaKind.Unknown;
        }
    }

    private static readonly object _lock = new();
    private static Dictionary<int, PhysicalDiskInfo> _byDiskNumber = new();
    private static Dictionary<string, PhysicalDiskInfo> _byDriveLetter = new(StringComparer.OrdinalIgnoreCase);
    private static DateTime _lastRefresh = DateTime.MinValue;

    public static IReadOnlyList<PhysicalDiskInfo> GetDisks(bool forceRefresh = false)
    {
        RefreshIfNeeded(forceRefresh);
        lock (_lock)
        {
            return _byDiskNumber.Values.OrderBy(d => d.DiskNumber).ToList();
        }
    }

    // The physical disk reported by DiskIO takes precedence over the drive letter:
    // a volume may be mounted under a directory on a different physical disk.
    public static bool ShouldIncludeSsdWrite(int diskNumber, string? filePath)
    {
        RefreshIfNeeded(false);
        lock (_lock)
        {
            if (_byDiskNumber.TryGetValue(diskNumber, out var disk) && disk.MediaKind != PhysicalMediaKind.Unknown)
                return disk.IsSsd;

            if (filePath is { Length: >= 2 } && filePath[1] == ':' &&
                _byDriveLetter.TryGetValue(filePath[..2], out var volume))
                return volume.IsSsd || volume.MediaKind == PhysicalMediaKind.Unknown;

            return true; // Insufficient information to safely exclude the event.
        }
    }

    private static void RefreshIfNeeded(bool force)
    {
        if (!force && (DateTime.UtcNow - _lastRefresh).TotalMinutes < 5)
            return;

        lock (_lock)
        {
            if (!force && (DateTime.UtcNow - _lastRefresh).TotalMinutes < 5)
                return;

            var byNum = new Dictionary<int, PhysicalDiskInfo>();
            var byLetter = new Dictionary<string, PhysicalDiskInfo>(StringComparer.OrdinalIgnoreCase);

            foreach (var drive in DriveInfo.GetDrives())
            {
                try
                {
                    if (drive.DriveType is not (DriveType.Fixed or DriveType.Removable))
                        continue;

                    string letter = drive.Name.TrimEnd('\\'); // "C:"
                    int diskNum = QueryDiskNumberForVolume(letter);
                    if (diskNum < 0) continue;

                    if (!byNum.TryGetValue(diskNum, out var info))
                    {
                        info = QueryPhysicalDisk(diskNum, drive.DriveType == DriveType.Removable);
                        byNum[diskNum] = info;
                    }

                    if (!info.DriveLetters.Contains(letter, StringComparer.OrdinalIgnoreCase))
                        info.DriveLetters.Add(letter);

                    if (drive.IsReady)
                    {
                        info.TotalCapacityBytes += drive.TotalSize;
                        info.FreeSpaceBytes += drive.AvailableFreeSpace;
                    }

                    byLetter[letter] = info;
                }
                catch { }
            }

            _byDiskNumber = byNum;
            _byDriveLetter = byLetter;
            _lastRefresh = DateTime.UtcNow;
        }
    }

    private static int QueryDiskNumberForVolume(string driveLetter)
    {
        IntPtr h = CreateFile($@"\\.\{driveLetter}", 0, FILE_SHARE_READ | FILE_SHARE_WRITE, IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero);
        if (h == IntPtr.Zero || h == new IntPtr(-1)) return -1;

        try
        {
            int outSize = 512;
            IntPtr outBuf = Marshal.AllocHGlobal(outSize);
            try
            {
                if (DeviceIoControl(h, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, IntPtr.Zero, 0, outBuf, outSize, out int returned, IntPtr.Zero) && returned >= 16)
                {
                    int extentCount = Marshal.ReadInt32(outBuf, 0);
                    if (extentCount >= 1)
                    {
                        // VOLUME_DISK_EXTENTS: DWORD NumberOfDiskExtents (4) + padding (4) + DISK_EXTENT.DiskNumber (4)
                        return Marshal.ReadInt32(outBuf, 8);
                    }
                }
            }
            finally
            {
                Marshal.FreeHGlobal(outBuf);
            }
        }
        finally
        {
            CloseHandle(h);
        }

        return -1;
    }

    private static PhysicalDiskInfo QueryPhysicalDisk(int diskNumber, bool isRemovableHint)
    {
        var info = new PhysicalDiskInfo
        {
            DiskNumber = diskNumber,
            Model = $"PhysicalDrive{diskNumber}"
        };

        IntPtr h = CreateFile($@"\\.\PhysicalDrive{diskNumber}", 0, FILE_SHARE_READ | FILE_SHARE_WRITE, IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero);
        if (h == IntPtr.Zero || h == new IntPtr(-1))
        {
            info.MediaKind = isRemovableHint ? PhysicalMediaKind.UsbRemovable : PhysicalMediaKind.Unknown;
            return info;
        }

        try
        {
            StorageDeviceDescriptor descriptor = default;

            // 1. StorageDeviceProperty (PropertyId = 0)
            var query = new STORAGE_PROPERTY_QUERY { PropertyId = 0, QueryType = 0 };
            IntPtr inBuf = Marshal.AllocHGlobal(Marshal.SizeOf<STORAGE_PROPERTY_QUERY>());
            IntPtr outBuf = Marshal.AllocHGlobal(1024);
            try
            {
                Marshal.StructureToPtr(query, inBuf, false);
                if (DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, inBuf, Marshal.SizeOf<STORAGE_PROPERTY_QUERY>(), outBuf, 1024, out int returned, IntPtr.Zero)
                    && returned >= Marshal.SizeOf<StorageDeviceDescriptor>())
                {
                    descriptor = Marshal.PtrToStructure<StorageDeviceDescriptor>(outBuf);
                    info.BusType = descriptor.BusType;

                    string vendor = ReadAnsiString(outBuf, descriptor.VendorIdOffset, returned);
                    string product = ReadAnsiString(outBuf, descriptor.ProductIdOffset, returned);
                    string combined = $"{vendor} {product}".Trim();
                    if (!string.IsNullOrWhiteSpace(combined))
                        info.Model = combined;
                }

                // 2. StorageDeviceSeekPenaltyProperty (PropertyId = 7)
                bool? incursSeekPenalty = null;
                var seekQuery = new STORAGE_PROPERTY_QUERY { PropertyId = 7, QueryType = 0 };
                Marshal.StructureToPtr(seekQuery, inBuf, false);
                if (DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, inBuf, Marshal.SizeOf<STORAGE_PROPERTY_QUERY>(), outBuf, 64, out int seekRet, IntPtr.Zero) && seekRet >= 12)
                {
                    // DEVICE_SEEK_PENALTY_DESCRIPTOR: Version(4), Size(4), IncursSeekPenalty(1)
                    incursSeekPenalty = Marshal.ReadByte(outBuf, 8) != 0;
                }

                info.MediaKind = descriptor.Classify(isRemovableHint, incursSeekPenalty, info.Model);
            }
            finally
            {
                Marshal.FreeHGlobal(inBuf);
                Marshal.FreeHGlobal(outBuf);
            }
        }
        finally
        {
            CloseHandle(h);
        }

        return info;
    }

    private static string ReadAnsiString(IntPtr buf, int offset, int maxLen)
    {
        if (offset <= 0 || offset >= maxLen) return string.Empty;
        var sb = new StringBuilder();
        for (int i = offset; i < maxLen; i++)
        {
            byte b = Marshal.ReadByte(buf, i);
            if (b == 0) break;
            if (b >= 32 && b < 127) sb.Append((char)b);
        }
        return sb.ToString().Trim();
    }
}
