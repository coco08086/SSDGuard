using System;
using System.Collections.Generic;
using System.Numerics;
using System.Runtime.InteropServices;

namespace SSDGuard.Services;

public class DiskHealthSnapshot
{
    public int DiskNumber { get; init; }
    public string Model { get; init; } = string.Empty;
    public string MediaBadge { get; init; } = string.Empty;
    public string DriveLettersText { get; init; } = string.Empty;
    public bool IsSsd { get; init; }
    public long TotalCapacityBytes { get; init; }
    public long FreeSpaceBytes { get; init; }

    // SMART / NVMe telemetry
    public bool SmartAvailable { get; set; }
    public string SmartNote { get; set; } = string.Empty;
    public int? TemperatureC { get; set; }
    public int? RemainingHealthPercent { get; set; }
    public int? AvailableSparePercent { get; set; }
    public double? TotalWrittenTB { get; set; }
    public double? TotalReadTB { get; set; }
    public long? PowerOnHours { get; set; }
    public long? UnsafeShutdowns { get; set; }
    public bool HasCriticalWarning { get; set; }
}

/// <summary>
/// Reads NVMe SMART/Health Log Page (0x02) directly via Win32 IOCTL_STORAGE_QUERY_PROPERTY
/// (StorageDeviceProtocolSpecificProperty), with SATA SMART attribute fallback.
/// </summary>
public static class SmartHealthService
{
    private const uint GENERIC_READ = 0x80000000;
    private const uint GENERIC_WRITE = 0x40000000;
    private const uint FILE_SHARE_READ = 0x00000001;
    private const uint FILE_SHARE_WRITE = 0x00000002;
    private const uint OPEN_EXISTING = 3;
    private const uint IOCTL_STORAGE_QUERY_PROPERTY = 0x002D1400;
    private const uint SMART_RCV_DRIVE_DATA = 0x0007C088;

    private const int StorageDeviceProtocolSpecificProperty = 49;
    private const int PropertyStandardQuery = 0;
    private const int ProtocolTypeNvme = 3;
    private const int NVMeDataTypeLogPage = 2;
    private const int NVMeLogPageHealthInfo = 0x02;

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

    public static List<DiskHealthSnapshot> QueryAllDisks(bool forceTopologyRefresh = false)
    {
        var disks = DiskTopologyService.GetDisks(forceTopologyRefresh);
        var results = new List<DiskHealthSnapshot>();

        foreach (var d in disks)
        {
            var snap = new DiskHealthSnapshot
            {
                DiskNumber = d.DiskNumber,
                Model = d.Model,
                MediaBadge = d.MediaBadge,
                DriveLettersText = string.Join(", ", d.DriveLetters),
                IsSsd = d.IsSsd,
                TotalCapacityBytes = d.TotalCapacityBytes,
                FreeSpaceBytes = d.FreeSpaceBytes
            };

            if (!TryReadNvmeSmart(d.DiskNumber, snap))
            {
                if (!TryReadSataSmart(d.DiskNumber, snap))
                {
                    snap.SmartAvailable = false;
                    snap.SmartNote = Native.Win32ProcessApi.IsRunningAsAdministrator()
                        ? LocalizationService.T("SmartUnavailable")
                        : LocalizationService.T("SmartNeedAdmin");
                }
            }

            results.Add(snap);
        }

        return results;
    }

    private static bool TryReadNvmeSmart(int diskNumber, DiskHealthSnapshot target)
    {
        IntPtr h = CreateFile($@"\\.\PhysicalDrive{diskNumber}", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero);
        if (h == IntPtr.Zero || h == new IntPtr(-1))
        {
            // Fallback to read-only handle
            h = CreateFile($@"\\.\PhysicalDrive{diskNumber}", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero);
            if (h == IntPtr.Zero || h == new IntPtr(-1)) return false;
        }

        try
        {
            // Buffer layout:
            // STORAGE_PROPERTY_QUERY (8 bytes header) + STORAGE_PROTOCOL_SPECIFIC_DATA (40 bytes) + 512 bytes log data
            const int headerSize = 8;
            const int protocolStructSize = 40;
            const int logDataSize = 512;
            int totalSize = headerSize + protocolStructSize + logDataSize;

            IntPtr buf = Marshal.AllocHGlobal(totalSize);
            try
            {
                for (int i = 0; i < totalSize; i++) Marshal.WriteByte(buf, i, 0);

                // STORAGE_PROPERTY_QUERY
                Marshal.WriteInt32(buf, 0, StorageDeviceProtocolSpecificProperty);
                Marshal.WriteInt32(buf, 4, PropertyStandardQuery);

                // STORAGE_PROTOCOL_SPECIFIC_DATA starts at offset 8
                Marshal.WriteInt32(buf, 8 + 0, ProtocolTypeNvme);         // ProtocolType
                Marshal.WriteInt32(buf, 8 + 4, NVMeDataTypeLogPage);      // DataType
                Marshal.WriteInt32(buf, 8 + 8, NVMeLogPageHealthInfo);    // ProtocolDataRequestValue (0x02)
                Marshal.WriteInt32(buf, 8 + 12, 0);                       // ProtocolDataRequestSubValue
                Marshal.WriteInt32(buf, 8 + 16, protocolStructSize);      // ProtocolDataOffset (from start of STORAGE_PROTOCOL_SPECIFIC_DATA)
                Marshal.WriteInt32(buf, 8 + 20, logDataSize);             // ProtocolDataLength

                if (!DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, buf, totalSize, buf, totalSize, out int returned, IntPtr.Zero))
                    return false;

                // Output is STORAGE_PROTOCOL_DATA_DESCRIPTOR:
                // Version(4), Size(4), STORAGE_PROTOCOL_SPECIFIC_DATA(40), then 512-byte NVMe SMART log!
                int dataOffset = Marshal.ReadInt32(buf, 8 + 16);
                int dataLength = Marshal.ReadInt32(buf, 8 + 20);
                int logStart = 8 + dataOffset;
                if (dataLength < 160 || logStart + 160 > returned) return false;

                byte[] log = new byte[Math.Min(512, returned - logStart)];
                Marshal.Copy(IntPtr.Add(buf, logStart), log, 0, log.Length);

                byte critWarn = log[0];
                ushort tempKelvin = BitConverter.ToUInt16(log, 1);
                byte availSpare = log[3];
                byte pctUsed = log[5];

                BigInteger dataUnitsRead = ReadUInt128(log, 32);
                BigInteger dataUnitsWritten = ReadUInt128(log, 48);
                BigInteger powerOnHours = ReadUInt128(log, 128);
                BigInteger unsafeShutdowns = ReadUInt128(log, 144);

                // Each NVMe Data Unit = 1000 * 512 bytes = 512,000 bytes
                double writtenTB = ((double)dataUnitsWritten * 512_000.0) / 1_000_000_000_000.0;
                double readTB = ((double)dataUnitsRead * 512_000.0) / 1_000_000_000_000.0;

                target.SmartAvailable = true;
                target.HasCriticalWarning = critWarn != 0;
                if (tempKelvin > 200 && tempKelvin < 420)
                    target.TemperatureC = tempKelvin - 273;
                target.AvailableSparePercent = availSpare;
                target.RemainingHealthPercent = Math.Clamp(100 - pctUsed, 0, 100);
                target.TotalWrittenTB = Math.Round(writtenTB, 2);
                target.TotalReadTB = Math.Round(readTB, 2);
                target.PowerOnHours = (long)BigInteger.Min(powerOnHours, long.MaxValue);
                target.UnsafeShutdowns = (long)BigInteger.Min(unsafeShutdowns, long.MaxValue);
                return true;
            }
            finally
            {
                Marshal.FreeHGlobal(buf);
            }
        }
        finally
        {
            CloseHandle(h);
        }
    }

    private static bool TryReadSataSmart(int diskNumber, DiskHealthSnapshot target)
    {
        IntPtr h = CreateFile($@"\\.\PhysicalDrive{diskNumber}", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero);
        if (h == IntPtr.Zero || h == new IntPtr(-1)) return false;

        try
        {
            // SENDCMDINPARAMS (33 bytes) -> SENDCMDOUTPARAMS (16 + 512 bytes)
            IntPtr inBuf = Marshal.AllocHGlobal(64);
            IntPtr outBuf = Marshal.AllocHGlobal(544);
            try
            {
                for (int i = 0; i < 64; i++) Marshal.WriteByte(inBuf, i, 0);
                for (int i = 0; i < 544; i++) Marshal.WriteByte(outBuf, i, 0);

                Marshal.WriteInt32(inBuf, 0, 512);         // cBufferSize
                Marshal.WriteByte(inBuf, 4, 0xD0);         // bFeaturesReg = READ_ATTRIBUTES
                Marshal.WriteByte(inBuf, 5, 1);            // bSectorCountReg
                Marshal.WriteByte(inBuf, 6, 1);            // bSectorNumberReg
                Marshal.WriteByte(inBuf, 7, 0x4F);         // bCylLowReg = SMART_CYL_LOW
                Marshal.WriteByte(inBuf, 8, 0xC2);         // bCylHighReg = SMART_CYL_HI
                Marshal.WriteByte(inBuf, 9, (byte)(0xA0 | ((diskNumber & 1) << 4)));
                Marshal.WriteByte(inBuf, 10, 0xB0);        // bCommandReg = SMART_CMD
                Marshal.WriteByte(inBuf, 12, (byte)diskNumber);

                if (!DeviceIoControl(h, SMART_RCV_DRIVE_DATA, inBuf, 33, outBuf, 528, out int returned, IntPtr.Zero) || returned < 16 + 362)
                    return false;

                // SMART attributes start at outBuf + 16 + 2 (30 entries × 12 bytes)
                int attrBase = 16 + 2;
                bool foundAny = false;
                for (int i = 0; i < 30; i++)
                {
                    int off = attrBase + i * 12;
                    byte id = Marshal.ReadByte(outBuf, off);
                    if (id == 0) continue;

                    byte currentVal = Marshal.ReadByte(outBuf, off + 3);
                    long rawVal = 0;
                    for (int b = 0; b < 6; b++)
                        rawVal |= ((long)Marshal.ReadByte(outBuf, off + 5 + b)) << (8 * b);

                    switch (id)
                    {
                        case 0xC2: // Temperature
                        case 0xBE:
                            int temp = (int)(rawVal & 0xFF);
                            if (temp > 5 && temp < 110) { target.TemperatureC = temp; foundAny = true; }
                            break;
                        case 0xE7: // SSD Life Left
                        case 0xE9: // Media Wearout Indicator
                        case 0xCA: // Percent Lifetime Remaining
                            if (currentVal <= 100) { target.RemainingHealthPercent = currentVal; foundAny = true; }
                            break;
                        case 0x09: // Power-On Hours
                            target.PowerOnHours = rawVal & 0xFFFFFF;
                            foundAny = true;
                            break;
                        case 0xF1: // Total LBAs Written (often 32 MiB units or 512B; keep approximate only if reasonable)
                            if (rawVal > 0 && rawVal < 10_000_000_000)
                            {
                                foundAny = true;
                            }
                            break;
                    }
                }

                target.SmartAvailable = foundAny;
                return foundAny;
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
    }

    private static BigInteger ReadUInt128(byte[] buf, int offset)
    {
        if (offset + 16 > buf.Length) return BigInteger.Zero;
        byte[] slice = new byte[17]; // extra 0 byte for unsigned positive BigInteger
        Array.Copy(buf, offset, slice, 0, 16);
        return new BigInteger(slice);
    }
}
