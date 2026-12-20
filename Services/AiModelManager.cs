using System;
using System.IO;
using System.Net.Http;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;

namespace SSDGuard.Services;

/// <summary>
/// Manages on-demand downloading, SHA-256 integrity verification, and local cache cleanup
/// for SSDGuard's local ONNX write-behavior model. Never downloads until the user enables Local AI.
/// </summary>
public static class AiModelManager
{
    public const string ModelDisplayName = "SSDGuard-BehaviorNet v1";
    public const string ModelArchitecture = "ONNX MLP (24→64→32→5, FP32)";
    public const string ModelFileName = "ssdguard_classifier.onnx";
    public const long ExpectedSizeBytes = 15913;
    public const string ExpectedSha256 = "1806a8bcdae07c00d51ea1f793a28e91ae9e9d65fcd03725e145ebc39e74248b";

    private static readonly string[] DownloadUrls =
    [
        "https://github.com/coco08086/SSDGuard/releases/latest/download/ssdguard_classifier.onnx",
        "https://raw.githubusercontent.com/coco08086/SSDGuard/main/Assets/ssdguard_classifier.onnx"
    ];

    private static readonly HttpClient Http = CreateHttpClient();

    private static HttpClient CreateHttpClient()
    {
        var client = new HttpClient { Timeout = TimeSpan.FromSeconds(25) };
        client.DefaultRequestHeaders.UserAgent.ParseAdd("SSDGuard-ModelDownloader/1.6");
        return client;
    }

    public static string GetModelsDirectory()
    {
        return Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "SSDGuard",
            "models");
    }

    public static string GetLocalModelPath()
    {
        return Path.Combine(GetModelsDirectory(), ModelFileName);
    }

    public static bool IsModelDownloaded(string? path = null)
    {
        string target = string.IsNullOrWhiteSpace(path) ? GetLocalModelPath() : path;
        try
        {
            if (!File.Exists(target)) return false;
            var fi = new FileInfo(target);
            if (fi.Length < 1024) return false;
            return VerifyFileSha256(target);
        }
        catch
        {
            return false;
        }
    }

    public static bool VerifyBytesSha256(byte[] data)
    {
        if (data == null || data.Length == 0) return false;
        string actual = Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();
        return string.Equals(actual, ExpectedSha256, StringComparison.OrdinalIgnoreCase);
    }

    public static bool VerifyFileSha256(string filePath)
    {
        try
        {
            if (!File.Exists(filePath)) return false;
            byte[] data = File.ReadAllBytes(filePath);
            return VerifyBytesSha256(data);
        }
        catch
        {
            return false;
        }
    }

    public static async Task<(bool Success, string? LocalPath, string? ErrorMessage)> EnsureModelDownloadedAsync(
        IProgress<int>? progress = null,
        CancellationToken ct = default)
    {
        string destPath = GetLocalModelPath();
        if (IsModelDownloaded(destPath))
        {
            progress?.Report(100);
            return (true, destPath, null);
        }

        string? lastError = null;
        foreach (string url in DownloadUrls)
        {
            try
            {
                progress?.Report(5);
                using var resp = await Http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct);
                if (!resp.IsSuccessStatusCode)
                {
                    lastError = $"HTTP {(int)resp.StatusCode} ({url})";
                    continue;
                }

                long total = resp.Content.Headers.ContentLength ?? ExpectedSizeBytes;
                using var stream = await resp.Content.ReadAsStreamAsync(ct);
                using var ms = new MemoryStream((int)Math.Max(total, ExpectedSizeBytes));
                byte[] buffer = new byte[8192];
                long readTotal = 0;
                int read;
                while ((read = await stream.ReadAsync(buffer, ct)) > 0)
                {
                    ms.Write(buffer, 0, read);
                    readTotal += read;
                    if (total > 0)
                    {
                        int pct = (int)Math.Clamp(10 + (readTotal * 80L / total), 10, 90);
                        progress?.Report(pct);
                    }
                }

                byte[] bytes = ms.ToArray();
                if (!VerifyBytesSha256(bytes))
                {
                    lastError = "SHA-256 integrity mismatch";
                    continue;
                }

                Directory.CreateDirectory(GetModelsDirectory());
                string tmpPath = destPath + ".tmp";
                await File.WriteAllBytesAsync(tmpPath, bytes, ct);
                File.Move(tmpPath, destPath, overwrite: true);

                progress?.Report(100);
                return (true, destPath, null);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                lastError = ex.Message;
            }
        }

        return (false, null, lastError ?? "Download failed");
    }

    public static bool DeleteLocalModel()
    {
        try
        {
            string path = GetLocalModelPath();
            if (File.Exists(path))
                File.Delete(path);
            return true;
        }
        catch
        {
            return false;
        }
    }
}
