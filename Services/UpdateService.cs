using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Reflection;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace SSDGuard.Services;

public class UpdateCheckResult
{
    public bool Success { get; init; }
    public bool HasUpdate { get; init; }
    public string CurrentVersion { get; init; } = string.Empty;
    public string LatestVersion { get; init; } = string.Empty;
    public string ReleaseUrl { get; init; } = string.Empty;
    public string? InstallerDownloadUrl { get; init; }
    public string? InstallerFileName { get; init; }
    public long InstallerSizeBytes { get; init; }
    public string? ChecksumDownloadUrl { get; init; }
    public string ReleaseNotes { get; init; } = string.Empty;
    public string? ErrorMessage { get; init; }
}

/// <summary>
/// Checks GitHub Releases (coco08086/SSDGuard) for newer versions and supports
/// downloading and launching the official Inno Setup installer seamlessly.
/// </summary>
public static class UpdateService
{
    public const string RepoOwner = "coco08086";
    public const string RepoName = "SSDGuard";
    public const string ReleasesPageUrl = $"https://github.com/{RepoOwner}/{RepoName}/releases";
    private const string LatestReleaseApiUrl = $"https://api.github.com/repos/{RepoOwner}/{RepoName}/releases/latest";

    private static readonly HttpClient Http = CreateHttpClient();

    private static HttpClient CreateHttpClient()
    {
        var client = new HttpClient
        {
            Timeout = TimeSpan.FromSeconds(12)
        };
        client.DefaultRequestHeaders.UserAgent.ParseAdd($"SSDGuard/{GetCurrentVersionString()}");
        client.DefaultRequestHeaders.Accept.ParseAdd("application/vnd.github+json");
        return client;
    }

    public static Version GetCurrentVersion()
    {
        var asm = Assembly.GetExecutingAssembly();
        var ver = asm.GetName().Version;
        if (ver == null) return new Version(1, 0, 0);
        return new Version(ver.Major, ver.Minor, Math.Max(0, ver.Build));
    }

    public static string GetCurrentVersionString()
    {
        var v = GetCurrentVersion();
        return $"{v.Major}.{v.Minor}.{v.Build}";
    }

    public static bool TryParseSemanticVersion(string? tagOrVersion, out Version version)
    {
        version = new Version(0, 0, 0);
        if (string.IsNullOrWhiteSpace(tagOrVersion)) return false;

        string cleaned = tagOrVersion.Trim();
        if (cleaned.StartsWith("v", StringComparison.OrdinalIgnoreCase))
            cleaned = cleaned[1..];

        int dashIdx = cleaned.IndexOf('-');
        if (dashIdx > 0) cleaned = cleaned[..dashIdx];

        if (!Version.TryParse(cleaned, out var parsed)) return false;
        version = new Version(parsed.Major, parsed.Minor, Math.Max(0, parsed.Build));
        return true;
    }

    public static bool IsNewerVersion(string latestTag, string currentVersionStr)
    {
        if (!TryParseSemanticVersion(latestTag, out var latest)) return false;
        if (!TryParseSemanticVersion(currentVersionStr, out var current)) return false;
        return latest > current;
    }

    public static async Task<UpdateCheckResult> CheckForUpdatesAsync(CancellationToken ct = default)
    {
        string currentStr = GetCurrentVersionString();
        try
        {
            using var resp = await Http.GetAsync(LatestReleaseApiUrl, ct);
            if (!resp.IsSuccessStatusCode)
            {
                return new UpdateCheckResult
                {
                    Success = false,
                    CurrentVersion = currentStr,
                    ErrorMessage = $"HTTP {(int)resp.StatusCode} ({resp.ReasonPhrase})"
                };
            }

            string json = await resp.Content.ReadAsStringAsync(ct);
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;

            string tag = root.TryGetProperty("tag_name", out var tagProp) ? tagProp.GetString() ?? "" : "";
            string htmlUrl = root.TryGetProperty("html_url", out var urlProp) ? urlProp.GetString() ?? ReleasesPageUrl : ReleasesPageUrl;
            string body = root.TryGetProperty("body", out var bodyProp) ? bodyProp.GetString() ?? "" : "";

            string? installerUrl = null;
            string? installerName = null;
            long installerSize = 0;
            string? checksumUrl = null;

            if (root.TryGetProperty("assets", out var assets) && assets.ValueKind == JsonValueKind.Array)
            {
                foreach (var asset in assets.EnumerateArray())
                {
                    string name = asset.TryGetProperty("name", out var n) ? n.GetString() ?? "" : "";
                    if (installerUrl == null && name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                    {
                        installerName = name;
                        installerUrl = asset.TryGetProperty("browser_download_url", out var dl) ? dl.GetString() : null;
                        installerSize = asset.TryGetProperty("size", out var sz) ? sz.GetInt64() : 0;
                    }
                    else if (name.Equals("SHA256SUMS.txt", StringComparison.OrdinalIgnoreCase))
                    {
                        checksumUrl = asset.TryGetProperty("browser_download_url", out var dl) ? dl.GetString() : null;
                    }
                }
            }

            bool hasUpdate = IsNewerVersion(tag, currentStr);
            string latestClean = tag.TrimStart('v', 'V');

            return new UpdateCheckResult
            {
                Success = true,
                HasUpdate = hasUpdate,
                CurrentVersion = currentStr,
                LatestVersion = latestClean,
                ReleaseUrl = htmlUrl,
                InstallerDownloadUrl = installerUrl,
                InstallerFileName = installerName,
                InstallerSizeBytes = installerSize,
                ChecksumDownloadUrl = checksumUrl,
                ReleaseNotes = body
            };
        }
        catch (Exception ex)
        {
            return new UpdateCheckResult
            {
                Success = false,
                CurrentVersion = currentStr,
                ErrorMessage = ex.Message
            };
        }
    }

    public static async Task<(bool Success, string? LocalInstallerPath, string? Error)> DownloadInstallerAsync(
        UpdateCheckResult update,
        IProgress<int>? progress = null,
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(update.InstallerDownloadUrl))
            return (false, null, "No installer asset found in this release.");

        try
        {
            string tempDir = Path.Combine(Path.GetTempPath(), "SSDGuard-Update");
            Directory.CreateDirectory(tempDir);

            string fileName = string.IsNullOrWhiteSpace(update.InstallerFileName)
                ? $"SSDGuard-Setup-{update.LatestVersion}.exe"
                : update.InstallerFileName;

            string targetPath = Path.Combine(tempDir, fileName);

            using var dlClient = new HttpClient { Timeout = TimeSpan.FromMinutes(3) };
            dlClient.DefaultRequestHeaders.UserAgent.ParseAdd($"SSDGuard/{GetCurrentVersionString()}");

            using var resp = await dlClient.GetAsync(update.InstallerDownloadUrl, HttpCompletionOption.ResponseHeadersRead, ct);
            resp.EnsureSuccessStatusCode();

            long totalBytes = resp.Content.Headers.ContentLength ?? update.InstallerSizeBytes;
            await using var src = await resp.Content.ReadAsStreamAsync(ct);
            await using var dst = new FileStream(targetPath, FileMode.Create, FileAccess.Write, FileShare.None, 81920, useAsync: true);

            byte[] buffer = new byte[81920];
            long readTotal = 0;
            int lastPercent = -1;
            int read;

            while ((read = await src.ReadAsync(buffer, ct)) > 0)
            {
                await dst.WriteAsync(buffer.AsMemory(0, read), ct);
                readTotal += read;
                if (totalBytes > 0)
                {
                    int pct = (int)Math.Clamp((readTotal * 100L) / totalBytes, 0, 100);
                    if (pct != lastPercent)
                    {
                        lastPercent = pct;
                        progress?.Report(pct);
                    }
                }
            }

            progress?.Report(100);
            await dst.DisposeAsync();

            // Verify SHA-256 checksum if SHA256SUMS.txt is provided in the GitHub Release
            if (!string.IsNullOrWhiteSpace(update.ChecksumDownloadUrl))
            {
                var (verified, verifyErr) = await VerifySha256Async(targetPath, fileName, update.ChecksumDownloadUrl, ct);
                if (!verified)
                {
                    try { File.Delete(targetPath); } catch { }
                    return (false, null, verifyErr ?? "SHA-256 checksum mismatch!");
                }
            }

            return (true, targetPath, null);
        }
        catch (Exception ex)
        {
            return (false, null, ex.Message);
        }
    }

    public static async Task<(bool Verified, string? Error)> VerifySha256Async(
        string localFilePath, string expectedFileName, string checksumUrl, CancellationToken ct = default)
    {
        try
        {
            string sumsContent = await Http.GetStringAsync(checksumUrl, ct);
            string? expectedHash = ParseExpectedSha256(sumsContent, expectedFileName);
            if (string.IsNullOrEmpty(expectedHash))
                return (true, null); // Entry not listed for this file

            string actualHash = ComputeFileSha256(localFilePath);
            if (string.Equals(actualHash, expectedHash, StringComparison.OrdinalIgnoreCase))
                return (true, null);

            return (false, $"SHA-256 mismatch (expected {expectedHash[..12]}..., got {actualHash[..12]}...)");
        }
        catch (Exception ex)
        {
            return (false, $"SHA-256 verification error: {ex.Message}");
        }
    }

    public static string ComputeFileSha256(string filePath)
    {
        using var stream = File.OpenRead(filePath);
        byte[] hash = SHA256.HashData(stream);
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    public static string? ParseExpectedSha256(string sha256SumsContent, string fileName)
    {
        foreach (string rawLine in sha256SumsContent.Split('\n'))
        {
            string line = rawLine.Trim();
            if (string.IsNullOrEmpty(line) || line.StartsWith('#')) continue;
            var parts = line.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length >= 2)
            {
                string hash = parts[0].Trim();
                string name = parts[^1].Trim().TrimStart('*');
                if (name.Equals(fileName, StringComparison.OrdinalIgnoreCase) && hash.Length == 64)
                    return hash;
            }
        }
        return null;
    }

    public static bool LaunchInstallerForUpgrade(string installerPath)
    {
        try
        {
            // Small delay via cmd or direct launch; Inno Setup waits briefly for parent exit when we shut down right after
            Process.Start(new ProcessStartInfo
            {
                FileName = installerPath,
                Arguments = "/SILENT /CLOSEAPPLICATIONS /RESTARTAPPLICATIONS",
                UseShellExecute = true
            });
            return true;
        }
        catch
        {
            return false;
        }
    }

    public static void OpenReleasesPage(string? url = null)
    {
        try
        {
            Process.Start(new ProcessStartInfo
            {
                FileName = string.IsNullOrWhiteSpace(url) ? ReleasesPageUrl : url,
                UseShellExecute = true
            });
        }
        catch { }
    }
}
