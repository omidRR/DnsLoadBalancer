using System.Collections.Generic;

namespace DnsLoadBalancer.Models;

/// <summary>Configuration for a single domain and its associated IP list file.</summary>
public sealed class DomainConfig
{
    public string Name { get; set; } = "";
    public string IpListFilePath { get; set; } = "";
    public string? TlsCheckDomain { get; set; }
    public string? WsCheckDomain { get; set; }
    public string? WsCheckPath { get; set; }
}

public sealed class DnsLoadBalancerOptions
{
    public int DnsPort { get; set; } = 53;

    public string DnsBindAddress { get; set; } = "0.0.0.0";

    public int TlsCheckIntervalSeconds { get; set; } = 26;

    public int ConnectTimeoutMs { get; set; } = 3000;

    public int TlsTimeoutMs { get; set; } = 6000;

    public int UploadTestSizeKB { get; set; } = 500;

    public int TlsPort { get; set; } = 443;

    public int MaxConcurrentChecks { get; set; } = 10;

    public int MaxHealthyIpsTarget { get; set; }

    public int MaxAnswerCount { get; set; } = 3;

    public uint ResponseTtlSeconds { get; set; } = 60u;

    /// <summary>Stage 1 SNI/Host for fast TLS + DPI Upload pre-filter.</summary>
    public string TlsCheckDomain { get; set; } = "cloudflare.com";

    /// <summary>Stage 2 SNI/Host for real WebSocket 101/503 verification (only runs on Stage 1 survivors). Empty = use TlsCheckDomain.</summary>
    public string WsCheckDomain { get; set; } = "";

    /// <summary>Stage 2 WebSocket path (e.g. "/ws"). Empty = disable WS check.</summary>
    public string WsCheckPath { get; set; } = "";

    /// <summary>Number of consecutive WebSocket probes per candidate IP to catch intermittent 503/drops.</summary>
    public int WsCheckRepeatCount { get; set; } = 3;

    /// <summary>Maximum allowed failed WS probes out of WsCheckRepeatCount (1 = tolerate 1 transient 503/drop out of 3; 0 = strict, all must return 101).</summary>
    public int WsMaxAllowedFailures { get; set; } = 1;

    /// <summary>Maximum allowed latency in milliseconds (0 = no limit).</summary>
    public int MaxLatencyMs { get; set; } = 0;

    /// <summary>Optional Stage 2 download throttle test size in KB (0 = disabled).</summary>
    public int DownloadTestSizeKB { get; set; } = 0;

    /// <summary>Minimum required download speed in KB/s when DownloadTestSizeKB > 0.</summary>
    public int MinDownloadSpeedKBps { get; set; } = 0;

    /// <summary>Domain used for optional download throttle test (default speed.cloudflare.com).</summary>
    public string DownloadTestDomain { get; set; } = "speed.cloudflare.com";

    /// <summary>Optional Cloudflare PoP codes (from CF-RAY) to reject (e.g. ["EVN"]).</summary>
    public List<string> BlockedPops { get; set; } = new();

    /// <summary>Optional Cloudflare PoP whitelist (empty = allow all except BlockedPops).</summary>
    public List<string> AllowedPops { get; set; } = new();

    /// <summary>Auto-quarantine a PoP or /24 subnet for the rest of the cycle after this many HTTP 5xx failures (0 = disabled by default to avoid wiping pools on transient 503s).</summary>
    public int AutoBlock5xxThreshold { get; set; } = 0;

    /// <summary>When true (default), keeps current healthy Active IPs pinned first, re-verifies Standby backups fresh every cycle, and only scans new candidates when Active/Standby need refills.</summary>
    public bool StickyActiveIps { get; set; } = true;

    /// <summary>If false (default), health check failures/passes are grouped into one clean summary block per domain instead of spamming one line per IP.</summary>
    public bool VerboseHealthLogs { get; set; } = false;

    /// <summary>If false, DNS query counts are shown in the cycle summary instead of logging every single query.</summary>
    public bool LogDnsQueries { get; set; } = true;

    public bool ValidateTlsCertificate { get; set; }

    public string RoutingMode { get; set; } = "LowestPing";

    public List<DomainConfig> Domains { get; set; } = new List<DomainConfig>();
}
