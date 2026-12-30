using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text;
using DnsLoadBalancer.Models;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace DnsLoadBalancer.Services;

public sealed class TlsHealthCheckService : BackgroundService
{
    private readonly IpPoolManager _ipPool;
    private readonly DnsLoadBalancerOptions _options;
    private readonly ILogger<TlsHealthCheckService> _logger;
    private readonly List<FileSystemWatcher> _watchers = [];
    private string? _serverPublicIp;

    private readonly record struct HealthCheckOutcome(
        bool Healthy,
        long LatencyMs,
        string Pop,
        string Reason,
        bool Is5xxError = false);

    public TlsHealthCheckService(
        IpPoolManager ipPool,
        IOptions<DnsLoadBalancerOptions> options,
        ILogger<TlsHealthCheckService> logger)
    {
        _ipPool = ipPool;
        _options = options.Value;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            try
            {
                using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(5) };
                _serverPublicIp = (await http.GetStringAsync("https://api.ipify.org", stoppingToken)).Trim();
                _logger.LogInformation("Server Public IP detected as: {Ip}", _serverPublicIp);
            }
            catch
            {
                _logger.LogWarning("Could not detect server public IP for domain verification.");
            }

            foreach (var dc in _options.Domains)
            {
                try
                {
                    _ipPool.AddDomain(dc.Name, dc.IpListFilePath, dc.TlsCheckDomain, dc.WsCheckPath, dc.WsCheckDomain);
                    SetupFileWatcher(dc.Name, Path.GetFullPath(dc.IpListFilePath));
                }
                catch (Exception ex)
                {
                    _logger.LogError(ex, "Failed to initialize domain: {Domain}", dc.Name);
                }
            }

            var sniMode = string.IsNullOrEmpty(_options.TlsCheckDomain)
                ? "per-domain (own SNI)"
                : _options.TlsCheckDomain;
            var wsMode = string.IsNullOrEmpty(_options.WsCheckPath)
                ? "off"
                : $"{(string.IsNullOrEmpty(_options.WsCheckDomain) ? sniMode : _options.WsCheckDomain)}{_options.WsCheckPath} ({Math.Max(1, _options.WsCheckRepeatCount)}x, maxFail={Math.Max(0, _options.WsMaxAllowedFailures)})";
            var popFilter = _options.BlockedPops.Count > 0
                ? $"block=[{string.Join(",", _options.BlockedPops)}]"
                : (_options.AllowedPops.Count > 0 ? $"allow=[{string.Join(",", _options.AllowedPops)}]" : "all");

            _logger.LogInformation(
                "TLS Health Checker started | Stage1 SNI: {SniMode} | Stage2 WS: {WsMode} | PoPs: {Pops} | Sticky: {Sticky} | Auto5xxBreaker: {Breaker} | MaxLat: {MaxLat}ms | DL: {DlKB}KB | Interval: {Sec}s | Domains: {Count}",
                sniMode, wsMode, popFilter, _options.StickyActiveIps, _options.AutoBlock5xxThreshold, _options.MaxLatencyMs, _options.DownloadTestSizeKB, _options.TlsCheckIntervalSeconds, _options.Domains.Count);

            while (!stoppingToken.IsCancellationRequested)
            {
                await RunHealthCheckCycleAsync(stoppingToken);
                try
                {
                    await Task.Delay(TimeSpan.FromSeconds(_options.TlsCheckIntervalSeconds), stoppingToken);
                }
                catch (OperationCanceledException) { break; }
            }
        }
        catch (OperationCanceledException) { /* Normal shutdown */ }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Fatal error in TLS Health Checker");
        }
        finally
        {
            foreach (var w in _watchers)
            {
                try { w.Dispose(); } catch { }
            }
            _logger.LogInformation("TLS Health Checker stopped.");
        }
    }

    private async Task RunHealthCheckCycleAsync(CancellationToken ct)
    {
        try
        {
            var allPools = _ipPool.GetAllPools().ToList();
            int totalIps = allPools.Sum(p => p.GetAllIps().Count);
            if (totalIps == 0)
            {
                _logger.LogWarning("No IPs loaded across all domains — skipping health check.");
                return;
            }

            _logger.LogInformation("========== Health Check Cycle | {Domains} domains | {Total} IPs ==========",
                allPools.Count, totalIps);

            var sw = Stopwatch.StartNew();
            var allTasks = new List<Task>();
            bool verbose = _options.VerboseHealthLogs;

            var staticBlockedPops = new HashSet<string>(
                _options.BlockedPops.Where(p => !string.IsNullOrWhiteSpace(p)).Select(p => p.Trim()),
                StringComparer.OrdinalIgnoreCase);
            var allowedPops = new HashSet<string>(
                _options.AllowedPops.Where(p => !string.IsNullOrWhiteSpace(p)).Select(p => p.Trim()),
                StringComparer.OrdinalIgnoreCase);

            int auto5xxThreshold = _options.AutoBlock5xxThreshold;
            var allAutoBlockedPops = new ConcurrentDictionary<string, byte>(StringComparer.OrdinalIgnoreCase);

            foreach (var pool in allPools)
            {
                allTasks.Add(Task.Run(async () =>
                {
                    var poolSw = Stopwatch.StartNew();
                    using var semaphore = new SemaphoreSlim(Math.Max(1, _options.MaxConcurrentChecks));
                    int healthyCount = 0;
                    int testedCount = 0;
                    int failedCount = 0;
                    int skippedCount = 0;
                    int targetCount = _options.MaxHealthyIpsTarget;
                    var poolTasks = new List<Task>();

                    // Per-pool PoP & /24 subnet 5xx tracker (never cross-contaminates across domains)
                    var pop5xxCounts = new ConcurrentDictionary<string, int>(StringComparer.OrdinalIgnoreCase);
                    var autoBlockedPops = new ConcurrentDictionary<string, byte>(StringComparer.OrdinalIgnoreCase);
                    var subnet5xxCounts = new ConcurrentDictionary<string, int>(StringComparer.Ordinal);
                    var autoBlockedSubnets = new ConcurrentDictionary<string, byte>(StringComparer.Ordinal);
                    var failReasons = new ConcurrentDictionary<string, int>(StringComparer.Ordinal);
                    var passedInCycle = new ConcurrentDictionary<string, (string Pop, string Subnet, long LatencyMs)>(StringComparer.Ordinal);
                    var evictedActive = new ConcurrentDictionary<string, string>(StringComparer.Ordinal);
                    int warmStartLogged = 0;

                    int activeTarget = Math.Max(1, _options.MaxAnswerCount);
                    var previousHealthySnap = pool.GetHealthySnapshot();
                    var prevActiveIps = previousHealthySnap.Take(activeTarget).Select(x => x.IpString).ToList();
                    var prevActiveSet = new HashSet<string>(prevActiveIps, StringComparer.Ordinal);
                    var prevStandbyIps = previousHealthySnap.Skip(activeTarget).Select(x => x.IpString).ToList();
                    var prevStandbySet = new HashSet<string>(prevStandbyIps, StringComparer.Ordinal);

                    var stage1Domain = !string.IsNullOrWhiteSpace(pool.TlsCheckDomainOverride)
                        ? pool.TlsCheckDomainOverride!.Trim()
                        : (string.IsNullOrEmpty(_options.TlsCheckDomain) ? pool.Domain : _options.TlsCheckDomain.Trim());

                    var wsCheckPath = (pool.WsCheckPathOverride ?? _options.WsCheckPath ?? "").Trim();
                    var wsCheckDomain = !string.IsNullOrWhiteSpace(pool.WsCheckDomainOverride)
                        ? pool.WsCheckDomainOverride!.Trim()
                        : (!string.IsNullOrWhiteSpace(_options.WsCheckDomain) ? _options.WsCheckDomain.Trim() : stage1Domain);

                    void PurgeQuarantinedPopOnly(string badPop)
                    {
                        if (string.IsNullOrEmpty(badPop)) return;
                        foreach (var kv in passedInCycle)
                        {
                            // Never purge IPs from other PoPs that merely share an anycast /24 subnet!
                            // Also never purge if doing so would wipe out the entire pool.
                            if (Volatile.Read(ref healthyCount) <= Math.Max(1, _options.MaxAnswerCount))
                                return;

                            if (kv.Value.Pop.Equals(badPop, StringComparison.OrdinalIgnoreCase) &&
                                passedInCycle.TryRemove(kv.Key, out _))
                            {
                                pool.UpdateHealth(kv.Key, false, long.MaxValue, kv.Value.Pop);
                                Interlocked.Decrement(ref healthyCount);
                                Interlocked.Increment(ref failedCount);
                                failReasons.AddOrUpdate($"Purged ({kv.Value.Pop})", 1, (_, c) => c + 1);
                            }
                        }
                    }

                    async Task ProbeSingleIpAsync(string ipString, string subnet24)
                    {
                        try
                        {
                            Interlocked.Increment(ref testedCount);
                            var outcome = await PerformTwoStageHealthCheckAsync(
                                ipString,
                                stage1Domain,
                                wsCheckDomain,
                                wsCheckPath,
                                staticBlockedPops,
                                autoBlockedPops,
                                allowedPops,
                                ct);

                            if (outcome.Is5xxError && auto5xxThreshold > 0)
                            {
                                if (!string.IsNullOrEmpty(outcome.Pop))
                                {
                                    int popErrs = pop5xxCounts.AddOrUpdate(outcome.Pop, 1, (_, c) => c + 1);
                                    if (popErrs >= auto5xxThreshold && autoBlockedPops.TryAdd(outcome.Pop, 1))
                                    {
                                        allAutoBlockedPops.TryAdd(outcome.Pop, 1);
                                        _logger.LogWarning(
                                            "[CircuitBreaker] [{Domain}] PoP={Pop} hit {Count}x HTTP 5xx -> auto-quarantined for this cycle!",
                                            pool.Domain, outcome.Pop, popErrs);
                                        PurgeQuarantinedPopOnly(outcome.Pop);
                                    }
                                }

                                int subErrs = subnet5xxCounts.AddOrUpdate(subnet24, 1, (_, c) => c + 1);
                                if (subErrs >= auto5xxThreshold && autoBlockedSubnets.TryAdd(subnet24, 1))
                                {
                                    _logger.LogWarning(
                                        "[CircuitBreaker] [{Domain}] Subnet {Subnet}.0/24 hit {Count}x HTTP 5xx -> skipping rest of subnet!",
                                        pool.Domain, subnet24, subErrs);
                                }
                            }

                            bool quarantinedAfterCheck = auto5xxThreshold > 0 &&
                                !string.IsNullOrEmpty(outcome.Pop) && autoBlockedPops.ContainsKey(outcome.Pop);

                            if (outcome.Healthy && !quarantinedAfterCheck)
                            {
                                pool.UpdateHealth(ipString, true, outcome.LatencyMs, outcome.Pop);
                                passedInCycle[ipString] = (outcome.Pop, subnet24, outcome.LatencyMs);
                                int nowHealthy = Interlocked.Increment(ref healthyCount);

                                if (verbose)
                                {
                                    string popTag = string.IsNullOrEmpty(outcome.Pop) ? "" : $" | PoP={outcome.Pop}";
                                    _logger.LogInformation("  OK    [{Domain}] {Ip} ({Ms}ms{PopTag}) {Reason}",
                                        pool.Domain, ipString, outcome.LatencyMs, popTag, outcome.Reason);
                                }

                                // Instant warm-start: publish immediately starting from the very 1st healthy IP
                                // (and progressively up to activeTarget), then replace with the full ranked set at cycle end.
                                if (prevActiveIps.Count == 0 && pool.HealthyCount < activeTarget)
                                {
                                    pool.RefreshHealthyList(_logger, _options.RoutingMode, logSummary: false);
                                    if (pool.HealthyCount > 0 && Interlocked.CompareExchange(ref warmStartLogged, 1, 0) == 0)
                                    {
                                        string popTag = string.IsNullOrEmpty(outcome.Pop) ? $"{outcome.LatencyMs}ms" : $"{outcome.Pop}/{outcome.LatencyMs}ms";
                                        _logger.LogInformation("  [WarmStart] [{Domain}] Serving immediately with {Ip} ({PopTag}) while scanning full pool...",
                                            pool.Domain, ipString, popTag);
                                    }
                                }
                            }
                            else
                            {
                                pool.UpdateHealth(ipString, false, long.MaxValue, outcome.Pop);
                                Interlocked.Increment(ref failedCount);
                                string reason = quarantinedAfterCheck
                                    ? $"Quarantined ({outcome.Pop})"
                                    : NormalizeFailReason(outcome.Reason, outcome.Pop);
                                failReasons.AddOrUpdate(reason, 1, (_, c) => c + 1);

                                if (prevActiveSet.Contains(ipString))
                                    evictedActive[ipString] = reason;

                                if (verbose)
                                {
                                    string popTag = string.IsNullOrEmpty(outcome.Pop) ? "" : $" | PoP={outcome.Pop}";
                                    _logger.LogWarning("  FAIL  [{Domain}] {Ip}{PopTag} — {Reason}",
                                        pool.Domain, ipString, popTag, outcome.Reason);
                                }
                            }
                        }
                        catch (OperationCanceledException) { /* Shutdown */ }
                        catch (Exception ex)
                        {
                            Interlocked.Increment(ref failedCount);
                            failReasons.AddOrUpdate($"Error ({ex.GetType().Name})", 1, (_, c) => c + 1);
                            pool.UpdateHealth(ipString, false, -1);
                            if (prevActiveSet.Contains(ipString))
                                evictedActive[ipString] = ex.GetType().Name;
                        }
                    }

                    // Build ordered scan plan:
                    // Phase 1: Re-verify Active IPs first (sticky!)
                    // Phase 2: Re-verify Standby IPs fresh so we never promote a dirty backup
                    // Phase 3: Scan remaining candidates using rolling cursor ONLY if targetCount isn't filled yet
                    var allPoolIps = pool.GetAllIps();
                    var orderedNewCandidates = new List<ServerIpInfo>();
                    if (allPoolIps.Count > 0)
                    {
                        int startIdx = _options.StickyActiveIps
                            ? Math.Clamp(pool.ScanCursor, 0, Math.Max(0, allPoolIps.Count - 1))
                            : 0;
                        for (int offset = 0; offset < allPoolIps.Count; offset++)
                        {
                            var cand = allPoolIps[(startIdx + offset) % allPoolIps.Count];
                            if (_options.StickyActiveIps &&
                                (prevActiveSet.Contains(cand.IpString) || prevStandbySet.Contains(cand.IpString)))
                                continue;
                            orderedNewCandidates.Add(cand);
                        }
                    }

                    var newWinners = new ConcurrentQueue<string>();

                    // Run Phase 1 (Active) + Phase 2 (Standby) FIRST when sticky mode is enabled
                    if (_options.StickyActiveIps && (prevActiveIps.Count > 0 || prevStandbyIps.Count > 0))
                    {
                        var pinnedToVerify = prevActiveIps.Concat(prevStandbyIps).Distinct(StringComparer.Ordinal).ToList();
                        var pinnedTasks = new List<Task>(pinnedToVerify.Count);
                        foreach (var ipStr in pinnedToVerify)
                        {
                            await semaphore.WaitAsync(ct);
                            string s24 = GetSubnet24(ipStr);
                            pinnedTasks.Add(Task.Run(async () =>
                            {
                                try { await ProbeSingleIpAsync(ipStr, s24); }
                                finally { semaphore.Release(); }
                            }, ct));
                        }
                        await Task.WhenAll(pinnedTasks);
                    }

                    // Phase 3: Only scan new candidates if we still need more healthy IPs to fill Active + Standby buffer
                    int neededAfterPinned = targetCount > 0 ? Math.Max(0, targetCount - Volatile.Read(ref healthyCount)) : orderedNewCandidates.Count;
                    int nextCursorOffset = 0;
                    if (neededAfterPinned > 0)
                    {
                        foreach (var ipInfo in orderedNewCandidates)
                        {
                            if (targetCount > 0 && Volatile.Read(ref healthyCount) >= targetCount)
                            {
                                pool.UpdateHealth(ipInfo.IpString, false, long.MaxValue);
                                break;
                            }

                            nextCursorOffset++;
                            string subnet24 = GetSubnet24(ipInfo.IpString);
                            if (auto5xxThreshold > 0 && autoBlockedSubnets.ContainsKey(subnet24))
                            {
                                pool.UpdateHealth(ipInfo.IpString, false, long.MaxValue);
                                Interlocked.Increment(ref skippedCount);
                                continue;
                            }

                            await semaphore.WaitAsync(ct);

                            if ((targetCount > 0 && Volatile.Read(ref healthyCount) >= targetCount) ||
                                (auto5xxThreshold > 0 && autoBlockedSubnets.ContainsKey(subnet24)))
                            {
                                semaphore.Release();
                                pool.UpdateHealth(ipInfo.IpString, false, long.MaxValue);
                                if (auto5xxThreshold > 0 && autoBlockedSubnets.ContainsKey(subnet24))
                                    Interlocked.Increment(ref skippedCount);
                                continue;
                            }

                            poolTasks.Add(Task.Run(async () =>
                            {
                                try
                                {
                                    await ProbeSingleIpAsync(ipInfo.IpString, subnet24);
                                    if (passedInCycle.ContainsKey(ipInfo.IpString))
                                        newWinners.Enqueue(ipInfo.IpString);
                                }
                                finally { semaphore.Release(); }
                            }, ct));
                        }

                        await Task.WhenAll(poolTasks);

                        if (_options.StickyActiveIps && allPoolIps.Count > 0)
                        {
                            pool.ScanCursor = (pool.ScanCursor + nextCursorOffset) % allPoolIps.Count;
                        }
                    }

                    if (auto5xxThreshold > 0 && !autoBlockedPops.IsEmpty)
                    {
                        foreach (var badPop in autoBlockedPops.Keys)
                            PurgeQuarantinedPopOnly(badPop);
                    }

                    if (_options.StickyActiveIps)
                    {
                        // Build deterministic sticky ordering:
                        // 1) Kept Active IPs (in exact previous slot order — zero flap!)
                        // 2) Freshly verified Standby IPs (in exact standby order)
                        // 3) Newly discovered healthy IPs (ordered by file index or latency)
                        var keptActive = prevActiveIps.Where(ip => passedInCycle.ContainsKey(ip)).ToList();
                        var verifiedStandby = prevStandbyIps.Where(ip => passedInCycle.ContainsKey(ip)).ToList();
                        var newList = newWinners
                            .Distinct(StringComparer.Ordinal)
                            .Where(ip => passedInCycle.ContainsKey(ip) && !prevActiveSet.Contains(ip) && !prevStandbySet.Contains(ip))
                            .ToList();

                        // On cold start, pick the best ranked IPs to replace the temporary warm-start IP(s)
                        if (prevActiveIps.Count == 0 && newList.Count > 1)
                        {
                            var idxMap = allPoolIps.ToDictionary(x => x.IpString, x => x.OriginalIndex, StringComparer.Ordinal);
                            newList = _options.RoutingMode.Equals("Sequential", StringComparison.OrdinalIgnoreCase)
                                ? newList.OrderBy(ip => idxMap.GetValueOrDefault(ip, int.MaxValue)).ToList()
                                : newList.OrderBy(ip => passedInCycle[ip].LatencyMs).ToList();
                        }

                        var orderedFinal = keptActive.Concat(verifiedStandby).Concat(newList).ToList();
                        pool.CommitStickyHealthyList(_logger, orderedFinal, _options.RoutingMode, activeTarget);
                    }
                    else
                    {
                        pool.RefreshHealthyList(_logger, _options.RoutingMode, logSummary: false);
                    }

                    poolSw.Stop();

                    // Build ONE clean grouped summary block for this domain
                    var healthySnap = pool.GetHealthySnapshot();
                    long qCount = pool.TakeQueryCount();
                    var activeSnap = healthySnap.Take(activeTarget).ToList();
                    int standbyCount = Math.Max(0, healthySnap.Count - activeSnap.Count);

                    var topQueue = activeSnap
                        .Select(x =>
                        {
                            string state = prevActiveSet.Contains(x.IpString) ? "kept" : (prevStandbySet.Contains(x.IpString) ? "promoted" : "new");
                            string popPart = string.IsNullOrEmpty(x.Pop) ? $"{x.LatencyMs}ms" : $"{x.Pop}/{x.LatencyMs}ms";
                            return _options.StickyActiveIps ? $"{x.IpString} ({popPart}, {state})" : $"{x.IpString} ({popPart})";
                        })
                        .ToList();

                    var popBreakdown = healthySnap
                        .Where(x => !string.IsNullOrEmpty(x.Pop))
                        .GroupBy(x => x.Pop)
                        .OrderByDescending(g => g.Count())
                        .Select(g => $"{g.Key}={g.Count()}")
                        .ToList();
                    var failSummary = failReasons
                        .OrderByDescending(kv => kv.Value)
                        .Select(kv => $"{kv.Key}: {kv.Value}")
                        .ToList();
                    var evictedSummary = evictedActive
                        .Select(kv => $"{kv.Key} ({kv.Value})")
                        .ToList();

                    var sb = new StringBuilder();
                    sb.AppendLine($"[{pool.Domain}] Scan Summary ({poolSw.ElapsedMilliseconds / 1000.0:F1}s)");
                    sb.AppendLine($"  Healthy : {healthySnap.Count}/{pool.TotalCount} (Standby: {standbyCount}) | Tested: {testedCount} | Failed: {failedCount}" +
                                  (skippedCount > 0 ? $" | Skipped(5xx): {skippedCount}" : "") +
                                  (qCount > 0 ? $" | DNS Queries: {qCount}" : ""));
                    sb.AppendLine($"  Active  : {(topQueue.Count > 0 ? string.Join(", ", topQueue) : "NONE")}");
                    if (evictedSummary.Count > 0)
                        sb.AppendLine($"  Evicted : {string.Join(", ", evictedSummary)}");
                    if (popBreakdown.Count > 0)
                        sb.AppendLine($"  PoPs    : {string.Join(", ", popBreakdown)}");
                    if (failSummary.Count > 0)
                        sb.Append($"  Failed  : {string.Join(" | ", failSummary)}");

                    if (healthySnap.Count == 0)
                        _logger.LogWarning("{Summary}", sb.ToString().TrimEnd());
                    else
                        _logger.LogInformation("{Summary}", sb.ToString().TrimEnd());
                }, ct));
            }

            try { await Task.WhenAll(allTasks); }
            catch (OperationCanceledException) { return; }
            catch { /* Individual task errors already logged */ }

            // Verify Domain DNS Status (compact 1-line check)
            foreach (var pool in allPools)
            {
                try
                {
                    var hostEntry = await System.Net.Dns.GetHostEntryAsync(pool.Domain, ct);
                    var resolvedIps = hostEntry.AddressList.Select(a => a.ToString()).ToList();

                    var poolIps = pool.GetAllIps().Select(x => x.IpString).ToHashSet();
                    bool isDelegatedToUs = resolvedIps.Any(ip => poolIps.Contains(ip));
                    bool isServerIp = _serverPublicIp != null && resolvedIps.Contains(_serverPublicIp);
                    bool isCloudflareProxy = resolvedIps.Any(ip => ip.StartsWith("104.") || ip.StartsWith("172.6"));

                    if (isDelegatedToUs)
                        _logger.LogInformation("  [DNS Check] {Domain}: OK -> {Ips}", pool.Domain, string.Join(", ", resolvedIps));
                    else if (isCloudflareProxy)
                        _logger.LogWarning("  [DNS Check] {Domain}: WARN — Cloudflare Proxy is ON!", pool.Domain);
                    else if (isServerIp)
                        _logger.LogWarning("  [DNS Check] {Domain}: WARN — A record points to server IP instead of NS!", pool.Domain);
                    else
                        _logger.LogWarning("  [DNS Check] {Domain}: WARN — Not delegated (Resolves to: {Ips})", pool.Domain, string.Join(", ", resolvedIps));
                }
                catch
                {
                    _logger.LogWarning("  [DNS Check] {Domain}: WARN — Could not resolve in public DNS.", pool.Domain);
                }
            }

            sw.Stop();
            int totalHealthy = allPools.Sum(p => p.HealthyCount);
            string breakerNote = allAutoBlockedPops.IsEmpty ? "" : $" | AutoBlockedPoPs=[{string.Join(",", allAutoBlockedPops.Keys)}]";
            _logger.LogInformation("========== Cycle Done in {Sec:F1}s | Total Healthy: {Healthy}/{Total}{Breaker} ==========",
                sw.ElapsedMilliseconds / 1000.0, totalHealthy, totalIps, breakerNote);
        }
        catch (OperationCanceledException) { /* Normal shutdown */ }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error during health check cycle");
        }
    }

    private async Task<HealthCheckOutcome> PerformTwoStageHealthCheckAsync(
        string ip,
        string stage1Domain,
        string wsCheckDomain,
        string wsCheckPath,
        HashSet<string> staticBlockedPops,
        ConcurrentDictionary<string, byte> autoBlockedPops,
        HashSet<string> allowedPops,
        CancellationToken ct)
    {
        int port = _options.TlsPort;
        int timeoutMs = Math.Max(1000, _options.TlsTimeoutMs);
        int effectiveConnectMs = _options.ConnectTimeoutMs > 0 ? Math.Min(_options.ConnectTimeoutMs, timeoutMs) : timeoutMs;
        bool validateCert = _options.ValidateTlsCertificate;
        int uploadSizeKB = _options.UploadTestSizeKB;
        int maxLatencyMs = _options.MaxLatencyMs;

        string detectedPop = "";
        long stage1LatencyMs = -1;

        // =========================================================================
        // STAGE 1: Fast Pre-Filter (TCP + TLS + DPI Upload + PoP check on stage1Domain)
        // =========================================================================
        try
        {
            using var totalCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            totalCts.CancelAfter(timeoutMs);

            using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(totalCts.Token);
            connectCts.CancelAfter(effectiveConnectMs);

            using var tcpClient = new TcpClient { SendBufferSize = 65536 };
            var sw = Stopwatch.StartNew();

            await tcpClient.ConnectAsync(ip, port, connectCts.Token);

            string sniHost = stage1Domain.TrimEnd('.');
            using var sslStream = validateCert
                ? new SslStream(tcpClient.GetStream())
                : new SslStream(tcpClient.GetStream(), false, (_, _, _, _) => true);

            await sslStream.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = sniHost,
                EnabledSslProtocols = SslProtocols.None,
                ApplicationProtocols = [SslApplicationProtocol.Http11]
            }, connectCts.Token);

            if (uploadSizeKB > 0)
            {
                int totalBytes = uploadSizeKB * 1024;
                var bodyData = new byte[totalBytes];
                Random.Shared.NextBytes(bodyData);

                var header =
                    $"POST /cdn-cgi/trace HTTP/1.1\r\n" +
                    $"Host: {stage1Domain}\r\n" +
                    "Content-Type: application/octet-stream\r\n" +
                    $"Content-Length: {totalBytes}\r\n" +
                    "Connection: close\r\n\r\n";
                await sslStream.WriteAsync(Encoding.ASCII.GetBytes(header), totalCts.Token);

                var uploadSw = Stopwatch.StartNew();
                const int chunkSize = 16384;
                int sent = 0;
                while (sent < totalBytes)
                {
                    int remaining = Math.Min(chunkSize, totalBytes - sent);
                    await sslStream.WriteAsync(bodyData.AsMemory(sent, remaining), totalCts.Token);
                    sent += remaining;
                }
                await sslStream.FlushAsync(totalCts.Token);

                var buffer = new byte[2048];
                int bytesRead = await sslStream.ReadAsync(buffer, totalCts.Token);
                uploadSw.Stop();
                sw.Stop();

                if (bytesRead == 0)
                    return new HealthCheckOutcome(false, -1, "", "Stage1 upload EOF (possible DPI blackhole)");

                var respText = Encoding.ASCII.GetString(buffer, 0, bytesRead);
                int statusCode = ParseHttpStatusCode(respText);
                detectedPop = ParseCfRayPop(respText);

                if (statusCode <= 0)
                    return new HealthCheckOutcome(false, -1, detectedPop, "Stage1 invalid HTTP response");
                if (statusCode >= 500)
                    return new HealthCheckOutcome(false, -1, detectedPop, $"Stage1 HTTP {statusCode}", Is5xxError: true);

                stage1LatencyMs = uploadSw.ElapsedMilliseconds;
            }
            else
            {
                sw.Stop();
                stage1LatencyMs = sw.ElapsedMilliseconds;
            }
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return new HealthCheckOutcome(false, -1, "", $"Stage1 timeout ({timeoutMs}ms)");
        }
        catch (Exception ex)
        {
            return new HealthCheckOutcome(false, -1, "", $"Stage1 error: {ex.GetType().Name}");
        }

        if (!IsPopAllowed(detectedPop, staticBlockedPops, autoBlockedPops, allowedPops, out string popErr))
            return new HealthCheckOutcome(false, -1, detectedPop, popErr);

        // =========================================================================
        // STAGE 2A: Optional Download Throttle Check
        // =========================================================================
        string dlDetail = "";
        if (_options.DownloadTestSizeKB > 0)
        {
            var dlOutcome = await RunDownloadCheckAsync(
                ip, port, _options.DownloadTestDomain, _options.DownloadTestSizeKB,
                _options.MinDownloadSpeedKBps, effectiveConnectMs, timeoutMs, validateCert, ct);

            if (!string.IsNullOrEmpty(dlOutcome.Pop)) detectedPop = dlOutcome.Pop;
            if (!dlOutcome.Healthy)
                return new HealthCheckOutcome(false, -1, detectedPop, dlOutcome.Reason, dlOutcome.Is5xxError);

            if (!IsPopAllowed(detectedPop, staticBlockedPops, autoBlockedPops, allowedPops, out string dlPopErr))
                return new HealthCheckOutcome(false, -1, detectedPop, dlPopErr);

            dlDetail = dlOutcome.Reason;
        }

        // =========================================================================
        // STAGE 2B: Multi-Probe Real WebSocket 101/503 Check (ONLY on Stage 1 winners!)
        // =========================================================================
        if (!string.IsNullOrWhiteSpace(wsCheckPath))
        {
            int repeats = Math.Clamp(_options.WsCheckRepeatCount <= 0 ? 3 : _options.WsCheckRepeatCount, 1, 10);
            int maxFails = Math.Clamp(_options.WsMaxAllowedFailures, 0, repeats - 1);
            string path = wsCheckPath.StartsWith('/') ? wsCheckPath : "/" + wsCheckPath;

            int okCount = 0;
            int failCount = 0;
            bool saw5xx = false;
            long totalWsMs = 0;
            string lastFailReason = "";

            for (int i = 1; i <= repeats; i++)
            {
                ct.ThrowIfCancellationRequested();
                var wsProbe = await RunSingleWsProbeAsync(
                    ip, port, wsCheckDomain, path, effectiveConnectMs, validateCert, ct);

                if (!string.IsNullOrEmpty(wsProbe.Pop))
                    detectedPop = wsProbe.Pop;

                if (wsProbe.Is5xxError) saw5xx = true;

                if (!IsPopAllowed(detectedPop, staticBlockedPops, autoBlockedPops, allowedPops, out string wsPopErr))
                    return new HealthCheckOutcome(false, -1, detectedPop, wsPopErr, saw5xx);

                if (wsProbe.Healthy)
                {
                    okCount++;
                    totalWsMs += wsProbe.LatencyMs;
                }
                else
                {
                    failCount++;
                    lastFailReason = wsProbe.Reason;
                    if (failCount > maxFails)
                    {
                        return new HealthCheckOutcome(
                            false, -1, detectedPop,
                            $"WS failed ({failCount}/{i}): {lastFailReason}",
                            Is5xxError: saw5xx);
                    }
                }
            }

            long avgWsMs = okCount > 0 ? totalWsMs / okCount : stage1LatencyMs;
            if (maxLatencyMs > 0 && avgWsMs > maxLatencyMs)
            {
                return new HealthCheckOutcome(
                    false, -1, detectedPop,
                    $"High WS latency ({avgWsMs}ms > {maxLatencyMs}ms)");
            }

            string summary = $"[WS {okCount}/{repeats} 101" + (string.IsNullOrEmpty(dlDetail) ? "]" : $" | {dlDetail}]");
            return new HealthCheckOutcome(true, avgWsMs, detectedPop, summary);
        }

        if (maxLatencyMs > 0 && stage1LatencyMs > maxLatencyMs)
        {
            return new HealthCheckOutcome(false, -1, detectedPop, $"High latency ({stage1LatencyMs}ms > {maxLatencyMs}ms)");
        }

        return new HealthCheckOutcome(true, stage1LatencyMs, detectedPop, string.IsNullOrEmpty(dlDetail) ? "" : $"[{dlDetail}]");
    }

    private static async Task<HealthCheckOutcome> RunSingleWsProbeAsync(
        string ip,
        int port,
        string wsDomain,
        string wsPath,
        int timeoutMs,
        bool validateCert,
        CancellationToken ct)
    {
        try
        {
            using var wsCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            wsCts.CancelAfter(timeoutMs);

            using var wsTcp = new TcpClient();
            var wsSw = Stopwatch.StartNew();
            await wsTcp.ConnectAsync(ip, port, wsCts.Token);

            string sniHost = wsDomain.TrimEnd('.');
            using var wsSsl = validateCert
                ? new SslStream(wsTcp.GetStream())
                : new SslStream(wsTcp.GetStream(), false, (_, _, _, _) => true);

            await wsSsl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = sniHost,
                EnabledSslProtocols = SslProtocols.None,
                ApplicationProtocols = [SslApplicationProtocol.Http11]
            }, wsCts.Token);

            var wsReq =
                $"GET {wsPath} HTTP/1.1\r\n" +
                $"Host: {wsDomain}\r\n" +
                "Connection: Upgrade\r\n" +
                "Upgrade: websocket\r\n" +
                "Sec-WebSocket-Version: 13\r\n" +
                "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
                "User-Agent: Mozilla/5.0\r\n\r\n";

            await wsSsl.WriteAsync(Encoding.ASCII.GetBytes(wsReq), wsCts.Token);
            await wsSsl.FlushAsync(wsCts.Token);

            var wsBuf = new byte[1024];
            int wsRead = await wsSsl.ReadAsync(wsBuf, wsCts.Token);
            wsSw.Stop();

            if (wsRead == 0)
                return new HealthCheckOutcome(false, -1, "", "EOF / Reset");

            var wsResp = Encoding.ASCII.GetString(wsBuf, 0, wsRead);
            int code = ParseHttpStatusCode(wsResp);
            string pop = ParseCfRayPop(wsResp);

            if (code == 101)
                return new HealthCheckOutcome(true, wsSw.ElapsedMilliseconds, pop, "HTTP 101");

            return new HealthCheckOutcome(
                false, -1, pop,
                code > 0 ? $"HTTP {code}" : "Invalid WS response",
                Is5xxError: code >= 500);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return new HealthCheckOutcome(false, -1, "", $"WS timeout ({timeoutMs}ms)");
        }
        catch (Exception ex)
        {
            return new HealthCheckOutcome(false, -1, "", $"WS {ex.GetType().Name}");
        }
    }

    private static async Task<HealthCheckOutcome> RunDownloadCheckAsync(
        string ip,
        int port,
        string dlDomain,
        int sizeKB,
        int minSpeedKBps,
        int connectTimeoutMs,
        int totalTimeoutMs,
        bool validateCert,
        CancellationToken ct)
    {
        try
        {
            long reqBytes = Math.Max(32, sizeKB) * 1024L;
            using var totalCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            totalCts.CancelAfter(totalTimeoutMs);

            using var connCts = CancellationTokenSource.CreateLinkedTokenSource(totalCts.Token);
            connCts.CancelAfter(connectTimeoutMs);

            using var tcp = new TcpClient { ReceiveBufferSize = 65536 };
            await tcp.ConnectAsync(ip, port, connCts.Token);

            string host = string.IsNullOrWhiteSpace(dlDomain) ? "speed.cloudflare.com" : dlDomain.Trim();
            using var ssl = validateCert
                ? new SslStream(tcp.GetStream())
                : new SslStream(tcp.GetStream(), false, (_, _, _, _) => true);

            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = host.TrimEnd('.'),
                EnabledSslProtocols = SslProtocols.None,
                ApplicationProtocols = [SslApplicationProtocol.Http11]
            }, connCts.Token);

            string req =
                $"GET /__down?bytes={reqBytes} HTTP/1.1\r\n" +
                $"Host: {host}\r\n" +
                "Connection: close\r\n\r\n";

            var sw = Stopwatch.StartNew();
            await ssl.WriteAsync(Encoding.ASCII.GetBytes(req), totalCts.Token);
            await ssl.FlushAsync(totalCts.Token);

            var buf = new byte[16384];
            bool headersParsed = false;
            var headerAcc = new StringBuilder();
            long bodyRead = 0;
            string pop = "";

            while (true)
            {
                int n = await ssl.ReadAsync(buf, totalCts.Token);
                if (n == 0) break;

                if (!headersParsed)
                {
                    headerAcc.Append(Encoding.ASCII.GetString(buf, 0, n));
                    string all = headerAcc.ToString();
                    int sep = all.IndexOf("\r\n\r\n", StringComparison.Ordinal);
                    if (sep >= 0)
                    {
                        headersParsed = true;
                        string hdrs = all[..sep];
                        int code = ParseHttpStatusCode(hdrs);
                        pop = ParseCfRayPop(hdrs);
                        if (code != 200)
                            return new HealthCheckOutcome(false, -1, pop, $"DL HTTP {code}", Is5xxError: code >= 500);
                        bodyRead += Math.Max(0, all.Length - (sep + 4));
                    }
                }
                else
                {
                    bodyRead += n;
                }

                if (bodyRead >= reqBytes) break;
            }

            sw.Stop();
            double speedKBps = (bodyRead / 1024.0) / Math.Max(0.01, sw.ElapsedMilliseconds / 1000.0);
            if (bodyRead < reqBytes / 2)
                return new HealthCheckOutcome(false, -1, pop, $"DL incomplete ({bodyRead / 1024}KB/{sizeKB}KB)");
            if (minSpeedKBps > 0 && speedKBps < minSpeedKBps)
                return new HealthCheckOutcome(false, -1, pop, $"DL throttled ({speedKBps:F0} KB/s < {minSpeedKBps} KB/s)");

            return new HealthCheckOutcome(true, sw.ElapsedMilliseconds, pop, $"DL {speedKBps:F0} KB/s");
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return new HealthCheckOutcome(false, -1, "", $"DL timeout ({totalTimeoutMs}ms)");
        }
        catch (Exception ex)
        {
            return new HealthCheckOutcome(false, -1, "", $"DL {ex.GetType().Name}");
        }
    }

    private static bool IsPopAllowed(
        string pop,
        HashSet<string> staticBlockedPops,
        ConcurrentDictionary<string, byte> autoBlockedPops,
        HashSet<string> allowedPops,
        out string error)
    {
        error = "";
        if (string.IsNullOrEmpty(pop)) return true;
        if (staticBlockedPops.Count > 0 && staticBlockedPops.Contains(pop))
        {
            error = $"Blocked PoP ({pop})";
            return false;
        }
        if (autoBlockedPops.ContainsKey(pop))
        {
            error = $"Auto-quarantined PoP ({pop} 5xx outage)";
            return false;
        }
        if (allowedPops.Count > 0 && !allowedPops.Contains(pop))
        {
            error = $"PoP {pop} not in AllowedPops";
            return false;
        }
        return true;
    }

    private static string GetSubnet24(string ip)
    {
        int lastDot = ip.LastIndexOf('.');
        return lastDot > 0 ? ip[..lastDot] : ip;
    }

    private static string NormalizeFailReason(string reason, string pop)
    {
        if (reason.StartsWith("Stage1 timeout", StringComparison.Ordinal)) return "Timeout";
        if (reason.StartsWith("Stage1 upload EOF", StringComparison.Ordinal)) return "DPI Upload EOF";
        if (reason.StartsWith("WS failed", StringComparison.Ordinal))
        {
            int colon = reason.IndexOf(':');
            string detail = colon > 0 ? reason[(colon + 1)..].Trim() : "WS fail";
            return string.IsNullOrEmpty(pop) ? $"WS {detail}" : $"WS {detail} ({pop})";
        }
        if (reason.StartsWith("High WS latency", StringComparison.Ordinal) || reason.StartsWith("High latency", StringComparison.Ordinal))
            return "High Latency";
        return string.IsNullOrEmpty(pop) ? reason : $"{reason} ({pop})";
    }

    private static int ParseHttpStatusCode(string responseText)
    {
        if (!responseText.StartsWith("HTTP/", StringComparison.OrdinalIgnoreCase)) return 0;
        int eol = responseText.IndexOf('\n');
        string firstLine = eol > 0 ? responseText[..eol].Trim() : responseText.Trim();
        var parts = firstLine.Split(' ');
        return parts.Length >= 2 && int.TryParse(parts[1], out int code) ? code : 0;
    }

    private static string ParseCfRayPop(string responseText)
    {
        foreach (var rawLine in responseText.Split('\n'))
        {
            var line = rawLine.Trim();
            if (line.Length == 0) break;
            if (line.StartsWith("cf-ray:", StringComparison.OrdinalIgnoreCase))
            {
                string val = line["cf-ray:".Length..].Trim();
                int dash = val.LastIndexOf('-');
                if (dash > 0 && dash + 1 < val.Length)
                    return val[(dash + 1)..].Trim().ToUpperInvariant();
            }
        }
        return "";
    }

    private void SetupFileWatcher(string domain, string fullPath)
    {
        try
        {
            var directory = Path.GetDirectoryName(fullPath);
            var fileName = Path.GetFileName(fullPath);
            if (string.IsNullOrEmpty(directory) || !Directory.Exists(directory)) return;

            var watcher = new FileSystemWatcher(directory, fileName)
            {
                NotifyFilter = NotifyFilters.LastWrite | NotifyFilters.Size | NotifyFilters.FileName | NotifyFilters.CreationTime,
                EnableRaisingEvents = true
            };

            void OnFileUpdated()
            {
                try
                {
                    Thread.Sleep(500);
                    _ipPool.ReloadPool(domain);
                    _logger.LogInformation("[{Domain}] IP list file changed — reloaded.", domain);
                }
                catch (Exception ex)
                {
                    _logger.LogError(ex, "[{Domain}] Failed to reload IP list after file change.", domain);
                }
            }

            watcher.Changed += (_, _) => OnFileUpdated();
            watcher.Created += (_, _) => OnFileUpdated();
            watcher.Renamed += (_, _) => OnFileUpdated();
            _watchers.Add(watcher);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to setup file watcher for {Domain}", domain);
        }
    }
}
