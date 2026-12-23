using System.Diagnostics;
using System.Reflection;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using DnsLoadBalancer.Models;
using DnsLoadBalancer.Services;

namespace DnsLoadBalancer;

public class Program
{
    private const string ServiceName = "dnsloadbalancer.service";
    private const string ServicePath = "/etc/systemd/system/dnsloadbalancer.service";

    public static async Task<int> Main(string[] args)
    {
        try
        {
            if (args.Contains("--uninstall", StringComparer.OrdinalIgnoreCase))
            {
                return await UninstallSystemdServiceAsync();
            }

            bool isUnderSystemd =
                !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("INVOCATION_ID")) ||
                !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("NOTIFY_SOCKET")) ||
                args.Contains("--service", StringComparer.OrdinalIgnoreCase);

            bool forceForeground = args.Contains("--foreground", StringComparer.OrdinalIgnoreCase)
                                || args.Contains("--no-install", StringComparer.OrdinalIgnoreCase);
            bool explicitInstall = args.Contains("--install", StringComparer.OrdinalIgnoreCase);
            bool noLogs = args.Contains("--no-logs", StringComparer.OrdinalIgnoreCase);

            // Auto-configure systemd + port 53 when run directly on Linux (or explicitly via --install)
            if (OperatingSystem.IsLinux() && (explicitInstall || (!isUnderSystemd && !forceForeground)))
            {
                return await InstallAndStartSystemdServiceAsync(followLogs: !noLogs);
            }

            var builder = Host.CreateApplicationBuilder(args);

            // Enable systemd integration (Type=notify)
            builder.Services.AddSystemd();

            // Bind configuration section to strongly-typed options
            builder.Services.Configure<DnsLoadBalancerOptions>(
                builder.Configuration.GetSection("DnsLoadBalancer"));

            // Register services
            builder.Services.AddSingleton<IpPoolManager>();
            builder.Services.AddHostedService<TlsHealthCheckService>();
            builder.Services.AddHostedService<DnsServerService>();

            var host = builder.Build();

            // ===== Startup Banner =====
            var logger = host.Services.GetRequiredService<ILoggerFactory>().CreateLogger("Startup");
            var options = host.Services.GetRequiredService<Microsoft.Extensions.Options.IOptions<DnsLoadBalancerOptions>>().Value;

            logger.LogInformation("=============================================");
            logger.LogInformation("  DNS Load Balancer with TLS Health Check");
            logger.LogInformation("  DNS Port: {Port} (UDP + TCP)", options.DnsPort);
            logger.LogInformation("  Check Domain: {Domain}", options.TlsCheckDomain);
            logger.LogInformation("  Configured Domains:");
            foreach (var d in options.Domains)
            {
                logger.LogInformation("    - {Name} (IP List: {Path})", d.Name, d.IpListFilePath);
            }
            logger.LogInformation("=============================================");

            await host.RunAsync();
            return 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"Fatal error on startup: {ex.Message}");
            return 1;
        }
    }

    private static async Task<int> InstallAndStartSystemdServiceAsync(bool followLogs)
    {
        try
        {
            Console.WriteLine("=====================================================");
            Console.WriteLine("  DnsLoadBalancer — Auto Setup (systemd + Port 53)");
            Console.WriteLine("=====================================================");

            if (!await IsRunningAsRootAsync())
            {
                Console.Error.WriteLine("[ERROR] Root privileges are required to configure systemd and open port 53.");
                Console.Error.WriteLine("        Run with: sudo ./DnsLoadBalancer");
                Console.Error.WriteLine("        (Or run without systemd using: ./DnsLoadBalancer --foreground)");
                return 1;
            }

            var (execStart, appDir) = ResolveExecStartAndDir();
            int dnsPort = ReadConfiguredDnsPort(appDir);
            Console.WriteLine($"[INFO] App Directory : {appDir}");
            Console.WriteLine($"[INFO] ExecStart     : {execStart}");
            Console.WriteLine($"[INFO] DNS Port      : {dnsPort} (UDP + TCP)");

            // 1. Stop existing dnsloadbalancer service cleanly if already running
            var selfState = await RunCommandAsync("systemctl", $"is-active {ServiceName}");
            if (selfState.ExitCode == 0 && selfState.Output.Trim().Equals("active", StringComparison.OrdinalIgnoreCase))
            {
                Console.WriteLine($"[1/5] Stopping existing {ServiceName} before reconfiguration...");
                await RunCommandAsync("systemctl", $"stop {ServiceName}");
            }
            else
            {
                Console.WriteLine($"[1/5] No active {ServiceName} found — proceeding with fresh setup.");
            }

            // 2. Free port 53 (disable systemd-resolved if holding port 53 & fix resolv.conf safely)
            Console.WriteLine($"[2/5] Checking & freeing port {dnsPort}...");
            if (dnsPort == 53)
            {
                await FreePort53FromSystemdResolvedAsync();
            }
            await WarnIfPortStillInUseAsync(dnsPort);

            // 3. Open DNS port (UDP + TCP) in firewall (ufw / firewalld / iptables)
            Console.WriteLine($"[3/5] Opening port {dnsPort} (UDP + TCP) in firewall...");
            await OpenFirewallPortAsync(dnsPort);

            // 4. Create / update systemd unit file
            Console.WriteLine($"[4/5] Writing systemd service unit to {ServicePath}...");
            string serviceContent = $"""
            [Unit]
            Description=DNS Load Balancer with TLS Health Check
            After=network-online.target
            Wants=network-online.target

            [Service]
            Type=notify
            ExecStart={execStart}
            WorkingDirectory={appDir}
            Restart=always
            RestartSec=5
            LimitNOFILE=65535
            AmbientCapabilities=CAP_NET_BIND_SERVICE
            Environment=DOTNET_ENVIRONMENT=Production

            [Install]
            WantedBy=multi-user.target
            """;

            await File.WriteAllTextAsync(ServicePath, serviceContent + "\n");

            // 5. Reload systemd, enable on boot, start & verify health
            Console.WriteLine("[5/5] Reloading systemd, enabling on boot, and starting service...");
            var reloadRes = await RunCommandAsync("systemctl", "daemon-reload");
            if (reloadRes.ExitCode != 0)
            {
                Console.Error.WriteLine($"[ERROR] systemctl daemon-reload failed: {reloadRes.Error}");
                return 1;
            }

            await RunCommandAsync("systemctl", $"enable {ServiceName}");
            var startRes = await RunCommandAsync("systemctl", $"restart {ServiceName}");
            if (startRes.ExitCode != 0)
            {
                Console.Error.WriteLine($"[ERROR] Failed to start {ServiceName}: {startRes.Error}");
                await PrintRecentJournalLogsAsync();
                return 1;
            }

            await Task.Delay(1200);
            var verify = await RunCommandAsync("systemctl", $"is-active {ServiceName}");
            if (verify.ExitCode != 0 || !verify.Output.Trim().Equals("active", StringComparison.OrdinalIgnoreCase))
            {
                Console.Error.WriteLine($"[ERROR] Service state is '{verify.Output.Trim()}' (expected 'active').");
                await PrintRecentJournalLogsAsync();
                return 1;
            }

            Console.WriteLine("=====================================================");
            Console.WriteLine($"  SUCCESS: {ServiceName} is ACTIVE and ENABLED on boot.");
            Console.WriteLine($"  Port {dnsPort} (UDP + TCP) is open and ready.");
            Console.WriteLine($"  Commands: systemctl status|restart|stop {ServiceName}");
            Console.WriteLine("=====================================================");

            if (followLogs && !Console.IsOutputRedirected)
            {
                Console.WriteLine("Streaming live logs (Ctrl+C exits log view; service stays running)...");
                using var logProc = Process.Start(new ProcessStartInfo
                {
                    FileName = "journalctl",
                    Arguments = $"-u {ServiceName} -f -n 30",
                    UseShellExecute = false
                });
                if (logProc is not null)
                    await logProc.WaitForExitAsync();
            }

            return 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[ERROR] Installation failed: {ex.Message}");
            return 1;
        }
    }

    private static async Task<int> UninstallSystemdServiceAsync()
    {
        try
        {
            if (!OperatingSystem.IsLinux())
            {
                Console.WriteLine("Uninstall is only applicable on Linux.");
                return 0;
            }
            if (!await IsRunningAsRootAsync())
            {
                Console.Error.WriteLine("[ERROR] Root privileges are required (sudo ./DnsLoadBalancer --uninstall).");
                return 1;
            }

            Console.WriteLine($"Stopping and disabling {ServiceName}...");
            await RunCommandAsync("systemctl", $"stop {ServiceName}");
            await RunCommandAsync("systemctl", $"disable {ServiceName}");

            if (File.Exists(ServicePath))
            {
                File.Delete(ServicePath);
                Console.WriteLine($"Removed {ServicePath}");
            }

            await RunCommandAsync("systemctl", "daemon-reload");
            Console.WriteLine("Uninstall complete.");
            return 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[ERROR] Uninstall failed: {ex.Message}");
            return 1;
        }
    }

    private static async Task FreePort53FromSystemdResolvedAsync()
    {
        try
        {
            var active = await RunCommandAsync("systemctl", "is-active systemd-resolved");
            var enabled = await RunCommandAsync("systemctl", "is-enabled systemd-resolved");

            bool resolvedActive = active.ExitCode == 0 && active.Output.Trim().Equals("active", StringComparison.OrdinalIgnoreCase);
            bool resolvedEnabled = enabled.ExitCode == 0 && enabled.Output.Trim().Equals("enabled", StringComparison.OrdinalIgnoreCase);

            if (resolvedActive || resolvedEnabled)
            {
                Console.WriteLine("  - Stopping & disabling systemd-resolved to free port 53...");
                await RunCommandAsync("systemctl", "stop systemd-resolved");
                await RunCommandAsync("systemctl", "disable systemd-resolved");
            }
            else
            {
                Console.WriteLine("  - systemd-resolved is already inactive/disabled.");
            }

            // Safely fix /etc/resolv.conf only if it is missing, a symlink to systemd-resolved, or points to 127.0.0.53
            const string resolvPath = "/etc/resolv.conf";
            bool needsResolvFix = !File.Exists(resolvPath);
            if (!needsResolvFix)
            {
                try
                {
                    var fi = new FileInfo(resolvPath);
                    if (fi.LinkTarget is not null)
                    {
                        needsResolvFix = true;
                    }
                    else
                    {
                        string content = await File.ReadAllTextAsync(resolvPath);
                        if (content.Contains("127.0.0.53", StringComparison.Ordinal) ||
                            !content.Contains("nameserver", StringComparison.OrdinalIgnoreCase))
                        {
                            needsResolvFix = true;
                        }
                    }
                }
                catch
                {
                    needsResolvFix = true;
                }
            }

            if (needsResolvFix)
            {
                try
                {
                    if (File.Exists(resolvPath) || new FileInfo(resolvPath).LinkTarget is not null)
                        File.Delete(resolvPath);

                    await File.WriteAllTextAsync(resolvPath, "nameserver 1.1.1.1\nnameserver 8.8.8.8\n");
                    Console.WriteLine("  - Updated /etc/resolv.conf to use 1.1.1.1 / 8.8.8.8.");
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"  - [WARN] Could not update /etc/resolv.conf: {ex.Message}");
                }
            }
        }
        catch (Exception ex)
        {
            Console.WriteLine($"  - [WARN] Error checking systemd-resolved: {ex.Message}");
        }
    }

    private static async Task WarnIfPortStillInUseAsync(int port)
    {
        try
        {
            var ss = await RunCommandAsync("ss", "-H -tulnp");
            if (ss.ExitCode != 0 || string.IsNullOrWhiteSpace(ss.Output)) return;

            var conflicts = ss.Output
                .Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .Where(line => line.Contains($":{port} ", StringComparison.Ordinal) || line.Contains($":{port}\t", StringComparison.Ordinal))
                .ToList();

            if (conflicts.Count > 0)
            {
                Console.WriteLine($"  - [WARN] Port {port} still appears in use by another process:");
                foreach (var c in conflicts.Take(5))
                    Console.WriteLine($"      {c}");
            }
            else
            {
                Console.WriteLine($"  - Port {port} is free.");
            }
        }
        catch { }
    }

    private static async Task OpenFirewallPortAsync(int port)
    {
        bool anyFirewallConfigured = false;

        // 1. UFW (Ubuntu / Debian)
        try
        {
            var ufwStatus = await RunCommandAsync("ufw", "status");
            if (ufwStatus.ExitCode == 0 && ufwStatus.Output.Contains("Status: active", StringComparison.OrdinalIgnoreCase))
            {
                await RunCommandAsync("ufw", $"allow {port}/udp");
                await RunCommandAsync("ufw", $"allow {port}/tcp");
                Console.WriteLine($"  - UFW: allowed {port}/udp and {port}/tcp.");
                anyFirewallConfigured = true;
            }
        }
        catch { }

        // 2. firewalld (CentOS / RHEL / Rocky / Alma / Fedora)
        try
        {
            var fwd = await RunCommandAsync("firewall-cmd", "--state");
            if (fwd.ExitCode == 0 && fwd.Output.Trim().Equals("running", StringComparison.OrdinalIgnoreCase))
            {
                await RunCommandAsync("firewall-cmd", $"--permanent --add-port={port}/udp");
                await RunCommandAsync("firewall-cmd", $"--permanent --add-port={port}/tcp");
                await RunCommandAsync("firewall-cmd", "--reload");
                Console.WriteLine($"  - firewalld: allowed {port}/udp and {port}/tcp.");
                anyFirewallConfigured = true;
            }
        }
        catch { }

        // 3. iptables (idempotent check-then-insert so rules are never duplicated)
        try
        {
            var iptCheck = await RunCommandAsync("iptables", "-S INPUT");
            if (iptCheck.ExitCode == 0)
            {
                bool changed = false;
                var udpExists = await RunCommandAsync("iptables", $"-C INPUT -p udp --dport {port} -j ACCEPT");
                if (udpExists.ExitCode != 0)
                {
                    var addUdp = await RunCommandAsync("iptables", $"-I INPUT 1 -p udp --dport {port} -j ACCEPT");
                    if (addUdp.ExitCode == 0) changed = true;
                }

                var tcpExists = await RunCommandAsync("iptables", $"-C INPUT -p tcp --dport {port} -j ACCEPT");
                if (tcpExists.ExitCode != 0)
                {
                    var addTcp = await RunCommandAsync("iptables", $"-I INPUT 1 -p tcp --dport {port} -j ACCEPT");
                    if (addTcp.ExitCode == 0) changed = true;
                }

                if (changed)
                {
                    Console.WriteLine($"  - iptables: inserted ACCEPT rules for {port}/udp and {port}/tcp.");
                    // Persist rules if netfilter-persistent is installed
                    await RunCommandAsync("netfilter-persistent", "save");
                }
                else
                {
                    Console.WriteLine($"  - iptables: ACCEPT rules for {port}/udp and {port}/tcp already present.");
                }
                anyFirewallConfigured = true;
            }
        }
        catch { }

        if (!anyFirewallConfigured)
        {
            Console.WriteLine($"  - No active firewall tool detected (ufw/firewalld/iptables); port {port} is open at OS level.");
        }
    }

    private static (string ExecStart, string AppDir) ResolveExecStartAndDir()
    {
        string procPath = Environment.ProcessPath
            ?? Process.GetCurrentProcess().MainModule?.FileName
            ?? throw new InvalidOperationException("Could not determine executable path.");

        string fileName = Path.GetFileName(procPath);
        if (fileName.Equals("dotnet", StringComparison.OrdinalIgnoreCase))
        {
            string dir = AppContext.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            string dllPath = Path.Combine(dir, "DnsLoadBalancer.dll");
            return ($"{procPath} {dllPath} --service", dir);
        }

        string appDir = Path.GetDirectoryName(procPath) ?? AppContext.BaseDirectory;
        return ($"{procPath} --service", appDir);
    }

    private static int ReadConfiguredDnsPort(string appDir)
    {
        try
        {
            var cfg = new ConfigurationBuilder()
                .SetBasePath(appDir)
                .AddJsonFile("appsettings.json", optional: true)
                .Build();
            int port = cfg.GetSection("DnsLoadBalancer").GetValue<int>("DnsPort");
            return port > 0 && port <= 65535 ? port : 53;
        }
        catch
        {
            return 53;
        }
    }

    private static async Task<bool> IsRunningAsRootAsync()
    {
        var id = await RunCommandAsync("id", "-u");
        return id.ExitCode == 0 && id.Output.Trim() == "0";
    }

    private static async Task PrintRecentJournalLogsAsync()
    {
        var logs = await RunCommandAsync("journalctl", $"-u {ServiceName} -n 25 --no-pager");
        if (!string.IsNullOrWhiteSpace(logs.Output))
        {
            Console.Error.WriteLine("--- Recent service logs ---");
            Console.Error.WriteLine(logs.Output);
        }
    }

    private static async Task<(int ExitCode, string Output, string Error)> RunCommandAsync(
        string command,
        string arguments,
        int timeoutMs = 15000)
    {
        try
        {
            using var process = new Process
            {
                StartInfo = new ProcessStartInfo
                {
                    FileName = command,
                    Arguments = arguments,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true,
                }
            };

            if (!process.Start())
                return (-1, "", $"Failed to start {command}");

            // Read stdout/stderr concurrently BEFORE waiting for exit to prevent pipe deadlocks
            var outTask = process.StandardOutput.ReadToEndAsync();
            var errTask = process.StandardError.ReadToEndAsync();

            using var cts = new CancellationTokenSource(timeoutMs);
            try
            {
                await process.WaitForExitAsync(cts.Token);
            }
            catch (OperationCanceledException)
            {
                try { if (!process.HasExited) process.Kill(entireProcessTree: true); } catch { }
                return (-1, "", $"Command timed out after {timeoutMs}ms: {command} {arguments}");
            }

            string output = await outTask;
            string error = await errTask;
            return (process.ExitCode, output, error);
        }
        catch (Exception ex)
        {
            return (-1, "", ex.Message);
        }
    }
}
