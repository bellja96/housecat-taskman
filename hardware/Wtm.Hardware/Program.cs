using System.Management;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text.Json;
using LibreHardwareMonitor.Hardware;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace Wtm.Hardware;

internal sealed record Reading(string Id, string Device, string Name, string Kind, float? Value);
internal sealed record Channel(string Id, string Device, string Name, float MinPercent, float MaxPercent, bool Writable, string Reason);
internal sealed record BdProchot(bool IntelCpu, bool? ProchotActive, bool? ProchotLog, bool? Disabled, bool Supported, string Note);
internal sealed record Report(string Provider, long SampledAtMs, List<Reading> Sensors, List<Channel> Channels, string Notice, BdProchot? BdProchot = null);

internal static class Program
{
    private static readonly JsonSerializerOptions Json = new() { PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower };
    private const int MaxRequest = 64 * 1024;
    private static readonly object Gate = new();
    private static readonly Leases Leases = new(() => Environment.TickCount64);
    private static readonly Dictionary<string, IControl> Controls = [];
    private static readonly HashSet<string> Allowed = [];

    private const uint MsrTemperatureTarget = 0x1A2;
    private const uint MsrThermStatus = 0x19C;
    private const uint MsrPackageThermStatus = 0x1B1;
    private const uint MsrPowerCtl = 0x1FC;
    private const uint MsrPerfLimitReasons = 0x64F;

    private static long _lastAcpiProbeTick;
    private static float? _cachedAcpiTemp;

    private static Computer CreateComputer(bool admin) =>
        new()
        {
            IsCpuEnabled = true,
            IsGpuEnabled = true,
            IsMotherboardEnabled = admin,
            IsStorageEnabled = true,
            IsControllerEnabled = admin
        };

    private static LibreHardwareMonitor.PawnIo.IntelMsr? TryOpenIntelMsr(Computer computer, bool pawnIoLoaded)
    {
        if (!pawnIoLoaded || !IsIntelCpu(computer)) return null;
        try
        {
            var msr = new LibreHardwareMonitor.PawnIo.IntelMsr();
            return GetPawnIoHandle(msr)?.IsLoaded == true ? msr : null;
        }
        catch (Exception)
        {
            return null;
        }
    }

    private static async Task<int> Main(string[] args)
    {
        if (args.Contains("--self-test")) { Leases.Test(); return 0; }
        bool admin = new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);
        bool writable = args.Contains("--control") && admin;

        if (admin) EnsurePawnIoServiceStarted();
        bool pawnIoRegistered = PawnIoRegistered();
        bool pawnIoLoaded = admin && CanOpenPawnIoDevice();
        long lastPawnIoRetryTick = Environment.TickCount64;

        var computer = CreateComputer(admin);
        LibreHardwareMonitor.PawnIo.IntelMsr? intelMsr = null;
        int exitCode = 0;
        try
        {
            computer.Open();
            intelMsr = TryOpenIntelMsr(computer, pawnIoLoaded);
            using var watchdog = new Timer(_ => { lock (Gate) Leases.Expire(); }, null, 500, 500);
            while (await ReadLineBounded() is { } line)
            {
                long requestId = 0;
                try
                {
                    using var doc = JsonDocument.Parse(line);
                    var root = doc.RootElement;
                    requestId = root.GetProperty("request_id").GetInt64();
                    object? report = null;
                    lock (Gate)
                    {
                        // Self-heal if PawnIO was installed or started after this helper launched.
                        if (admin && !pawnIoLoaded && Leases.Count == 0 && Environment.TickCount64 - lastPawnIoRetryTick >= 5000)
                        {
                            lastPawnIoRetryTick = Environment.TickCount64;
                            EnsurePawnIoServiceStarted();
                            pawnIoRegistered = PawnIoRegistered();
                            if (CanOpenPawnIoDevice())
                            {
                                pawnIoLoaded = true;
                                try { intelMsr?.Close(); } catch (Exception) { }
                                try { computer.Close(); } catch (Exception) { }
                                Controls.Clear();
                                Allowed.Clear();
                                computer = CreateComputer(admin);
                                computer.Open();
                                intelMsr = TryOpenIntelMsr(computer, pawnIoLoaded);
                            }
                        }

                        switch (root.GetProperty("op").GetString())
                        {
                            case "sample":
                                report = Sample(computer, writable, admin, pawnIoLoaded, pawnIoRegistered, intelMsr);
                                break;
                            case "set_bd_prochot":
                                bool disable = root.GetProperty("disable").GetBoolean();
                                SetBdProchot(computer, admin, pawnIoLoaded, intelMsr, disable);
                                report = Sample(computer, writable, admin, pawnIoLoaded, pawnIoRegistered, intelMsr);
                                break;
                            case "restore_all":
                                if (!Leases.RestoreAll()) throw new InvalidOperationException("Some fan defaults could not be restored");
                                break;
                            case "set":
                                string id = root.GetProperty("channel").GetString() ?? "";
                                if (!writable || !Controls.TryGetValue(id, out var control))
                                    throw new InvalidOperationException("Channel is not available for software control");
                                var percent = root.GetProperty("percent");
                                if (percent.ValueKind == JsonValueKind.Null)
                                {
                                    if (!Leases.RestoreApplied(id)) control.SetDefault();
                                }
                                else
                                {
                                    if (!Allowed.Contains(id)) throw new InvalidOperationException("Cooling channel is no longer available");
                                    float value = percent.GetSingle();
                                    ValidateDuty(value, Math.Max(30, control.MinSoftwareValue), Math.Min(100, control.MaxSoftwareValue));
                                    Leases.Apply(id, control.SetDefault, () => control.SetSoftware(value));
                                }
                                break;
                            default:
                                throw new InvalidOperationException("Unknown hardware request");
                        }
                    }
                    Console.WriteLine(JsonSerializer.Serialize(new { protocol = 2, request_id = requestId, report }, Json));
                }
                catch (Exception e)
                {
                    Console.WriteLine(JsonSerializer.Serialize(new { protocol = 2, request_id = requestId, error = e.Message }, Json));
                }
            }
        }
        catch (Exception e)
        {
            Console.WriteLine(JsonSerializer.Serialize(new { protocol = 2, request_id = 0, error = e.Message }, Json));
            exitCode = 1;
        }
        finally
        {
            lock (Gate)
            {
                if (!Leases.RestoreOnExit()) exitCode = 1;
                try { intelMsr?.Close(); } catch (Exception) { }
                computer.Close();
            }
        }
        return exitCode;
    }

    internal static void ValidateDuty(float value, float min, float max)
    {
        if (!float.IsFinite(value) || !float.IsFinite(min) || !float.IsFinite(max) || min < 30 || max > 100 || min > max || value < min || value > max)
            throw new ArgumentOutOfRangeException(nameof(value), "Duty is outside the channel's allowed range");
    }

    internal static float? ReadingValue(HardwareType device, SensorType kind, float? value, bool registers)
    {
        // CPU temperature, power, voltage and clocks come from registers the
        // library reads through PawnIO. Without administrator rights or the
        // active kernel driver it reads zeros and reports no error: do not
        // present those as measured values.
        bool requiresAccess = device == HardwareType.Cpu && kind is SensorType.Temperature or SensorType.Power or SensorType.Voltage or SensorType.Clock;
        return (!requiresAccess || registers) && value is { } v && float.IsFinite(v) ? v : null;
    }

    private static bool PawnIoRegistered()
    {
        try
        {
            using var svc = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\PawnIO");
            if (svc is not null) return true;
            using var uninst = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\PawnIO");
            if (uninst is not null) return true;
            return LibreHardwareMonitor.PawnIo.PawnIo.IsInstalled;
        }
        catch (Exception)
        {
            return false;
        }
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(
        string lpFileName,
        uint dwDesiredAccess,
        uint dwShareMode,
        IntPtr lpSecurityAttributes,
        uint dwCreationDisposition,
        uint dwFlagsAndAttributes,
        IntPtr hTemplateFile);

    private static bool CanOpenPawnIoDevice()
    {
        const uint GenericReadWrite = 0x80000000u | 0x40000000u;
        const uint ShareReadWrite = 0x00000001u | 0x00000002u;
        const uint OpenExisting = 3u;
        const uint NormalAttr = 0x80u;
        try
        {
            using SafeFileHandle handle = CreateFileW(
                @"\\?\GLOBALROOT\Device\PawnIO",
                GenericReadWrite,
                ShareReadWrite,
                IntPtr.Zero,
                OpenExisting,
                NormalAttr,
                IntPtr.Zero);
            return !handle.IsInvalid;
        }
        catch (Exception)
        {
            return false;
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatus
    {
        public uint ServiceType;
        public uint CurrentState;
        public uint ControlsAccepted;
        public uint Win32ExitCode;
        public uint ServiceSpecificExitCode;
        public uint CheckPoint;
        public uint WaitHint;
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenSCManagerW(string? machineName, string? databaseName, uint dwAccess);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenServiceW(IntPtr hSCManager, string lpServiceName, uint dwDesiredAccess);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryServiceStatus(IntPtr hService, out ServiceStatus lpServiceStatus);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool StartServiceW(IntPtr hService, uint dwNumServiceArgs, IntPtr lpServiceArgVectors);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseServiceHandle(IntPtr hSCObject);

    /// <summary>
    /// Ensures the demand-start `PawnIO` kernel driver (`Start=3`) is actively running
    /// before LibreHardwareMonitor opens `\\?\GLOBALROOT\Device\PawnIO`.
    /// </summary>
    private static void EnsurePawnIoServiceStarted()
    {
        const uint ScManagerConnect = 0x0001u;
        const uint ServiceQueryAndStart = 0x0004u | 0x0010u;
        const uint ServiceStopped = 1u;
        const uint ServiceRunning = 4u;

        if (CanOpenPawnIoDevice()) return;
        IntPtr scm = OpenSCManagerW(null, null, ScManagerConnect);
        if (scm == IntPtr.Zero) return;
        try
        {
            IntPtr svc = OpenServiceW(scm, "PawnIO", ServiceQueryAndStart);
            if (svc == IntPtr.Zero) return;
            try
            {
                if (QueryServiceStatus(svc, out var st) && st.CurrentState == ServiceStopped)
                {
                    if (!StartServiceW(svc, 0, IntPtr.Zero)) return;
                }
                for (int i = 0; i < 12; i++)
                {
                    if (QueryServiceStatus(svc, out st) && st.CurrentState == ServiceRunning)
                        break;
                    Thread.Sleep(100);
                }
            }
            finally
            {
                CloseServiceHandle(svc);
            }
        }
        finally
        {
            CloseServiceHandle(scm);
        }
    }

    internal static string Notice(bool admin, bool pawnIoLoaded, bool pawnIoRegistered = false) =>
        !admin
            ? "CPU temperature, power and clocks, motherboard sensors and fan controls need administrator rights: run elevated, or read them through the Housecat TaskMan service."
        : !pawnIoLoaded && pawnIoRegistered
            ? "PawnIO driver is installed but blocked from loading in the Windows kernel (a Windows restart may be pending, or kernel anti-cheat such as Riot Vanguard / FACEIT or Windows Core Isolation is blocking PawnIO.sys). Using fallback thermal sensors where available."
        : !pawnIoLoaded
            ? "CPU temperature, power and clocks and motherboard sensors need the PawnIO driver, which is not installed. Install it from https://pawnio.eu or with winget install namazso.PawnIO, then restart the Housecat TaskMan service or Windows."
        : "";

    private static async Task<string?> ReadLineBounded()
    {
        var text = new System.Text.StringBuilder();
        char[] one = new char[1];
        while (await Console.In.ReadAsync(one.AsMemory()) != 0)
        {
            if (one[0] == '\n') return text.ToString();
            if (text.Length == MaxRequest) throw new InvalidOperationException("Hardware request too large");
            text.Append(one[0]);
        }
        return null;
    }

    private static bool IsIntelCpu(Computer computer)
    {
        foreach (var hw in computer.Hardware)
        {
            if (hw.HardwareType == HardwareType.Cpu &&
                hw.Name.Contains("Intel", StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    private static LibreHardwareMonitor.PawnIo.PawnIo? GetPawnIoHandle(LibreHardwareMonitor.PawnIo.IntelMsr? intelMsr)
    {
        if (intelMsr is null) return null;
        var flags = System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.Instance;
        var field = typeof(LibreHardwareMonitor.PawnIo.IntelMsr).GetField("_pawnIO", flags)
            ?? typeof(LibreHardwareMonitor.PawnIo.IntelMsr).GetField("_pawnIo", flags)
            ?? Array.Find(typeof(LibreHardwareMonitor.PawnIo.IntelMsr).GetFields(flags),
                f => f.FieldType == typeof(LibreHardwareMonitor.PawnIo.PawnIo));
        return field?.GetValue(intelMsr) as LibreHardwareMonitor.PawnIo.PawnIo;
    }

    /// <summary>
    /// Reads an Intel MSR using PawnIo.ExecuteHr so kernel rejections (e.g. STATUS_ACCESS_DENIED
    /// for non-whitelisted MSRs like 0x1FC) are never silently masked as a zero value.
    /// </summary>
    private static bool TryReadMsrStrict(LibreHardwareMonitor.PawnIo.PawnIo? pio, uint msr, out ulong value, out int hr)
    {
        value = 0;
        hr = unchecked((int)0x80004005); // E_FAIL
        if (pio is null || !pio.IsLoaded) return false;
        try
        {
            long[] input = [msr];
            long[] output = new long[1];
            hr = pio.ExecuteHr("ioctl_read_msr", input, 1, output, 1, out uint returnSize);
            if (hr >= 0 && returnSize >= 1)
            {
                value = unchecked((ulong)output[0]);
                return true;
            }
        }
        catch (Exception ex)
        {
            hr = ex.HResult;
        }
        return false;
    }

    private static BdProchot ReadBdProchot(Computer computer, bool admin, bool pawnIoLoaded, LibreHardwareMonitor.PawnIo.IntelMsr? intelMsr)
    {
        bool intel = IsIntelCpu(computer);
        if (!intel)
            return new(false, null, null, null, false, "");
        if (!admin)
            return new(true, null, null, null, false, "Administrator rights or the elevated TaskCat service are required to access Intel MSR registers.");
        var pio = GetPawnIoHandle(intelMsr);
        if (!pawnIoLoaded || pio is null || !pio.IsLoaded)
            return new(true, null, null, null, false, "PawnIO driver is required to read and control Intel BD-PROCHOT.");

        bool? prochotActive = null;
        bool? prochotLog = null;
        if (TryReadMsrStrict(pio, MsrPerfLimitReasons, out ulong limitReasons, out _))
        {
            prochotActive = (limitReasons & 1UL) != 0;
            prochotLog = ((limitReasons >> 16) & 1UL) != 0;
        }

        if (TryReadMsrStrict(pio, MsrPowerCtl, out ulong powerCtl, out int hr))
        {
            bool disabled = (powerCtl & 1UL) == 0;
            return new(true, prochotActive, prochotLog, disabled, true, "");
        }

        string telemetryNote = prochotActive.HasValue
            ? "Live PROCHOT throttling telemetry is active via PawnIO."
            : "PawnIO is loaded.";
        return new(
            true,
            prochotActive,
            prochotLog,
            null,
            false,
            $"{telemetryNote} MSR_POWER_CTL (0x1FC) access was denied by the signed PawnIO IntelMSR module (0x{hr:X8}); control awaits upstream signed module support."
        );
    }

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentThread();

    [DllImport("kernel32.dll")]
    private static extern UIntPtr SetThreadAffinityMask(IntPtr hThread, UIntPtr dwThreadAffinityMask);

    private static void SetBdProchot(Computer computer, bool admin, bool pawnIoLoaded, LibreHardwareMonitor.PawnIo.IntelMsr? intelMsr, bool disable)
    {
        if (!IsIntelCpu(computer))
            throw new InvalidOperationException("BD-PROCHOT control is only supported on Intel CPUs.");
        if (!admin)
            throw new InvalidOperationException("Administrator rights or the elevated TaskCat service are required.");
        var pio = GetPawnIoHandle(intelMsr);
        if (!pawnIoLoaded || pio is null || !pio.IsLoaded)
            throw new InvalidOperationException("PawnIO driver is not installed or loaded.");
        if (!TryReadMsrStrict(pio, MsrPowerCtl, out ulong current, out int readHr))
            throw new InvalidOperationException($"PawnIO denied reading MSR_POWER_CTL (0x1FC) (0x{readHr:X8}); awaiting signed upstream module support.");

        ulong updated = disable ? (current & ~1UL) : (current | 1UL);

        int logicalCpus = Math.Clamp(Environment.ProcessorCount, 1, 64);
        IntPtr thread = GetCurrentThread();
        long[] input = [MsrPowerCtl, unchecked((long)updated)];
        long[] output = new long[1];
        int firstError = 0;
        bool anySucceeded = false;

        for (int cpu = 0; cpu < logicalCpus; cpu++)
        {
            UIntPtr prev = SetThreadAffinityMask(thread, new UIntPtr(1UL << cpu));
            try
            {
                int hr = pio.ExecuteHr("ioctl_write_msr", input, (uint)input.Length, output, 0, out _);
                if (hr >= 0) anySucceeded = true;
                else if (firstError == 0) firstError = hr;
            }
            finally
            {
                if (prev != UIntPtr.Zero) SetThreadAffinityMask(thread, prev);
            }
        }

        if (!anySucceeded)
            throw new InvalidOperationException($"PawnIO rejected MSR_POWER_CTL (0x1FC) write (0x{firstError:X8}); awaiting signed upstream module support.");
    }

    internal static bool IsDistanceToTjMax(string name) =>
        name.Contains("Distance to TjMax", StringComparison.OrdinalIgnoreCase)
        || name.Contains("TjMax", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Tier 1 Fallback: Directly reads `IA32_TEMPERATURE_TARGET` (`0x1A2`) and
    /// `IA32_PACKAGE_THERM_STATUS` (`0x1B1`) / per-core `IA32_THERM_STATUS_MSR` (`0x19C`)
    /// through PawnIO when Hyper-V / BIOS masks `CPUID.06H:EAX[6]` on Intel CPUs
    /// (such as i5-14400F C0/B0 steppings).
    /// </summary>
    private static float? TryReadIntelMsrPackageTemp(LibreHardwareMonitor.PawnIo.IntelMsr? intelMsr)
    {
        var pio = GetPawnIoHandle(intelMsr);
        if (pio is null || !pio.IsLoaded) return null;

        float tjMax = 100f;
        if (TryReadMsrStrict(pio, MsrTemperatureTarget, out ulong targetRaw, out _))
        {
            uint parsedTj = (uint)((targetRaw >> 16) & 0xFFUL);
            if (parsedTj is >= 50u and <= 130u) tjMax = parsedTj;
        }

        // 1. Package-level digital thermal sensor (`IA32_PACKAGE_THERM_STATUS` 0x1B1)
        if (TryReadMsrStrict(pio, MsrPackageThermStatus, out ulong pkgRaw, out _) && (pkgRaw & 0x8000_0000UL) != 0)
        {
            float temp = tjMax - (int)((pkgRaw >> 16) & 0x7FUL);
            if (temp is > 0f and < 140f) return temp;
        }

        // 2. Per-core digital thermal sensors (`IA32_THERM_STATUS_MSR` 0x19C) across logical threads
        int logicalCpus = Math.Clamp(Environment.ProcessorCount, 1, 64);
        IntPtr thread = GetCurrentThread();
        float maxCoreTemp = float.MinValue;
        bool anyCore = false;

        for (int cpu = 0; cpu < logicalCpus; cpu++)
        {
            UIntPtr prev = SetThreadAffinityMask(thread, new UIntPtr(1UL << cpu));
            try
            {
                if (TryReadMsrStrict(pio, MsrThermStatus, out ulong coreRaw, out _) && (coreRaw & 0x8000_0000UL) != 0)
                {
                    float coreTj = tjMax;
                    if (TryReadMsrStrict(pio, MsrTemperatureTarget, out ulong coreTarget, out _))
                    {
                        uint ct = (uint)((coreTarget >> 16) & 0xFFUL);
                        if (ct is >= 50u and <= 130u) coreTj = ct;
                    }
                    float temp = coreTj - (int)((coreRaw >> 16) & 0x7FUL);
                    if (temp is > 0f and < 140f)
                    {
                        anyCore = true;
                        if (temp > maxCoreTemp) maxCoreTemp = temp;
                    }
                }
            }
            finally
            {
                if (prev != UIntPtr.Zero) SetThreadAffinityMask(thread, prev);
            }
        }

        return anyCore ? maxCoreTemp : null;
    }

    /// <summary>
    /// Tier 2 Fallback: Finds a valid motherboard Super I/O or Embedded Controller
    /// CPU socket/package temperature reading (e.g. Nuvoton/ITE on LGA1700 B660/B760/Z790).
    /// </summary>
    private static float? TryFindMotherboardCpuTemp(List<Reading> readings)
    {
        float? best = null;
        int bestRank = int.MaxValue;
        foreach (var r in readings)
        {
            if (r.Kind != "temperature" || r.Value is not { } v || !float.IsFinite(v) || v <= 1f || v >= 130f)
                continue;
            if (IsDistanceToTjMax(r.Name))
                continue;
            if (r.Id.Contains("gpu", StringComparison.OrdinalIgnoreCase)
                || r.Id.Contains("nvme", StringComparison.OrdinalIgnoreCase)
                || r.Id.Contains("hdd", StringComparison.OrdinalIgnoreCase)
                || r.Id.Contains("ssd", StringComparison.OrdinalIgnoreCase))
                continue;

            string trimmed = r.Name.Trim();
            int? rank = trimmed.ToLowerInvariant() switch
            {
                "cpu package" or "cpu (tctl/tdie)" => 0,
                "cpu" or "cpu (peci)" or "peci" => 1,
                "cpu socket" or "cpu diode" or "tsi" => 2,
                _ => null
            };
            if (rank is { } rk && (rk < bestRank || (rk == bestRank && v > (best ?? float.MinValue))))
            {
                bestRank = rk;
                best = v;
            }
        }
        return best;
    }

    private static float? KelvinTenthsToCelsius(double k10)
    {
        if (!double.IsFinite(k10) || k10 <= 0) return null;
        float c = (float)((k10 / 10.0) - 273.15);
        return c is > 5.0f and < 125.0f ? MathF.Round(c, 1) : null;
    }

    /// <summary>
    /// Tier 3 Fallback: Driverless Windows ACPI Thermal Zone probe via WMI
    /// (`Win32_PerfFormattedData_Counters_ThermalZoneInformation` and `MSAcpi_ThermalZoneTemperature`),
    /// used only when kernel drivers like PawnIO are unavailable or blocked by anti-cheat / HVCI.
    /// </summary>
    private static float? TryReadWindowsAcpiCpuTemp()
    {
        long now = Environment.TickCount64;
        if (now - _lastAcpiProbeTick < 2000 && _lastAcpiProbeTick != 0)
            return _cachedAcpiTemp;
        _lastAcpiProbeTick = now;

        float? best = null;
        int bestRank = int.MaxValue;

        void Consider(string zoneName, float? celsius)
        {
            if (celsius is not { } c) return;
            string lower = zoneName.ToLowerInvariant();
            int rank = (lower.Contains("cpu") || lower.Contains("pkg") || lower.Contains("proc")) ? 0
                : (lower.Contains("tz00") || lower.Contains("tz0") || lower.Contains("thrm") || lower.Contains("acpitz")) ? 1
                : 2;
            if (rank < bestRank || (rank == bestRank && c > (best ?? float.MinValue)))
            {
                bestRank = rank;
                best = c;
            }
        }

        try
        {
            using var searcher = new ManagementObjectSearcher(
                @"root\cimv2",
                "SELECT Name, HighPrecisionTemperature, Temperature FROM Win32_PerfFormattedData_Counters_ThermalZoneInformation");
            foreach (ManagementBaseObject obj in searcher.Get())
            {
                string name = Convert.ToString(obj["Name"]) ?? "";
                float? c = null;
                if (obj["HighPrecisionTemperature"] is not null)
                    c = KelvinTenthsToCelsius(Convert.ToDouble(obj["HighPrecisionTemperature"]));
                if (c is null && obj["Temperature"] is not null)
                {
                    double k = Convert.ToDouble(obj["Temperature"]);
                    float cf = (float)(k - 273.15);
                    if (cf is > 5.0f and < 125.0f) c = MathF.Round(cf, 1);
                }
                Consider(name, c);
            }
        }
        catch (Exception) { }

        if (best is null)
        {
            try
            {
                using var searcher = new ManagementObjectSearcher(
                    @"root\wmi",
                    "SELECT InstanceName, CurrentTemperature FROM MSAcpi_ThermalZoneTemperature");
                foreach (ManagementBaseObject obj in searcher.Get())
                {
                    string name = Convert.ToString(obj["InstanceName"]) ?? "";
                    if (obj["CurrentTemperature"] is not null)
                    {
                        Consider(name, KelvinTenthsToCelsius(Convert.ToDouble(obj["CurrentTemperature"])));
                    }
                }
            }
            catch (Exception) { }
        }

        _cachedAcpiTemp = best;
        return best;
    }

    private static Report Sample(
        Computer computer,
        bool writable,
        bool admin,
        bool pawnIoLoaded,
        bool pawnIoRegistered,
        LibreHardwareMonitor.PawnIo.IntelMsr? intelMsr)
    {
        var readings = new List<Reading>();
        var channels = new List<Channel>();
        var errors = new List<string>();
        string? cpuDeviceName = null;
        Allowed.Clear();

        void Visit(IHardware hardware)
        {
            if (hardware.HardwareType == HardwareType.Cpu && cpuDeviceName is null)
                cpuDeviceName = hardware.Name;
            try { hardware.Update(); }
            catch (Exception e) { errors.Add($"{hardware.Name}: {e.Message}"); return; }
            foreach (var sensor in hardware.Sensors)
            {
                string? kind = sensor.SensorType switch
                {
                    SensorType.Temperature => "temperature",
                    SensorType.Fan => "fan",
                    SensorType.Control => "control",
                    SensorType.Power => "power",
                    SensorType.Voltage => "voltage",
                    SensorType.Clock => "clock",
                    SensorType.Load => "load",
                    _ => null
                };
                string id = sensor.Identifier.ToString();
                if (kind is not null && !(sensor.SensorType == SensorType.Temperature && IsDistanceToTjMax(sensor.Name)))
                {
                    readings.Add(new(id, hardware.Name, sensor.Name, kind, ReadingValue(hardware.HardwareType, sensor.SensorType, sensor.Value, pawnIoLoaded)));
                }
                if (sensor.Control is { } control)
                {
                    Controls[id] = control;
                    bool pump = sensor.Name.Contains("pump", StringComparison.OrdinalIgnoreCase);
                    float min = Math.Max(30, control.MinSoftwareValue), max = Math.Min(100, control.MaxSoftwareValue);
                    bool valid = float.IsFinite(min) && min <= max && max == 100;
                    bool canWrite = writable && !pump && valid;
                    if (canWrite) Allowed.Add(id);
                    channels.Add(new(id, hardware.Name, sensor.Name, min, max, canWrite,
                        pump ? "Pump software control is disabled" : !valid ? "Invalid provider bounds" : !admin ? "Administrator rights required" : !writable ? "Read-only provider" : ""));
                }
            }
            foreach (var child in hardware.SubHardware) Visit(child);
        }

        foreach (var hardware in computer.Hardware) Visit(hardware);

        // Apply 3-tier CPU temperature fallback chain when CPU package temperature is missing or null.
        string targetCpuDevice = string.IsNullOrWhiteSpace(cpuDeviceName) ? "CPU" : cpuDeviceName;
        bool hasCpuPackageTemp = readings.Exists(r =>
            r.Kind == "temperature"
            && string.Equals(r.Device, targetCpuDevice, StringComparison.OrdinalIgnoreCase)
            && (r.Name.Contains("Package", StringComparison.OrdinalIgnoreCase)
                || r.Name.Contains("Tctl", StringComparison.OrdinalIgnoreCase)
                || r.Name.Contains("Tdie", StringComparison.OrdinalIgnoreCase))
            && r.Value is > 0f and < 150f);

        bool hasAnyCpuTemp = hasCpuPackageTemp || readings.Exists(r =>
            r.Kind == "temperature"
            && string.Equals(r.Device, targetCpuDevice, StringComparison.OrdinalIgnoreCase)
            && !IsDistanceToTjMax(r.Name)
            && r.Value is > 0f and < 150f);

        if (!hasCpuPackageTemp && pawnIoLoaded && IsIntelCpu(computer))
        {
            if (TryReadIntelMsrPackageTemp(intelMsr) is { } msrTemp)
            {
                readings.Add(new("/intelcpu/0/temperature/package_msr", targetCpuDevice, "CPU Package", "temperature", msrTemp));
                hasCpuPackageTemp = true;
                hasAnyCpuTemp = true;
            }
        }

        if (!hasAnyCpuTemp)
        {
            if (TryFindMotherboardCpuTemp(readings) is { } mbTemp)
            {
                readings.Add(new("/cpu/fallback/motherboard", targetCpuDevice, "CPU Package (Motherboard)", "temperature", mbTemp));
                hasAnyCpuTemp = true;
            }
            else if (TryReadWindowsAcpiCpuTemp() is { } acpiTemp)
            {
                readings.Add(new("/cpu/fallback/acpi", targetCpuDevice, "CPU Thermal Zone (ACPI)", "temperature", acpiTemp));
                hasAnyCpuTemp = true;
            }
        }

        string notice = Notice(admin, pawnIoLoaded, pawnIoRegistered);
        if (errors.Count != 0) notice = (notice + " " + string.Join("; ", errors.Take(5))).TrimStart();
        var bdProchot = ReadBdProchot(computer, admin, pawnIoLoaded, intelMsr);
        return new("LibreHardwareMonitor 0.9.6", DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(), readings, channels, notice, bdProchot);
    }
}
