using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text.Json;
using LibreHardwareMonitor.Hardware;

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

    private static async Task<int> Main(string[] args)
    {
        if (args.Contains("--self-test")) { Leases.Test(); return 0; }
        bool admin = new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);
        bool writable = args.Contains("--control") && admin;
        // The library opens its PawnIO modules once, in Open: a driver
        // installed later is only used after the helper starts again.
        bool pawnIo = admin && PawnIoInstalled();
        var computer = new Computer { IsCpuEnabled = true, IsGpuEnabled = true,
            IsMotherboardEnabled = admin, IsStorageEnabled = true, IsControllerEnabled = admin };
        LibreHardwareMonitor.PawnIo.IntelMsr? intelMsr = null;
        int exitCode = 0;
        try
        {
            computer.Open();
            if (pawnIo && IsIntelCpu(computer))
            {
                try { intelMsr = new LibreHardwareMonitor.PawnIo.IntelMsr(); }
                catch (Exception) { intelMsr = null; }
            }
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
                        switch (root.GetProperty("op").GetString())
                        {
                            case "sample": report = Sample(computer, writable, admin, pawnIo, intelMsr); break;
                            case "set_bd_prochot":
                                bool disable = root.GetProperty("disable").GetBoolean();
                                SetBdProchot(computer, admin, pawnIo, intelMsr, disable);
                                report = Sample(computer, writable, admin, pawnIo, intelMsr);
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
                                    // Register rollback before entering the device API, including
                                    // the case where it partially writes and then throws.
                                    Leases.Apply(id, control.SetDefault, () => control.SetSoftware(value));
                                }
                                break;
                            default: throw new InvalidOperationException("Unknown hardware request");
                        }
                    }
                    Console.WriteLine(JsonSerializer.Serialize(new { protocol = 2, request_id = requestId, report }, Json));
                }
                catch (Exception e) { Console.WriteLine(JsonSerializer.Serialize(new { protocol = 2, request_id = requestId, error = e.Message }, Json)); }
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
        // driver it reads zeros and reports no error: do not present those
        // as measured values.
        bool requiresAccess = device == HardwareType.Cpu && kind is SensorType.Temperature or SensorType.Power or SensorType.Voltage or SensorType.Clock;
        return (!requiresAccess || registers) && value is { } v && float.IsFinite(v) ? v : null;
    }

    private static bool PawnIoInstalled()
    {
        try { return LibreHardwareMonitor.PawnIo.PawnIo.IsInstalled; }
        catch (Exception) { return false; }
    }

    internal static string Notice(bool admin, bool pawnIo) =>
        !admin ? "CPU temperature, power and clocks, motherboard sensors and fan controls need administrator rights: run elevated, or read them through the Housecat TaskMan service."
        : !pawnIo ? "CPU temperature, power and clocks and motherboard sensors need the PawnIO driver, which is not installed. Install it from https://pawnio.eu or with winget install namazso.PawnIO, then restart the Housecat TaskMan service or Windows."
        : "";

    private static async Task<string?> ReadLineBounded()
    {
        // ReadLineAsync would allocate an unbounded request before checking it.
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

    private const uint MsrPowerCtl = 0x1FC;
    private const uint MsrPerfLimitReasons = 0x64F;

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

    private static BdProchot ReadBdProchot(Computer computer, bool admin, bool pawnIo, LibreHardwareMonitor.PawnIo.IntelMsr? intelMsr)
    {
        bool intel = IsIntelCpu(computer);
        if (!intel)
            return new(false, null, null, null, false, "");
        if (!admin)
            return new(true, null, null, null, false, "Administrator rights or the elevated TaskCat service are required to access Intel MSR registers.");
        var pio = GetPawnIoHandle(intelMsr);
        if (!pawnIo || pio is null || !pio.IsLoaded)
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

    private static void SetBdProchot(Computer computer, bool admin, bool pawnIo, LibreHardwareMonitor.PawnIo.IntelMsr? intelMsr, bool disable)
    {
        if (!IsIntelCpu(computer))
            throw new InvalidOperationException("BD-PROCHOT control is only supported on Intel CPUs.");
        if (!admin)
            throw new InvalidOperationException("Administrator rights or the elevated TaskCat service are required.");
        var pio = GetPawnIoHandle(intelMsr);
        if (!pawnIo || pio is null || !pio.IsLoaded)
            throw new InvalidOperationException("PawnIO driver is not installed or loaded.");
        if (!TryReadMsrStrict(pio, MsrPowerCtl, out ulong current, out int readHr))
            throw new InvalidOperationException($"PawnIO denied reading MSR_POWER_CTL (0x1FC) (0x{readHr:X8}); awaiting signed upstream module support.");

        ulong updated = disable ? (current & ~1UL) : (current | 1UL);

        // Write MSR_POWER_CTL (0x1FC) across every logical processor so core-scoped
        // C-state wakes or SMM transitions on multi-core Intel CPUs (e.g. i9-9900K)
        // never leave any logical thread with Bit 0 still set.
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

    private static Report Sample(Computer computer, bool writable, bool admin, bool pawnIo, LibreHardwareMonitor.PawnIo.IntelMsr? intelMsr)
    {
        var readings = new List<Reading>(); var channels = new List<Channel>();
        var errors = new List<string>();
        Allowed.Clear();
        void Visit(IHardware hardware)
        {
            try { hardware.Update(); }
            catch (Exception e) { errors.Add($"{hardware.Name}: {e.Message}"); return; }
            foreach (var sensor in hardware.Sensors)
            {
                string? kind = sensor.SensorType switch {
                    SensorType.Temperature => "temperature", SensorType.Fan => "fan", SensorType.Control => "control",
                    SensorType.Power => "power", SensorType.Voltage => "voltage", SensorType.Clock => "clock", SensorType.Load => "load", _ => null };
                string id = sensor.Identifier.ToString();
                if (kind is not null)
                    readings.Add(new(id, hardware.Name, sensor.Name, kind, ReadingValue(hardware.HardwareType, sensor.SensorType, sensor.Value, pawnIo)));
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
        string notice = Notice(admin, pawnIo);
        if (errors.Count != 0) notice = (notice + " " + string.Join("; ", errors.Take(5))).TrimStart();
        var bdProchot = ReadBdProchot(computer, admin, pawnIo, intelMsr);
        return new("LibreHardwareMonitor 0.9.6", DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(), readings, channels, notice, bdProchot);
    }
}
