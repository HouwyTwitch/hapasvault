// SPDX-License-Identifier: GPL-3.0-or-later
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace HapasVault.Core;

public sealed record TokenInfo(bool Paired, bool SetupDone, bool Unlocked, uint Protocol, uint Count, uint UptimeSeconds,
                               uint UsedBytes = 0, uint CapacityBytes = 0)
{
    /// <summary>Прошивка сообщает занятое место и хранилище открыто.</summary>
    public bool StorageKnown => CapacityBytes > 0 && Unlocked;
    public double StorageFraction => CapacityBytes > 0 ? Math.Clamp((double)UsedBytes / CapacityBytes, 0, 1) : 0;
    public uint FreeBytes => CapacityBytes > UsedBytes ? CapacityBytes - UsedBytes : 0;

    /// <summary>Сколько ещё записей среднего (по хранилищу) размера поместится.</summary>
    public uint EstimatedMoreEntries
    {
        get
        {
            const uint header = 6, typical = 110;   // заголовок хранилища; запись «сайт, логин, пароль»
            uint avg = Count > 0 && UsedBytes > header ? Math.Max(32u, (UsedBytes - header) / Count) : typical;
            return FreeBytes / avg;
        }
    }
}

/// <summary>Как искать токен. Auto и Simulator — только в сборках с симулятором
/// (<see cref="TokenClient.SimulatorAvailable"/>), иначе это то же, что Usb.</summary>
public enum TokenConnection { Auto, Usb, Simulator }

/// <summary>Через что подключены сейчас.</summary>
public enum TokenTransport { None, Simulator, Usb }

public sealed record VaultItem(uint Id, string Category, string Name, OtpKind Otp = OtpKind.None, bool SteamConfirmations = false);

/// <summary>Подключённый токен до сессии: отпечаток ключа, настроен ли, сколько ПК привязано.</summary>
public sealed record TokenWho(string Id, bool SetupDone, int PcCount);

/// <summary>Токен, известный этому ПК (до 4). Active — подключён сейчас.</summary>
public sealed record KnownToken(int Index, string Id, string Label, bool Active);

/// <summary>Компьютер, привязанный к токену (до 4). IsMe — этот ПК.</summary>
public sealed record PairedPc(int Slot, bool IsMe, string Id, string Label);

/// <summary>SteamID записи и (по запросу) код восстановления.</summary>
public sealed record SteamInfo(ulong SteamId, string? RevocationCode);

public sealed record Credential(string Login, string Password);

/// <summary>Запись журнала токена. Ago — сколько секунд назад (по аптайму токена).</summary>
public sealed record LogRecord(uint UptimeSeconds, byte Command, byte Status, uint ItemId, uint AgoSeconds)
{
    public bool Ok => Status == 0;
}

/// <summary>
/// Асинхронная обёртка над pmapi. Вызовы выполняются по одному в пуле потоков:
/// Argon2id (64 МиБ) и сеть не блокируют UI.
/// </summary>
public sealed unsafe partial class TokenClient : ITokenClient
{
    public const ushort DefaultPort = 47123;
    public const int MaxField = 255;      // PM_MAX_STR, байт UTF-8
    public const int MaxPassword = 1024;  // PM_MAX_PASSWORD

    private readonly SemaphoreSlim _gate = new(1, 1);
    private nint _h;

    public TokenClient(string identityPath)
    {
        string? dir = Path.GetDirectoryName(Path.GetFullPath(identityPath));
        if (dir != null) Directory.CreateDirectory(dir);
        _h = Native.pmapi_create(identityPath);
        if (_h == 0) throw new TokenException(TokenError.Other, "Не удалось инициализировать клиент токена.");
    }

    public ushort Port { get; set; } = DefaultPort;
    /// <summary>По умолчанию — только USB: симулятор включается явно (предрелизные сборки).</summary>
    public TokenConnection Connection { get; set; } = TokenConnection.Usb;
    /// <summary>Явный последовательный порт вместо поиска по USB (тесты: pty симулятора).</summary>
    public string? SerialPath { get; set; }
    public TokenTransport Transport => (TokenTransport)Native.pmapi_transport(Handle);

    /// <summary>Порт подключённого USB-токена ("COM5") или null. Ничего не открывает.</summary>
    public static string? FindUsb()
    {
        byte* buf = stackalloc byte[64];
        return Native.pmapi_find_usb(buf, 64) == 1 ? Native.Utf8(buf) : null;
    }

    public static int NativeVersion => Native.pmapi_version();

    private static readonly Lazy<bool> _simulator = new(() =>
    {
        try { return Native.pmapi_has_simulator() != 0; }
        catch (Exception e) when (e is DllNotFoundException or EntryPointNotFoundException) { return false; }
    });

    /// <summary>
    /// Есть ли в pmapi транспорт симулятора (тестовый токен на 127.0.0.1). В стабильных
    /// выпусках его нет: любой локальный процесс мог бы слушать порт и выдать себя за токен.
    /// </summary>
    public static bool SimulatorAvailable => _simulator.Value;

    /// <summary>Режим, который действует в этой сборке: без симулятора — всегда USB.</summary>
    public static TokenConnection Effective(TokenConnection mode) =>
        SimulatorAvailable ? mode : TokenConnection.Usb;

    public bool IsPaired => Native.pmapi_is_paired(Handle) != 0;
    public bool HasKey => Native.pmapi_has_key(Handle) != 0;
    public bool IsAttached => Native.pmapi_is_attached(Handle) != 0;

    private nint Handle => _h != 0 ? _h : throw new ObjectDisposedException(nameof(TokenClient));

    /// <summary>Параметры Argon2id. Только для тестов: должны совпадать на всех ПК.</summary>
    public void SetArgon(uint kib, uint passes) => Native.pmapi_set_argon(Handle, kib, passes);

    /// <summary>Вызов pmapi, возвращающий код: ненулевой код — исключение.</summary>
    private Task Call(Func<nint, int> f, bool connecting = false) =>
        Run(h => { Check(f(h), connecting); return 0; });

    private static void Check(int rc, bool connecting = false)
    {
        if (rc != 0) throw TokenException.FromCode(rc, connecting);
    }

    // ---------- соединение ----------

    public Task AttachAsync()
    {
        ushort port = Port;
        var mode = Connection;
        string? serial = SerialPath;
        bool sim = SimulatorAvailable;
        return Call(h =>
        {
            if (serial != null) return Native.pmapi_attach_serial(h, serial);
            // без симулятора в сборке: «Симулятор» — нет устройства, «Авто» — то же, что USB
            if (mode == TokenConnection.Simulator) return sim ? Native.pmapi_attach(h, port) : TokenException.NoDeviceCode;
            int rc = Native.pmapi_attach_usb(h);
            // «Авто»: нет USB-токена — пробуем симулятор
            return rc == TokenException.NoDeviceCode && mode == TokenConnection.Auto && sim ? Native.pmapi_attach(h, port) : rc;
        }, connecting: true);
    }

    public Task DetachAsync() => Call(h => { Native.pmapi_detach(h); return 0; });

    public Task ConnectAsync() => Call(h => Native.pmapi_connect(h), connecting: true);

    public Task PairAsync() => Call(h => Native.pmapi_pair(h), connecting: true);

    public Task PairWithWordsAsync(string words)
    {
        string w = string.Join(' ', words.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));
        return Call(h => Native.pmapi_pair_words(h, w), connecting: true);
    }

    public Task<TokenWho> WhoAsync() => Run(h =>
    {
        byte* id = stackalloc byte[8];
        Check(Native.pmapi_who(h, id, out int setup, out int pcs));
        return new TokenWho(Convert.ToHexString(new ReadOnlySpan<byte>(id, 8)), setup != 0, pcs);
    });

    public IReadOnlyList<KnownToken> KnownTokens
    {
        get
        {
            if (IsLocal) return LocalTokens();
            var list = new List<KnownToken>();
            byte* id = stackalloc byte[8];
            byte* label = stackalloc byte[64];
            int n = Native.pmapi_token_count(Handle);
            for (int i = 0; i < n; i++)
                if (Native.pmapi_token_get(Handle, i, id, label, 64, out int active) == 0)
                    list.Add(new KnownToken(i, Convert.ToHexString(new ReadOnlySpan<byte>(id, 8)), Native.Utf8(label), active != 0));
            return list;
        }
    }

    public Task RenameTokenAsync(int index, string label) =>
        IsLocal ? RenameLocalAsync(index, label) : Call(h => Native.pmapi_token_rename(h, index, label));
    public Task ForgetTokenAsync(int index) => Call(h => Native.pmapi_token_forget(h, index));

    public Task<IReadOnlyList<PairedPc>> GetPcsAsync() => Run<IReadOnlyList<PairedPc>>(h =>
    {
        var list = new List<PairedPc>();
        var gc = GCHandle.Alloc(list);
        try
        {
            Check(Native.pmapi_pc_list(h, &OnPc, GCHandle.ToIntPtr(gc)));
        }
        finally
        {
            gc.Free();
        }
        return list;
    });

    [UnmanagedCallersOnly]
    private static void OnPc(nint ctx, int slot, int me, byte* id, byte* label)
    {
        var list = (List<PairedPc>)GCHandle.FromIntPtr(ctx).Target!;
        list.Add(new PairedPc(slot, me != 0, Convert.ToHexString(new ReadOnlySpan<byte>(id, 8)), Native.Utf8(label)));
    }

    public Task RemovePcAsync(int slot) => Call(h => Native.pmapi_pc_remove(h, slot));
    public Task SetPcLabelAsync(string label) => Call(h => Native.pmapi_pc_label(h, label));

    public Task ForgetPairingAsync() => Call(h => Native.pmapi_forget_pairing(h));

    public Task<TokenInfo> GetInfoAsync() => Run(h =>
    {
        Check(Native.pmapi_info(h, out var i));
        return new TokenInfo(i.Paired != 0, i.SetupDone != 0, i.Unlocked != 0, i.Proto, i.Count, i.UptimeS, i.Used, i.Capacity);
    });

    // ---------- настройка, восстановление, замок ----------

    public Task<string[]> BeginSetupAsync() => Run(h =>
    {
        byte* buf = stackalloc byte[512];
        try
        {
            Check(Native.pmapi_setup_begin(h, buf, 512));
            return Native.Utf8(buf).Split(' ', StringSplitOptions.RemoveEmptyEntries);
        }
        finally
        {
            new Span<byte>(buf, 512).Clear();
        }
    });

    public Task CommitSetupAsync(string masterPassword) => Call(h =>
    {
        using var pw = new Utf8Secret(masterPassword);
        return Native.pmapi_setup_commit(h, pw.Pointer);
    });

    public Task RestoreAsync(string words, string masterPassword, byte[]? backup) => Call(h =>
    {
        using var w = new Utf8Secret(words);
        using var pw = new Utf8Secret(masterPassword);
        fixed (byte* b = backup)
            return Native.pmapi_restore(h, w.Pointer, pw.Pointer, b, (nuint)(backup?.Length ?? 0));
    });

    public Task UnlockAsync(string masterPassword) => Call(h =>
    {
        using var pw = new Utf8Secret(masterPassword);
        return Native.pmapi_unlock(h, pw.Pointer);
    });

    public Task LockAsync() => Call(h => Native.pmapi_lock(h));

    // ---------- записи ----------

    public Task<IReadOnlyList<VaultItem>> ListAsync() => Run<IReadOnlyList<VaultItem>>(h =>
    {
        var items = new List<VaultItem>();
        var gc = GCHandle.Alloc(items);
        try
        {
            Check(Native.pmapi_list(h, &OnItem, GCHandle.ToIntPtr(gc)));
        }
        finally
        {
            gc.Free();
        }
        return items;
    });

    [UnmanagedCallersOnly]
    private static void OnItem(nint ctx, uint id, byte* category, byte* name, byte otp)
    {
        var items = (List<VaultItem>)GCHandle.FromIntPtr(ctx).Target!;
        // 3 — Steam Guard с подтверждениями (core/otp.h, OTP_STEAM_MOBILE)
        var kind = otp switch { 1 => OtpKind.Totp, 2 or 3 => OtpKind.Steam, _ => OtpKind.None };
        items.Add(new VaultItem(id, Native.Utf8(category), Native.Utf8(name), kind, otp == 3));
    }

    public Task<Credential> GetAsync(uint id) => Run(h =>
    {
        const int loginCap = MaxField + 1, pwCap = MaxPassword + 1;
        byte* login = stackalloc byte[loginCap];
        byte* pw = stackalloc byte[pwCap];
        try
        {
            Check(Native.pmapi_get(h, id, login, loginCap, pw, pwCap));
            return new Credential(Native.Utf8(login), Native.Utf8(pw));
        }
        finally
        {
            new Span<byte>(login, loginCap).Clear();
            new Span<byte>(pw, pwCap).Clear();
        }
    });

    /// <summary>Проверить длины полей до отправки. null — всё в порядке.</summary>
    public static string? Validate(string category, string name, string login, string password)
    {
        if (string.IsNullOrWhiteSpace(name)) return "Укажите название.";
        if (Encoding.UTF8.GetByteCount(category) > MaxField) return "Слишком длинная категория.";
        if (Encoding.UTF8.GetByteCount(name) > MaxField) return "Слишком длинное название.";
        if (Encoding.UTF8.GetByteCount(login) > MaxField) return "Слишком длинный логин.";
        if (Encoding.UTF8.GetByteCount(password) > MaxPassword) return "Слишком длинный пароль.";
        return null;
    }

    public Task<uint> AddAsync(string category, string name, string login, string password, OtpSecret? otp = null)
    {
        if (Validate(category, name, login, password) is { } err)
            throw new TokenException(TokenError.BadArgs, err);
        byte[] blob = otp?.ToBlob() ?? [];
        return Run(h =>
        {
            using var c = new Utf8Secret(category);
            using var n = new Utf8Secret(name);
            using var l = new Utf8Secret(login);
            using var p = new Utf8Secret(password);
            try
            {
                fixed (byte* o = blob)
                {
                    Check(Native.pmapi_add_otp(h, c.Pointer, n.Pointer, l.Pointer, p.Pointer, o, (nuint)blob.Length, out uint id));
                    return id;
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(blob);
            }
        });
    }

    public Task UpdateAsync(uint id, string category, string name, string login, string password, OtpChange otp, OtpSecret? secret = null)
    {
        if (Validate(category, name, login, password) is { } err)
            throw new TokenException(TokenError.BadArgs, err);
        if (otp == OtpChange.Set && secret == null) throw new ArgumentNullException(nameof(secret));
        byte[] blob = otp == OtpChange.Set ? secret!.ToBlob() : [];
        return Call(h =>
        {
            using var c = new Utf8Secret(category);
            using var n = new Utf8Secret(name);
            using var l = new Utf8Secret(login);
            using var p = new Utf8Secret(password);
            try
            {
                fixed (byte* o = blob)
                    return Native.pmapi_update(h, id, c.Pointer, n.Pointer, l.Pointer, p.Pointer, (int)otp, o, (nuint)blob.Length);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(blob);
            }
        });
    }

    public Task<OtpCode> GetOtpAsync(uint id, DateTimeOffset? at = null) => Run(h =>
    {
        var when = at ?? DateTimeOffset.UtcNow;
        byte* code = stackalloc byte[16];
        try
        {
            Check(Native.pmapi_otp(h, id, (ulong)when.ToUnixTimeSeconds(), code, 16, out byte type, out byte period));
            int p = Math.Max(1, (int)period);
            long next = (when.ToUnixTimeSeconds() / p + 1) * p;
            return new OtpCode(Native.Utf8(code), (OtpKind)type, p, DateTimeOffset.FromUnixTimeSeconds(next));
        }
        finally
        {
            new Span<byte>(code, 16).Clear();
        }
    });

    public Task<byte[]> GetSteamConfirmationKeyAsync(uint id, long unixTime, string tag) => Run(h =>
    {
        var key = new byte[20];
        fixed (byte* k = key)
            Check(Native.pmapi_steam_conf(h, id, (ulong)unixTime, tag, k));
        return key;
    });

    public Task<SteamInfo> GetSteamInfoAsync(uint id, bool revocationCode = false) => Run(h =>
    {
        byte* rev = stackalloc byte[32];
        Check(Native.pmapi_steam_info(h, id, out ulong sid, revocationCode ? rev : null, revocationCode ? 32u : 0u));
        return new SteamInfo(sid, revocationCode ? Native.Utf8(rev) : null);
    });

    public Task DeleteAsync(uint id) => Call(h => Native.pmapi_delete(h, id));

    public Task<IReadOnlyList<LogRecord>> GetLogAsync() => Run<IReadOnlyList<LogRecord>>(h =>
    {
        Check(Native.pmapi_info(h, out var info));
        var rows = new List<LogRecord>();
        var gc = GCHandle.Alloc(rows);
        try
        {
            Check(Native.pmapi_log(h, &OnLog, GCHandle.ToIntPtr(gc)));
        }
        finally
        {
            gc.Free();
        }
        // новые сверху; «сколько назад» — по аптайму токена (часов у него нет)
        return rows.Select(r => r with { AgoSeconds = info.UptimeS >= r.UptimeSeconds ? info.UptimeS - r.UptimeSeconds : 0 })
                   .Reverse().ToList();
    });

    [UnmanagedCallersOnly]
    private static void OnLog(nint ctx, uint uptime, byte cmd, byte status, uint id)
    {
        var rows = (List<LogRecord>)GCHandle.FromIntPtr(ctx).Target!;
        rows.Add(new LogRecord(uptime, cmd, status, id, 0));
    }

    public Task<byte[]> BackupAsync() => Run(h =>
    {
        var buf = new byte[Native.pmapi_max_backup()];
        nuint len;
        fixed (byte* p = buf)
            Check(Native.pmapi_backup(h, p, (nuint)buf.Length, out len));
        return buf[..(int)len];
    });

    public Task FactoryResetAsync() => Call(h => Native.pmapi_factory_reset(h));

    public void Dispose()
    {
        if (_h == 0) return;
        _gate.Wait();
        try
        {
            Native.pmapi_destroy(_h);
            _h = 0;
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>Строка UTF-8 с нулём в закреплённом массиве; затирается при Dispose.</summary>
    private sealed class Utf8Secret : IDisposable
    {
        private readonly byte[] _buf;
        private readonly GCHandle _pin;

        public Utf8Secret(string s)
        {
            _buf = GC.AllocateUninitializedArray<byte>(Encoding.UTF8.GetByteCount(s) + 1, pinned: true);
            Encoding.UTF8.GetBytes(s, _buf);
            _buf[^1] = 0;
            _pin = GCHandle.Alloc(_buf, GCHandleType.Pinned);
        }

        public byte* Pointer => (byte*)_pin.AddrOfPinnedObject();

        public void Dispose()
        {
            CryptographicOperations.ZeroMemory(_buf);
            _pin.Free();
        }
    }
}
