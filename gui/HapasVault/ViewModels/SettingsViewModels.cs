// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.ObjectModel;
using System.Globalization;
using System.IO;
using System.Windows.Media;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using HapasVault.Core;
using HapasVault.Platform;
using HapasVault.Theming;
using Microsoft.Win32;

namespace HapasVault.ViewModels;

public sealed record LogRow(string IconKey, string Title, string Subtitle, bool Ok, string StatusText);

/// <summary>Журнал операций токена (последние 32, хранится в RAM токена).</summary>
public sealed partial class LogViewModel(ShellViewModel shell) : ObservableObject
{
    public ObservableCollection<LogRow> Rows { get; } = new();

    [ObservableProperty] private bool _isLoading;
    [ObservableProperty] private string _summary = "";

    private static (string Icon, string Title) Describe(byte cmd) => cmd switch
    {
        0x21 => ("Icon.Encrypted", "Создание хранилища"),
        0x22 => ("Icon.RestartAlt", "Восстановление"),
        0x30 => ("Icon.LockOpen", "Открытие хранилища"),
        0x41 => ("Icon.Key", "Расшифровка записи"),
        0x42 => ("Icon.Add", "Новая запись"),
        0x43 => ("Icon.Delete", "Удаление записи"),
        0x44 => ("Icon.Edit", "Изменение записи"),
        0x45 => ("Icon.ShieldLock", "Одноразовый код"),
        0x46 => ("Icon.SwapHoriz", "Подтверждение Steam"),
        0x47 => ("Icon.Key", "Код восстановления Steam"),
        0x51 => ("Icon.Download", "Резервная копия"),
        _ => ("Icon.Info", $"Команда 0x{cmd:X2}"),
    };

    [RelayCommand]
    public async Task LoadAsync()
    {
        IsLoading = true;
        var rows = await shell.RunAsync(() => shell.Token.GetLogAsync());
        IsLoading = false;
        if (rows == null) return;
        Rows.Clear();
        foreach (var r in rows)
        {
            var (icon, title) = Describe(r.Command);
            string sub = Ru.Ago(r.AgoSeconds) + (r.ItemId != 0 ? $" · запись #{r.ItemId}" : "");
            Rows.Add(new LogRow(r.Ok ? icon : "Icon.Error", title, sub, r.Ok, r.Ok ? "" : TokenException.DescribeStatus(r.Status)));
        }
        int fails = rows.Count(r => !r.Ok);
        Summary = Ru.Plural(rows.Count, "операция", "операции", "операций") +
                  (fails > 0 ? $" · неудачных: {fails}" : " · все успешны");
    }
}

public sealed partial class Swatch(string name, Color? seed) : ObservableObject
{
    public string Name { get; } = name;
    public Color? Seed { get; } = seed;
    public bool IsAccent => Seed == null;
    public Brush Brush { get; } = new SolidColorBrush(seed ?? ThemeManager.WindowsAccent() ?? ThemeManager.DefaultSeed);
    [ObservableProperty] private bool _isSelected;
}

public sealed partial class PcItem(PairedPc pc, SettingsViewModel owner) : ObservableObject
{
    public PairedPc Pc => pc;
    public string Title => pc.Label.Length > 0 ? pc.Label : "Компьютер без имени";
    public string Subtitle => (pc.IsMe ? "этот компьютер · " : "") + $"ключ {pc.Id[..4]}…{pc.Id[^4..]}";
    public bool IsMe => pc.IsMe;

    [RelayCommand]
    private Task Remove() => owner.RemovePcAsync(this);
}

public sealed partial class TokenItem(KnownToken t, SettingsViewModel owner) : ObservableObject
{
    public KnownToken Token => t;
    public string Title => t.Label;
    public string Subtitle => (t.Active ? "подключён сейчас · " : "") + $"ключ {t.Id[..4]}…{t.Id[^4..]}";
    public bool Active => t.Active;

    [RelayCommand]
    private Task Forget() => owner.ForgetTokenAsync(this);
}

/// <summary>Настройки: оформление, безопасность, токен.</summary>
public sealed partial class SettingsViewModel : ObservableObject
{
    private readonly ShellViewModel _shell;
    private bool _loading = true;

    public SettingsViewModel(ShellViewModel shell)
    {
        _shell = shell;
        var s = shell.Settings;
        Swatches.Add(new Swatch("Акцент Windows", null));
        foreach (var (name, seed) in ThemeManager.Presets) Swatches.Add(new Swatch(name, seed));
        foreach (var w in Swatches)
            w.IsSelected = w.Seed is { } c ? s.Seed == ToArgb(c) : s.Seed == null;
        Theme = s.Theme;
        Palette = s.Palette;
        AutoLock = s.AutoLockMinutes;
        LockWithWindows = s.LockWithWindows;
        ClearClipboard = s.ClearClipboard;
        PortText = s.Port.ToString(CultureInfo.InvariantCulture);
        RadialEnabled = s.RadialEnabled;
        Hotkey = s.Hotkey;
        AutoTypeEnter = s.AutoTypeEnter;
        HideFromCapture = s.HideFromCapture;
        CheckUpdates = s.CheckUpdates;
        SteamProxy = s.SteamProxy;
        CloseToTray = s.CloseToTray;
        StartWithWindows = !_shell.IsDemo && Platform.Autostart.IsEnabled;
        Connection = TokenClient.Effective(s.Connection);
        _loading = false;
        shell.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName != nameof(ShellViewModel.Update)) return;
            OnPropertyChanged(nameof(UpdateTitle));
            OnPropertyChanged(nameof(UpdateText));
        };
    }

    public ShellViewModel Shell => _shell;

    // ---- привязки: до 4 ПК на токен, до 4 токенов на ПК ----
    public ObservableCollection<PcItem> Pcs { get; } = new();
    public ObservableCollection<TokenItem> Tokens { get; } = new();
    [ObservableProperty] private string _pcsTitle = "Компьютеры этого токена";
    [ObservableProperty] private string _tokensTitle = "Токены этого компьютера";

    // ---- локальное издание: имя токена и смена ----
    public bool IsLocal => _shell.Local != null;
    [ObservableProperty] private string _localName = "";

    [RelayCommand]
    private Task SwitchToken() => _shell.ShowTokensAsync();

    [RelayCommand]
    private async Task RenameLocal()
    {
        string name = LocalName.Trim();
        if (name.Length == 0 || _shell.Token.KnownTokens.FirstOrDefault(t => t.Active) is not { } cur) return;
        if (!await _shell.RunAsync(() => _shell.Token.RenameTokenAsync(cur.Index, name))) return;
        _shell.LocalName = LocalName = _shell.Token.KnownTokens.FirstOrDefault(t => t.Active)?.Label ?? name;
        _shell.Snackbar.Show($"Токен переименован: «{LocalName}»");
    }

    private async Task LoadBindingsAsync()
    {
        if (IsLocal)
        {
            LocalName = _shell.LocalName;
            return;
        }
        Tokens.Clear();
        foreach (var t in _shell.Token.KnownTokens) Tokens.Add(new TokenItem(t, this));
        TokensTitle = $"Токены этого компьютера · {Tokens.Count} из 4";
        var pcs = await _shell.RunAsync(() => _shell.Token.GetPcsAsync());
        Pcs.Clear();
        foreach (var p in pcs ?? []) Pcs.Add(new PcItem(p, this));
        PcsTitle = $"Компьютеры этого токена · {Pcs.Count} из 4";
    }

    public async Task RemovePcAsync(PcItem item)
    {
        bool ok = await _shell.ShowDialogAsync(new ConfirmDialogViewModel
        {
            Title = item.IsMe ? "Отвязать этот компьютер?" : $"Отвязать «{item.Title}»?",
            Message = item.IsMe
                ? "Токен забудет этот компьютер, хранилище закроется. Вернуть — по 24 словам на экране привязки."
                : "Токен перестанет работать с тем компьютером, даже если ключ ПК украден. Вернуть — по 24 словам на том ПК.",
            ConfirmText = "Отвязать",
            IsDanger = true,
            IconKey = "Icon.Devices",
        });
        if (!ok || !await _shell.RunAsync(() => _shell.Token.RemovePcAsync(item.Pc.Slot))) return;
        if (item.IsMe)
        {
            await _shell.Token.ForgetPairingAsync();
            _shell.Page = null;
            await _shell.RefreshAsync();
            return;
        }
        _shell.Snackbar.Show($"«{item.Title}» отвязан");
        await LoadBindingsAsync();
    }

    public async Task ForgetTokenAsync(TokenItem item)
    {
        bool ok = await _shell.ShowDialogAsync(new ConfirmDialogViewModel
        {
            Title = $"Забыть «{item.Title}»?",
            Message = "Этот компьютер удалит ключ к токену. Сам токен и записи на нём не меняются; " +
                      "чтобы и токен забыл этот ПК, отвяжите его в списке компьютеров. Вернуть — по 24 словам.",
            ConfirmText = "Забыть",
            IsDanger = true,
            IconKey = "Icon.Usb",
        });
        if (!ok || !await _shell.RunAsync(() => _shell.Token.ForgetTokenAsync(item.Token.Index))) return;
        if (item.Active)
        {
            _shell.Page = null;
            await _shell.RefreshAsync();
            return;
        }
        await LoadBindingsAsync();
    }

    [RelayCommand]
    private Task Duplicate() => _shell.ShowDialogAsync(new DuplicateDialogViewModel(_shell));
    public ObservableCollection<Swatch> Swatches { get; } = new();
    public bool IsDemo => _shell.IsDemo;
    public string Version => Services.UpdateChecker.DisplayVersion;

    public string UpdateTitle => _shell.Update is { } u ? $"Доступна версия {u.Version.ToString(3)}" : $"Версия {Version}";
    public string UpdateText => _checking ? "Проверяю…"
        : _shell.Update != null ? "Откроется страница релиза на GitHub: архив и контрольные суммы SHA-256"
        : Services.UpdateChecker.IsDevBuild ? "Локальная сборка: проверка обновлений отключена"
        : _checked ? "Это последняя версия" : "Новые версии публикуются автоматически после проверки CI";

    private bool _checking, _checked;

    [RelayCommand]
    private async Task CheckUpdate()
    {
        _checking = true;
        Notify();
        _checked = await _shell.CheckUpdatesAsync(silent: false);
        _checking = false;
        Notify();

        void Notify()
        {
            OnPropertyChanged(nameof(UpdateTitle));
            OnPropertyChanged(nameof(UpdateText));
        }
    }

    [RelayCommand]
    private void OpenUpdate()
    {
        if (_shell.Update is { } u) Services.UpdateChecker.Open(u);
    }

    [ObservableProperty] private ThemeMode _theme;
    [ObservableProperty] private PaletteStyle _palette;
    [ObservableProperty] private int _autoLock;
    [ObservableProperty] private bool _lockWithWindows;
    [ObservableProperty] private bool _clearClipboard;
    [ObservableProperty] private string _portText = "";
    [ObservableProperty] private string? _portError;
    [ObservableProperty] private string _tokenText = "";
    [ObservableProperty] private bool _radialEnabled;
    [ObservableProperty] private HotkeyChoice _hotkey;
    [ObservableProperty] private bool _autoTypeEnter;
    [ObservableProperty] private bool _hideFromCapture;
    [ObservableProperty] private bool _checkUpdates;
    [ObservableProperty] private string _steamProxy = "";
    [ObservableProperty] private bool _closeToTray;
    [ObservableProperty] private bool _startWithWindows;
    [ObservableProperty] private string? _steamProxyError;
    [ObservableProperty] private string _steamStatus = "Подтверждения Steam идут на steamcommunity.com, вход — через api.steampowered.com";
    [ObservableProperty] private bool _steamChecking;
    [ObservableProperty] [NotifyPropertyChangedFor(nameof(ShowPort))] private TokenConnection _connection;
    /// <summary>Выбор «Авто / USB / Симулятор» — только в сборках с симулятором.</summary>
    public bool SimulatorAvailable => TokenClient.SimulatorAvailable;
    public bool ShowPort => SimulatorAvailable && Connection != TokenConnection.Usb;

    private static uint ToArgb(Color c) => (uint)(c.A << 24 | c.R << 16 | c.G << 8 | c.B);

    public async Task LoadAsync()
    {
        var info = await _shell.RunAsync(() => _shell.Token.GetInfoAsync());
        await LoadBindingsAsync();
        if (info != null)
            TokenText = (Tokens.FirstOrDefault(t => t.Active) is { } cur ? $"«{cur.Title}» · " : "") +
                        (_shell.Token.Transport == TokenTransport.Usb ? "USB" : _shell.IsDemo ? "Демо" : "Симулятор") +
                        $" · протокол v{info.Protocol} · {Ru.Plural(info.Count, "запись", "записи", "записей")} · " +
                        $"работает {Ru.Duration(info.UptimeSeconds)}";
        if (info == null) return;
        StorageKnown = info.StorageKnown;
        StorageValue = info.StorageFraction;
        StorageWarn = info.StorageFraction >= 0.85;
        StorageText = info.StorageKnown
            ? $"Занято {Ru.Bytes(info.UsedBytes)} из {Ru.Bytes(info.CapacityBytes)} ({info.StorageFraction:P0})"
            : "Прошивка токена не сообщает занятое место — обновите её";
        StorageHint = info.StorageKnown
            ? info.FreeBytes == 0
                ? "Места нет: удалите ненужные записи"
                : $"Свободно {Ru.Bytes(info.FreeBytes)} — поместится ещё примерно {Ru.Plural(info.EstimatedMoreEntries, "запись", "записи", "записей")} такого же размера"
            : "";
    }

    [ObservableProperty] private bool _storageKnown;
    [ObservableProperty] private double _storageValue;
    [ObservableProperty] private bool _storageWarn;
    [ObservableProperty] private string _storageText = "";
    [ObservableProperty] private string _storageHint = "";

    private void ApplyTheme()
    {
        if (_loading) return;
        var t = _shell.Theme;
        t.Mode = Theme;
        t.Style = Palette;
        t.Seed = Swatches.FirstOrDefault(w => w.IsSelected)?.Seed;
        t.Apply(animate: true);
        var s = _shell.Settings;
        s.Theme = Theme;
        s.Palette = Palette;
        s.Seed = t.Seed is { } c ? ToArgb(c) : null;
        s.Save();
    }

    partial void OnThemeChanged(ThemeMode value) => ApplyTheme();
    partial void OnPaletteChanged(PaletteStyle value) => ApplyTheme();

    partial void OnAutoLockChanged(int value) => Save(s => s.AutoLockMinutes = value);
    partial void OnLockWithWindowsChanged(bool value) => Save(s => s.LockWithWindows = value);
    partial void OnClearClipboardChanged(bool value) => Save(s => s.ClearClipboard = value);
    partial void OnAutoTypeEnterChanged(bool value) => Save(s => s.AutoTypeEnter = value);
    partial void OnHideFromCaptureChanged(bool value)
    {
        Save(s => s.HideFromCapture = value);
        if (!_loading && System.Windows.Application.Current.MainWindow is MainWindow mw) mw.ApplyChrome();
    }
    partial void OnConnectionChanged(TokenConnection value)
    {
        if (_loading || value == _shell.Settings.Connection) return;
        _ = _shell.ChangeConnectionAsync(value, _shell.Settings.Port);
    }
    partial void OnCloseToTrayChanged(bool value) => Save(s => s.CloseToTray = value);

    partial void OnStartWithWindowsChanged(bool value)
    {
        if (_loading || _shell.IsDemo) return;
        if (!Platform.Autostart.Set(value))
        {
            _shell.Snackbar.Show("Не удалось изменить автозапуск: реестр недоступен");
            _loading = true;
            StartWithWindows = !value;
            _loading = false;
        }
    }
    partial void OnCheckUpdatesChanged(bool value) => Save(s => s.CheckUpdates = value);
    partial void OnRadialEnabledChanged(bool value) => SaveHotkey(s => s.RadialEnabled = value);
    partial void OnHotkeyChanged(HotkeyChoice value) => SaveHotkey(s => s.Hotkey = value);

    private void SaveHotkey(Action<Services.AppSettings> change)
    {
        if (_loading) return;
        Save(change);
        if (!_shell.ApplyHotkey())
            _shell.Snackbar.Show($"Сочетание {GlobalHotkey.Describe(Hotkey)} занято другой программой — выберите другое");
    }

    private void Save(Action<Services.AppSettings> change)
    {
        if (_loading) return;
        change(_shell.Settings);
        _shell.Settings.Save();
    }

    [RelayCommand]
    private void ApplySteamProxy()
    {
        try
        {
            Core.Steam.SteamWeb.ParseProxy(SteamProxy);
        }
        catch (FormatException e)
        {
            SteamProxyError = e.Message;
            return;
        }
        SteamProxyError = null;
        _shell.Settings.SteamProxy = SteamProxy.Trim();
        _shell.Settings.Save();
        _shell.ResetSteamWeb();
        _shell.Snackbar.Show(SteamProxy.Trim().Length > 0 ? "Steam теперь через прокси" : "Steam — через системные настройки сети");
    }

    [RelayCommand]
    private async Task CheckSteam()
    {
        if (_shell.SteamWeb is not Core.Steam.SteamWeb web) { SteamStatus = "В демо-режиме сеть не проверяется"; return; }
        SteamChecking = true;
        SteamStatus = "Проверяю…";
        var r = await web.ProbeAsync();
        SteamChecking = false;
        SteamStatus = string.Join("\n", r.Select(x => x.Error == null ? $"✓ {x.Host} доступен" : $"✗ {x.Error}"));
    }

    [RelayCommand]
    private void PickSwatch(Swatch swatch)
    {
        foreach (var w in Swatches) w.IsSelected = w == swatch;
        ApplyTheme();
    }

    [RelayCommand]
    private async Task ApplyPort()
    {
        if (!ushort.TryParse(PortText.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out ushort port) || port < 1024)
        {
            PortError = "Порт от 1024 до 65535";
            return;
        }
        PortError = null;
        if (port == _shell.Settings.Port && Connection == _shell.Settings.Connection) return;
        await _shell.ChangeConnectionAsync(Connection, port);
    }

    [RelayCommand]
    private async Task Backup()
    {
        var dlg = new SaveFileDialog
        {
            Title = "Сохранить резервную копию",
            FileName = $"hapasvault-{DateTime.Now:yyyy-MM-dd}.pmbak",
            Filter = "Резервная копия HapasVault (*.pmbak)|*.pmbak",
        };
        if (dlg.ShowDialog() != true) return;
        var blob = await _shell.RunAsync(() => _shell.Token.BackupAsync());
        if (blob == null) return;
        try
        {
            await File.WriteAllBytesAsync(dlg.FileName, blob);
            _shell.Snackbar.Show($"Копия сохранена: {Path.GetFileName(dlg.FileName)} ({blob.Length / 1024.0:0.#} КБ, зашифрована)");
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            _shell.Snackbar.Show("Не удалось записать файл: " + e.Message);
        }
    }

    [RelayCommand]
    private async Task FactoryReset()
    {
        bool ok = await _shell.ShowDialogAsync(new ConfirmDialogViewModel
        {
            Title = IsLocal ? $"Удалить токен «{_shell.LocalName}»?" : "Стереть токен?",
            Message = IsLocal
                ? "Файлы токена со всеми записями будут удалены с этого компьютера. Другие токены не затрагиваются. " +
                  "Вернуть данные можно только по 24 словам и резервной копии.\n\nЧтобы продолжить, введите СБРОС."
                : "Все записи и сопряжение будут удалены с токена без возможности отмены. " +
                      "Вернуть данные можно только по 24 словам и резервной копии.\n\nЧтобы продолжить, введите СБРОС.",
            ConfirmText = "Стереть всё",
            IsDanger = true,
            TypeToConfirm = "СБРОС",
            IconKey = "Icon.Warning",
        });
        if (!ok) return;
        if (await _shell.RunAsync(() => _shell.Token.FactoryResetAsync()))
        {
            _shell.Snackbar.Show(IsLocal ? "Токен удалён" : "Токен стёрт");
            _shell.Page = null;
            await _shell.RefreshAsync();
        }
    }

    [RelayCommand]
    private Task ExitDemo() => _shell.ExitDemoAsync();
}
