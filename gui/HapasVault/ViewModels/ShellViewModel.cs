// SPDX-License-Identifier: GPL-3.0-or-later
using System.Net.Http;
using System.Windows;
using System.Windows.Input;
using System.Windows.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using HapasVault.Core;
using HapasVault.Platform;
using HapasVault.Services;
using HapasVault.Theming;
using Microsoft.Win32;

namespace HapasVault.ViewModels;

/// <summary>
/// Корень интерфейса: по состоянию токена выбирает экран, обрабатывает ошибки
/// связи централизованно, следит за бездействием и блокировкой Windows.
/// </summary>
public sealed partial class ShellViewModel : ObservableObject
{
    private readonly ITokenClient _real;
    private readonly DispatcherTimer _poll = new() { Interval = TimeSpan.FromSeconds(2) };
    private readonly DispatcherTimer _idle = new() { Interval = TimeSpan.FromSeconds(5) };
    private DateTime _lastInput = DateTime.UtcNow;
    private int _errorDepth;

    public ShellViewModel(ITokenClient token, AppSettings settings, ThemeManager theme)
    {
        _real = token;
        Token = token;
        Settings = settings;
        Theme = theme;
        Token.Port = settings.Port;
        Token.Connection = TokenClient.Effective(settings.Connection);

        _poll.Tick += async (_, _) => await PollAsync();
        _idle.Tick += async (_, _) => await CheckIdleAsync();
        InputManager.Current.PreProcessInput += (_, e) =>
        {
            if (e.StagingItem.Input is MouseButtonEventArgs or KeyEventArgs or MouseWheelEventArgs) _lastInput = DateTime.UtcNow;
        };
        SystemEvents.SessionSwitch += (_, e) =>
        {
            if (e.Reason is SessionSwitchReason.SessionLock or SessionSwitchReason.ConsoleDisconnect && Settings.LockWithWindows)
                Application.Current?.Dispatcher.BeginInvoke(async () => await LockAsync("Хранилище заблокировано вместе с Windows"));
        };
        SystemEvents.PowerModeChanged += (_, e) =>
        {
            if (e.Mode == PowerModes.Suspend)
                Application.Current?.Dispatcher.BeginInvoke(async () => await LockAsync("Хранилище заблокировано перед сном"));
        };
    }

    public ITokenClient Token { get; private set; }
    /// <summary>Локальное издание: клиент файловых токенов (null — USB или демо).</summary>
    public TokenClient? Local => Token is TokenClient { IsLocal: true } t ? t : null;
    /// <summary>Имя выбранного локального токена.</summary>
    [ObservableProperty] [NotifyPropertyChangedFor(nameof(Status))] private string _localName = "";
    public AppSettings Settings { get; }
    public ThemeManager Theme { get; }
    public SnackbarViewModel Snackbar { get; } = new();
    /// <summary>Steam Web и сессии ПК; в демо — заглушки (сеть не трогаем).</summary>
    public Core.Steam.ISteamWeb SteamWeb => IsDemo ? _demoSteam ??= new DemoSteamWeb() : _steam ??= CreateSteamWeb();

    private Core.Steam.SteamWeb CreateSteamWeb()
    {
        System.Net.IWebProxy? proxy = null;
        try { proxy = Core.Steam.SteamWeb.ParseProxy(Settings.SteamProxy); }
        catch (FormatException) { }   // неверный — как пусто; настройки его не сохранят
        return new Core.Steam.SteamWeb(proxy: proxy);
    }

    /// <summary>Сменился прокси: следующий запрос к Steam пойдёт через новый.</summary>
    public void ResetSteamWeb()
    {
        (_steam as IDisposable)?.Dispose();
        _steam = null;
    }
    public Core.Steam.ISteamSessionStore SteamSessions => IsDemo ? _demoSessions : _sessions ??= Services.SteamSessions.Create();
    private Core.Steam.ISteamWeb? _steam, _demoSteam;
    private Core.Steam.ISteamSessionStore? _sessions;
    private readonly Core.Steam.ISteamSessionStore _demoSessions = new MemorySteamSessionStore();
    public SecretClipboard Clipboard { get; } = new();
    public Radial.RadialController? Radial { get; set; }
    public GlobalHotkey? Hotkey { get; set; }

    /// <summary>Зарегистрировать сочетание радиального меню по настройкам. false — занято.</summary>
    public bool ApplyHotkey() => Hotkey == null || Hotkey.Set(Settings.RadialEnabled ? Settings.Hotkey : null);

    [ObservableProperty] private object? _page;
    [ObservableProperty] private DialogViewModel? _dialog;
    [ObservableProperty] private TokenInfo? _info;
    [ObservableProperty] private bool _isDemo;
    [ObservableProperty] private UpdateInfo? _update;
    [ObservableProperty] [NotifyPropertyChangedFor(nameof(IsBusy))] private int _busy;

    public bool IsBusy => Busy > 0;

    public string Status => Page switch
    {
        _ when IsDemo => "Демо-режим",
        TokensViewModel => "Выбор токена",
        LockViewModel when Local != null => $"«{LocalName}» закрыт",
        VaultShellViewModel when Local != null => $"«{LocalName}» открыт",
        ConnectViewModel => "Токен не найден",
        PairViewModel => "Не сопряжён",
        WelcomeViewModel or SetupViewModel or RestoreViewModel => "Новый токен",
        LockViewModel => "Заблокирован",
        VaultShellViewModel => "Открыт",
        _ => "",
    };

    public bool IsOpen => Page is VaultShellViewModel;

    partial void OnPageChanged(object? value)
    {
        OnPropertyChanged(nameof(Status));
        OnPropertyChanged(nameof(IsOpen));
    }

    partial void OnIsDemoChanged(bool value) => OnPropertyChanged(nameof(Status));

    /// <summary>Спросить GitHub о новой версии. silent — без сообщений об ошибках и «нет обновлений».</summary>
    public async Task<bool> CheckUpdatesAsync(bool silent)
    {
        try
        {
            Update = await UpdateChecker.CheckAsync();
        }
        catch (Exception e) when (e is HttpRequestException or TaskCanceledException or System.Text.Json.JsonException
                                      or KeyNotFoundException or InvalidOperationException)
        {
            if (!silent) Snackbar.Show("Не удалось проверить обновления: нет связи с GitHub");
            return false;
        }
        if (Update is { } u)
            Snackbar.Show($"Доступна версия {u.Version.ToString(3)}", "Скачать", () => { UpdateChecker.Open(u); return Task.CompletedTask; });
        else if (!silent)
            Snackbar.Show(UpdateChecker.IsDevBuild ? "Локальная сборка — проверять не с чем" : "Установлена последняя версия");
        return true;
    }

    public async Task StartAsync()
    {
        _poll.Start();
        _idle.Start();
        await RefreshAsync();
    }

    /// <summary>Выбрать экран по состоянию токена.</summary>
    public async Task RefreshAsync()
    {
        try
        {
            if (Local is { } local)
            {
                if (!local.IsAttached)
                {
                    if (Page is SetupViewModel or RestoreViewModel or TokensViewModel) return;
                    var tokens = local.KnownTokens;
                    if (tokens.Count != 1)
                    {
                        Page = new TokensViewModel(this, tokens);
                        return;
                    }
                    await local.SelectLocalAsync(tokens[0].Id);      // единственный — выбирать не из чего
                }
                LocalName = local.KnownTokens.FirstOrDefault(t => t.Active)?.Label ?? "";
            }
            else if (!Token.IsAttached) await Token.AttachAsync();
            if (!Token.IsPaired)
            {
                Show(() => new PairViewModel(this));
                return;
            }
            var info = await Token.GetInfoAsync();
            Info = info;
            await LabelThisPcAsync();
            if (!info.SetupDone)
            {
                if (Page is not SetupViewModel and not RestoreViewModel) Show(() => new WelcomeViewModel(this));
            }
            else if (!info.Unlocked)
            {
                Show(() => new LockViewModel(this));
            }
            else if (Page is not VaultShellViewModel)
            {
                var shell = new VaultShellViewModel(this);
                Page = shell;
                await shell.Vault.LoadAsync();
            }
        }
        catch (TokenException e)
        {
            await HandleErrorAsync(e);
        }
    }

    // ---------- локальные токены ----------

    /// <summary>Закрыть текущий токен и показать выбор.</summary>
    public async Task ShowTokensAsync()
    {
        if (Local is not { } local) return;
        await LockAsync();
        try
        {
            await local.DetachAsync();
            Info = null;
            LocalName = "";
            Page = new TokensViewModel(this, local.KnownTokens);
        }
        catch (TokenException e)
        {
            Page = new TokensViewModel(this, []);
            Snackbar.Show(e.Message);
        }
    }

    public async Task SelectLocalAsync(string id)
    {
        if (Local is { } local && await RunAsync(() => local.SelectLocalAsync(id))) await RefreshAsync();
    }

    /// <summary>Отмена настройки или восстановления: к началу.</summary>
    public async Task LeaveSetupAsync()
    {
        if (Local != null) await ShowTokensAsync();
        else Page = new WelcomeViewModel(this);
    }

    /// <summary>Свободное имя для нового локального токена.</summary>
    public string NextLocalName()
    {
        IReadOnlyList<KnownToken> tokens = [];
        try { tokens = Local?.KnownTokens ?? []; }
        catch (TokenException) { }      // папка не читается — ошибка будет при записи
        for (int i = tokens.Count + 1; ; i++)
            if (tokens.All(t => t.Label != $"Токен {i}")) return $"Токен {i}";
    }

    private readonly HashSet<string> _labeled = new();

    /// <summary>Имя этого ПК — токену (видно в списке компьютеров на других ПК). Раз за запуск на токен.</summary>
    private async Task LabelThisPcAsync()
    {
        if (IsDemo || Local != null || Token.KnownTokens.FirstOrDefault(t => t.Active) is not { } t || !_labeled.Add(t.Id)) return;
        try
        {
            await Token.SetPcLabelAsync(Environment.MachineName);
        }
        catch (TokenException)
        {
        }
    }

    public void Show<T>(Func<T> make) where T : class
    {
        if (Page is not T) Page = make();
    }

    /// <summary>Выполнить операцию с токеном с индикатором и общей обработкой ошибок.</summary>
    public async Task<bool> RunAsync(Func<Task> op)
    {
        Busy++;
        try
        {
            await op();
            return true;
        }
        catch (TokenException e)
        {
            await HandleErrorAsync(e);
            return false;
        }
        finally
        {
            Busy--;
        }
    }

    public async Task<T?> RunAsync<T>(Func<Task<T>> op)
    {
        T? result = default;
        await RunAsync(async () => { result = await op(); });
        return result;
    }

    public async Task HandleErrorAsync(TokenException e)
    {
        if (_errorDepth > 2)
        {
            Snackbar.Show(e.Message);
            return;
        }
        _errorDepth++;
        try
        {
            if (Local != null)
            {
                // связи и сессий нет: либо хранилище закрыто, либо ошибка файла
                if (e.Error == TokenError.Locked) await RefreshAsync();
                else
                {
                    Snackbar.Show(e.Message);
                    if (Page == null) await ShowTokensAsync();
                }
                return;
            }
            switch (e.Error)
            {
                case TokenError.Disconnected:
                    Info = null;
                    Clipboard.Clear();
                    if (Page is ConnectViewModel c) c.Error = null;
                    else Page = new ConnectViewModel(this);
                    break;
                case TokenError.Busy:
                    Info = null;
                    if (Page is ConnectViewModel cv) cv.Error = e.Message;
                    else Page = new ConnectViewModel(this) { Error = e.Message };
                    break;
                case TokenError.Version:
                    // прошивка другой версии: работать нельзя, но и пустого окна быть не должно
                    Info = null;
                    Page = new ConnectViewModel(this) { Error = e.Message };
                    break;
                case TokenError.ForeignToken:
                    Page = new ConnectViewModel(this) { Error = e.Message + " Сбросьте токен на том компьютере или подключите свой." };
                    break;
                case TokenError.SessionLost:
                    // токен закрывает сессию при простое и блокирует хранилище
                    try
                    {
                        await Token.ConnectAsync();
                        if (Page is VaultShellViewModel) Snackbar.Show("Токен закрыл сессию из-за простоя. Хранилище заблокировано.");
                        await RefreshAsync();
                    }
                    catch (TokenException again)
                    {
                        await HandleErrorAsync(again);
                    }
                    break;
                case TokenError.TokenWasReset:
                    await Token.ForgetPairingAsync();
                    Snackbar.Show(e.Message);
                    await RefreshAsync();
                    break;
                case TokenError.Locked:
                    if (Page is VaultShellViewModel) Snackbar.Show("Хранилище заблокировано на токене");
                    await RefreshAsync();
                    break;
                case TokenError.NotPaired:
                case TokenError.NotSetup:
                    await RefreshAsync();
                    break;
                default:
                    if (Page == null) Page = new ConnectViewModel(this) { Error = e.Message };
                    else Snackbar.Show(e.Message);
                    break;
            }
        }
        finally
        {
            _errorDepth--;
        }
    }

    // опрос: ищем токен, пока его нет; на экранах без открытого хранилища следим за отключением.
    // Когда хранилище открыто — не опрашиваем: любой кадр продлевает сессию и отменил бы
    // автоблокировку токена по простою.
    private async Task PollAsync()
    {
        if (Busy > 0 || Dialog != null) return;
        try
        {
            switch (Page)
            {
                case ConnectViewModel { Error: null }:
                case null:
                    await RefreshAsync();
                    break;
                case PairViewModel pair:
                    // у незнакомого токена нет сессии: только «кто ты» — заодно видно, что вставили другой
                    if (!Token.IsAttached) await RefreshAsync();
                    else await pair.CheckAsync();
                    break;
                case LockViewModel or WelcomeViewModel:
                    if (!Token.IsAttached) await RefreshAsync();
                    else Info = await Token.GetInfoAsync();
                    if (Page is LockViewModel && Info is { Unlocked: true }) await RefreshAsync();
                    break;
            }
        }
        catch (TokenException e)
        {
            await HandleErrorAsync(e);
        }
    }

    private async Task CheckIdleAsync()
    {
        if (Page is not VaultShellViewModel || Settings.AutoLockMinutes <= 0) return;
        if (DateTime.UtcNow - _lastInput > TimeSpan.FromMinutes(Settings.AutoLockMinutes))
            await LockAsync("Хранилище заблокировано из-за бездействия");
    }

    public async Task LockAsync(string? reason = null)
    {
        if (Page is not VaultShellViewModel) return;
        Radial?.Close();
        Clipboard.Clear();
        Dialog?.Close(false);
        await RunAsync(() => Token.LockAsync());
        Page = new LockViewModel(this);
        if (reason != null) Snackbar.Show(reason);
    }

    [RelayCommand]
    private Task Lock() => LockAsync();

    public async Task<bool> ShowDialogAsync(DialogViewModel dialog)
    {
        Dialog = dialog;
        try
        {
            return await dialog.Result;
        }
        finally
        {
            if (Dialog == dialog) Dialog = null;
        }
    }

    [RelayCommand]
    private void CloseDialog() => Dialog?.Close(false);

    public async Task CopySecretAsync(string text, string what)
    {
        int seconds = Settings.ClearClipboard ? Settings.ClipboardSeconds : 0;
        if (await Clipboard.CopyAsync(text, seconds))
            Snackbar.Show(seconds > 0 ? $"{what} скопирован. Буфер очистится через {seconds} с" : $"{what} скопирован");
        else
            Snackbar.Show("Буфер обмена занят другой программой");
    }

    // ---------- демо и порт ----------

    public async Task EnterDemoAsync(DemoTokenClient? demo = null)
    {
        await Token.DetachAsync();
        if (!ReferenceEquals(Token, _real)) Token.Dispose();
        Token = demo ?? new DemoTokenClient();
        IsDemo = true;
        Page = null;
        await RefreshAsync();
        if (demo == null) Snackbar.Show($"Демо: мастер-пароль «{DemoTokenClient.Password}»");
    }

    public async Task ExitDemoAsync()
    {
        if (!IsDemo) return;
        Token.Dispose();
        Token = _real;
        IsDemo = false;
        Page = null;
        await RefreshAsync();
    }

    public async Task ChangeConnectionAsync(TokenConnection mode, ushort port)
    {
        mode = TokenClient.Effective(mode);
        Settings.Port = port;
        Settings.Connection = mode;
        Settings.Save();
        Token.Port = port;
        Token.Connection = mode;
        await Token.DetachAsync();
        Page = null;
        await RefreshAsync();
    }

    public void Shutdown()
    {
        _poll.Stop();
        _idle.Stop();
        Radial?.Close();
        Hotkey?.Dispose();
        Clipboard.Clear();
        Token.Dispose();
        if (!ReferenceEquals(Token, _real)) _real.Dispose();
    }
}
