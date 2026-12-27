// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using HapasVault.Controls;
using HapasVault.Services;
using HapasVault.Theming;
using HapasVault.ViewModels;

namespace HapasVault;

/// <summary>
/// Прогон всех экранов на демо-токене с сохранением PNG (HapasVault.exe --screenshots каталог).
/// Нужен CI: проверяет, что разметка грузится без ошибок, и даёт картинки для ревью.
/// </summary>
internal static class Screenshots
{
    public static async Task<int> RunAsync(MainWindow window, ShellViewModel shell, string dir)
    {
        Directory.CreateDirectory(dir);
        window.WindowState = WindowState.Normal;
        window.Width = 1280;
        window.Height = 820;
        window.Left = 0;
        window.Top = 0;
        var errors = new List<string>();

        async Task Shot(string name, Func<Task> setup, Func<Window?>? over = null)
        {
            try
            {
                await setup();
                await Settle();
                if (over?.Invoke() is { } o) SaveComposite(window, o, Path.Combine(dir, name + ".png"));
                else Save(window, Path.Combine(dir, name + ".png"));
                Console.WriteLine($"ok   {name}");
            }
            catch (Exception e)
            {
                errors.Add($"{name}: {e}");
                Console.WriteLine($"FAIL {name}: {e.Message}");
            }
        }

        var theme = shell.Theme;
        theme.Mode = ThemeMode.Light;
        theme.Style = PaletteStyle.TonalSpot;
        theme.Seed = ThemeManager.DefaultSeed;
        theme.Apply(animate: false);

        await Shot("01-connect", () => { shell.Page = new ConnectViewModel(shell); return Task.CompletedTask; });

        await Shot("02-pair", () => shell.EnterDemoAsync(new DemoTokenClient(setup: false, paired: false)));

        // настроенный токен на новом ПК: привязка по 24 словам
        await Shot("02b-pair-words", async () =>
        {
            await shell.EnterDemoAsync(new DemoTokenClient(setup: true, paired: false));
            await Settle();
            if (shell.Page is PairViewModel pv) await pv.CheckAsync();
            await Settle();
            if (shell.Page is not PairViewModel { NeedsWords: true })
                throw new InvalidOperationException("настроенный токен должен предлагать привязку по словам");
        });

        await Shot("03-welcome", async () =>
        {
            await shell.EnterDemoAsync(new DemoTokenClient(setup: false, paired: false));
            await Settle();
            var pair = (PairViewModel)shell.Page!;
            await pair.PairCommand.ExecuteAsync(null);
        });

        SetupViewModel? setup = null;
        await Shot("04-setup-intro", () =>
        {
            setup = new SetupViewModel(shell);
            shell.Page = setup;
            return Task.CompletedTask;
        });
        await Shot("05-setup-words", () => setup!.BeginCommand.ExecuteAsync(null));
        await Shot("06-setup-password", () =>
        {
            setup!.Step = SetupStep.Password;
            setup.Password = "корова-батарея-скрепка";
            return Task.CompletedTask;
        });

        await Shot("07-restore", () =>
        {
            var restore = new RestoreViewModel(shell);
            shell.Page = restore;
            restore.Words[0].Text = "orbit velvet canyon puzzle harbor magic lunar ticket forest anchor bright copper";
            return Task.CompletedTask;
        });

        await Shot("08-lock", async () => { await shell.EnterDemoAsync(new DemoTokenClient()); });

        await Shot("09-lock-error", async () =>
        {
            var lockVm = (LockViewModel)shell.Page!;
            lockVm.Password = "не тот";
            await lockVm.UnlockCommand.ExecuteAsync(null);
        });

        await Shot("10-vault", async () =>
        {
            var lockVm = (LockViewModel)shell.Page!;
            lockVm.Password = DemoTokenClient.Password;
            await lockVm.UnlockCommand.ExecuteAsync(null);
            await Settle();
            var vault = ((VaultShellViewModel)shell.Page!).Vault;
            vault.Selected = vault.Groups[1].Items[0];   // «Игры / Steam» — со Steam Guard
            await vault.Detail!.RevealCommand.ExecuteAsync(null);
            await vault.Detail.ShowOtpCommand.ExecuteAsync(null);
            if (!vault.Detail.IsOtpShown || vault.Detail.OtpText.Length != 5)
                throw new InvalidOperationException("код Steam Guard не показан: " + vault.Detail.OtpText);
        });

        // буфер обмена: быстро, без блокировки, текст на месте, очистка работает
        await Shot("10b-clipboard", async () =>
        {
            var sw = System.Diagnostics.Stopwatch.StartNew();
            if (!await shell.Clipboard.CopyAsync("секрет-123", 0)) throw new InvalidOperationException("копирование не удалось");
            if (sw.ElapsedMilliseconds > 1000) throw new InvalidOperationException($"копирование заняло {sw.ElapsedMilliseconds} мс");
            if (Clipboard.GetText() != "секрет-123") throw new InvalidOperationException("в буфере не тот текст");
            shell.Clipboard.Clear();
            if (Clipboard.ContainsText()) throw new InvalidOperationException("буфер не очистился");
            Console.WriteLine($"     clipboard: {sw.ElapsedMilliseconds} мс");
        });

        var vaultShell = (VaultShellViewModel?)shell.Page;
        await Shot("11-editor", () =>
        {
            _ = vaultShell!.Vault.AddCommand.ExecuteAsync(null);
            var ed = (EditorDialogViewModel)shell.Dialog!;
            ed.OtpChoice = HapasVault.Core.OtpKind.Totp;
            ed.OtpInput = "otpauth://totp/GitHub:ivan.petrov?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=GitHub";
            if (!ed.OtpOk || ed.Name != "GitHub") throw new InvalidOperationException("otpauth не разобран: " + ed.OtpError);
            ed.IsGeneratorOpen = true;
            return Task.CompletedTask;
        });

        // подтверждения Steam: демо-Steam, ключи — от (демо-)токена; принять одно, список обновился
        await Shot("11b-steam", async () =>
        {
            shell.Dialog?.Close(false);
            await Settle();
            var vault = vaultShell!.Vault;
            vault.Selected = vault.Groups[1].Items[0];
            if (vault.Detail?.HasSteamConfirmations != true) throw new InvalidOperationException("у Steam нет подтверждений");
            _ = vault.Detail.OpenSteamCommand.ExecuteAsync(null);
            for (int i = 0; i < 50 && (shell.Dialog is not SteamDialogViewModel d || d.IsLoading); i++) await Task.Delay(100);
            var steam = (SteamDialogViewModel)shell.Dialog!;
            if (steam.Error != null || steam.Items.Count != 3) throw new InvalidOperationException($"подтверждения: {steam.Error} ({steam.Items.Count})");
            await steam.Items[2].AcceptCommand.ExecuteAsync(null);
            if (steam.Items.Count != 2) throw new InvalidOperationException("подтверждение не ушло");
        });

        await Shot("12-confirm", () =>
        {
            shell.Dialog?.Close(false);
            var settings = new SettingsViewModel(shell);
            _ = settings.FactoryResetCommand.ExecuteAsync(null);
            return Task.CompletedTask;
        });

        await Shot("13-log", async () =>
        {
            shell.Dialog?.Close(false);
            await Settle();
            vaultShell!.Section = Section.Log;
        });

        await Shot("14-settings", () => { vaultShell!.Section = Section.Settings; return Task.CompletedTask; });

        // привязки: компьютеры токена и токены этого ПК, мастер дублирования
        await Shot("14c-settings-bindings", async () =>
        {
            await Settle();
            var settings = (SettingsViewModel)vaultShell!.Current!;
            if (settings.Pcs.Count != 2 || settings.Tokens.Count != 2)
                throw new InvalidOperationException($"привязки: {settings.Pcs.Count} ПК, {settings.Tokens.Count} токенов");
            ScrollTo(window, "Дублировать на новый токен");
        });

        await Shot("14d-duplicate", () =>
        {
            var settings = (SettingsViewModel)vaultShell!.Current!;
            _ = settings.DuplicateCommand.ExecuteAsync(null);
            if (shell.Dialog is not DuplicateDialogViewModel) throw new InvalidOperationException("мастер дублирования не открылся");
            return Task.CompletedTask;
        });

        // память токена: показатель есть и посчитан
        await Shot("14b-settings-storage", async () =>
        {
            await Settle();
            var settings = (SettingsViewModel)vaultShell!.Current!;
            if (!settings.StorageKnown || settings.StorageValue <= 0 || !settings.StorageHint.Contains("поместится"))
                throw new InvalidOperationException("память токена не показана: " + settings.StorageText);
            shell.Dialog?.Close(false);
            await Settle();
            ScrollTo(window, "Память токена");
        });

        var iconBefore = window.Icon;
        var colorBefore = theme.Target("Primary");
        await Shot("15-vault-dark", async () =>
        {
            theme.Mode = ThemeMode.Dark;
            theme.Style = PaletteStyle.Expressive;
            theme.Seed = Color.FromRgb(0x00, 0x63, 0x9B);
            theme.Apply(animate: false);
            vaultShell!.Section = Section.Vault;
            await Settle();
            vaultShell.Vault.Search = "о";
        });

        // иконка окна (и трея) перекрашивается вместе с палитрой
        await Shot("15b-icon", () =>
        {
            if (ReferenceEquals(window.Icon, iconBefore) || theme.Target("Primary") == colorBefore)
                throw new InvalidOperationException("иконка окна не сменилась вместе с палитрой");
            var dv = new DrawingVisual();
            using (var dc = dv.RenderOpen())
            {
                dc.DrawRectangle(Brushes.White, null, new Rect(0, 0, 560, 280));
                dc.DrawImage(Platform.AppIcon.Render(colorBefore, Colors.White, 256), new Rect(12, 12, 256, 256));
                dc.DrawImage(Platform.AppIcon.Render(theme.Target("Primary"), theme.Target("OnPrimary"), 256), new Rect(292, 12, 256, 256));
            }
            var bmp = new RenderTargetBitmap(560, 280, 96, 96, PixelFormats.Pbgra32);
            bmp.Render(dv);
            Encode(bmp, Path.Combine(dir, "15b-icon-palettes.png"));
            return Task.CompletedTask;
        });

        await Shot("16-lock-dark", async () => { await shell.LockAsync("Хранилище заблокировано из-за бездействия"); });

        await Shot("17-settings-dark", async () =>
        {
            await shell.EnterDemoAsync(new DemoTokenClient());
            var lockVm = (LockViewModel)shell.Page!;
            lockVm.Password = DemoTokenClient.Password;
            await lockVm.UnlockCommand.ExecuteAsync(null);
            await Settle();
            ((VaultShellViewModel)shell.Page!).Section = Section.Settings;
        });

        // ---------- радиальное меню и автоввод ----------
        shell.Radial ??= new Radial.RadialController(shell);
        Radial.RadialWindow? overlay = null;
        await Shot("18-radial", async () =>
        {
            var items = await shell.Token.ListAsync();
            overlay = shell.Radial.ShowForTest(Radial.RadialController.Group(items), "Ввод в «Вход — Google Chrome»");
            await Settle();
            var m = overlay.Menu;
            m.Track(new Point(m.ActualWidth / 2 + 150, m.ActualHeight / 2 - 60));
            CheckFullScreen(overlay);
        }, () => overlay);

        await Shot("19-radial-rings", async () =>
        {
            var many = new List<HapasVault.Core.VaultItem>();
            string[] cats = ["Почта", "Работа", "Банки", "Соцсети", "Игры"];
            string[] names = ["Яндекс", "Gmail", "Outlook", "GitLab", "Jira", "VPN", "Confluence", "Сбербанк", "Тинькофф",
                              "Альфа", "Telegram", "ВКонтакте", "Discord", "Steam", "Epic", "Battle.net", "Proton", "Slack", "Figma", "ВТБ"];
            for (int i = 0; i < names.Length; i++) many.Add(new HapasVault.Core.VaultItem((uint)i + 1, cats[i % cats.Length], names[i]));
            shell.Radial.Close();   // повторное открытие того же окна тоже должно быть на весь экран
            await Task.Delay(200);
            overlay = shell.Radial.ShowForTest(Radial.RadialController.Group(many), "Ввод в «Вход — Google Chrome»");
            await Settle();
            CheckFullScreen(overlay);
            var m = overlay.Menu;
            var c = new Point(m.ActualWidth / 2, m.ActualHeight / 2);
            m.Track(c + new Vector(40, -110));    // категория справа сверху
            await Task.Delay(400);
            m.Track(c + new Vector(150, -200));   // дальше — запись в веере
        }, () => overlay);
        shell.Radial.Close();

        await Shot("20-autotype", async () =>
        {
            var box1 = new System.Windows.Controls.TextBox { Margin = new Thickness(20), FontSize = 18 };
            var box2 = new System.Windows.Controls.TextBox { Margin = new Thickness(20), FontSize = 18 };
            var test = new Window
            {
                Title = "Автоввод — тест",
                Width = 420, Height = 200, Left = 100, Top = 100,
                Content = new System.Windows.Controls.StackPanel { Children = { box1, box2 } },
            };
            test.Show();
            test.Activate();
            box1.Focus();
            await Task.Delay(300);
            var cred = new HapasVault.Core.Credential("ivan.petrov", "Пароль-123 @#$ 🔑");
            bool ok = await Platform.AutoType.TypeAsync(Radial.RadialController.Sequence(cred, AutoTypeMode.LoginPassword, pressEnter: false),
                new System.Windows.Interop.WindowInteropHelper(test).Handle) == Platform.AutoType.Result.Ok;
            await Task.Delay(300);
            string got = $"«{box1.Text}» / «{box2.Text}»";
            test.Close();
            if (!ok) throw new InvalidOperationException("SendInput не принял ввод");
            if (box1.Text != cred.Login || box2.Text != cred.Password)
                throw new InvalidOperationException("автоввод набрал не то: " + got);
            Console.WriteLine("     autotype: " + got);
        });

        if (errors.Count > 0)
        {
            File.WriteAllLines(Path.Combine(dir, "errors.txt"), errors);
            return 1;
        }
        return 0;
    }

    /// <summary>
    /// Локальное издание на настоящем файловом движке во временной папке: первый запуск, создание,
    /// импорт резервной копии, выбор из нескольких токенов, настройки.
    /// </summary>
    public static async Task<int> RunLocalAsync(MainWindow window, ShellViewModel shell, string dir)
    {
        Directory.CreateDirectory(dir);
        window.Width = 1280;
        window.Height = 820;
        window.Left = window.Top = 0;
        shell.Theme.Mode = ThemeMode.Light;
        shell.Theme.Seed = ThemeManager.DefaultSeed;
        shell.Theme.Apply(animate: false);
        const string pw = "корова-батарея-скрепка";
        string phrase = "";
        byte[] backup = [];

        static void Expect(bool ok, string what) { if (!ok) throw new InvalidOperationException(what); }
        async Task Shot(string name)
        {
            await Settle();
            Save(window, Path.Combine(dir, name + ".png"));
            Console.WriteLine($"ok   {name}");
        }

        try
        {
            await shell.RefreshAsync();
            Expect(shell.Page is TokensViewModel { Tokens.Count: 0 }, "первый запуск: ожидался пустой выбор токена");
            await Shot("L1-first-run");

            ((TokensViewModel)shell.Page!).CreateCommand.Execute(null);
            var setup = (SetupViewModel)shell.Page!;
            setup.Label = "Личный";
            await Shot("L2-setup");
            await setup.BeginCommand.ExecuteAsync(null);
            Expect(setup.Words.Count == 24, "нет 24 слов");
            phrase = string.Join(' ', setup.Words.Select(w => w.Word));
            setup.Step = SetupStep.Password;
            setup.Password = setup.Confirm = pw;
            await setup.CreateCommand.ExecuteAsync(null);
            Expect(setup.Step == SetupStep.Done, "токен не создан");
            await setup.FinishCommand.ExecuteAsync(null);
            await shell.Token.AddAsync("Почта", "Яндекс", "ivan@ya.ru", "секрет");
            backup = await shell.Token.BackupAsync();
            var vault = (VaultShellViewModel)shell.Page!;
            await vault.Vault.LoadAsync();
            await Shot("L3-vault");

            vault.Section = Section.Settings;
            await Settle();
            ScrollTo(window, "Память токена");
            await Shot("L4-settings");

            await shell.ShowTokensAsync();
            ((TokensViewModel)shell.Page!).ImportCommand.Execute(null);
            var import = (RestoreViewModel)shell.Page!;
            import.Label = "Рабочий (копия платы)";
            import.Words[0].Text = phrase;
            import.SetBackup(backup, "hapasvault.pmbak");
            await Shot("L5-import");
            import.Password = "не тот пароль";
            await import.RestoreCommand.ExecuteAsync(null);
            Expect(shell.Page == import && shell.Token.KnownTokens.Count == 1, "неверный пароль: импорт должен отказать и ничего не создать");
            import.Changed();
            import.Password = pw;
            await import.RestoreCommand.ExecuteAsync(null);
            Expect(shell.Page is VaultShellViewModel && (await shell.Token.ListAsync()).Count == 1, "копия не импортирована");

            await shell.ShowTokensAsync();
            var pick = (TokensViewModel)shell.Page!;
            Expect(pick.Tokens.Count == 2, "ожидалось два токена");
            await Shot("L6-select");
            await pick.Tokens[0].SelectCommand.ExecuteAsync(null);
            Expect(shell.Page is LockViewModel, "после выбора — экран мастер-пароля");
            await Shot("L7-lock");
            return 0;
        }
        catch (Exception e)
        {
            Console.WriteLine("FAIL " + e.Message);
            File.WriteAllText(Path.Combine(dir, "errors.txt"), e.ToString());
            return 1;
        }
    }

    // дать отыграть анимациям и привязкам
    private static void ScrollTo(Window window, string text)
    {
        if (FindText(window, text) is not { } t) return;
        DependencyObject? p = t;
        while (p != null && p is not ScrollViewer) p = VisualTreeHelper.GetParent(p);
        if (p is ScrollViewer sv)
            sv.ScrollToVerticalOffset(sv.VerticalOffset + t.TranslatePoint(new Point(0, 0), sv).Y - 120);
    }

    private static TextBlock? FindText(DependencyObject root, string text)
    {
        for (int i = 0; i < VisualTreeHelper.GetChildrenCount(root); i++)
        {
            var child = VisualTreeHelper.GetChild(root, i);
            if (child is TextBlock tb && tb.Text == text) return tb;
            if (FindText(child, text) is { } found) return found;
        }
        return null;
    }

    private static async Task Settle()
    {
        await Task.Delay(1400);
        await Application.Current.Dispatcher.InvokeAsync(() => { }, System.Windows.Threading.DispatcherPriority.ApplicationIdle);
    }

    private static void CheckFullScreen(Window w)
    {
        double sw = SystemParameters.PrimaryScreenWidth, sh = SystemParameters.PrimaryScreenHeight;
        if (Math.Abs(w.ActualWidth - sw) > 2 || Math.Abs(w.ActualHeight - sh) > 2)
            throw new InvalidOperationException($"оверлей {w.ActualWidth}×{w.ActualHeight}, а экран {sw}×{sh}");
        Console.WriteLine($"     overlay: {w.ActualWidth}×{w.ActualHeight}");
    }

    // главное окно и полупрозрачный оверлей поверх него — как видит пользователь
    private static void SaveComposite(Window main, Window overlay, string path)
    {
        var root = (FrameworkElement)overlay.Content;
        var dpi = VisualTreeHelper.GetDpi(overlay);
        var under = Render(main);
        var bmp = new RenderTargetBitmap(
            (int)Math.Ceiling(root.ActualWidth * dpi.DpiScaleX), (int)Math.Ceiling(root.ActualHeight * dpi.DpiScaleY),
            dpi.PixelsPerInchX, dpi.PixelsPerInchY, PixelFormats.Pbgra32);
        var bg = new DrawingVisual();
        using (var dc = bg.RenderOpen())
        {
            dc.DrawRectangle((Brush)Application.Current.FindResource("SurfaceDim"), null, new Rect(0, 0, root.ActualWidth, root.ActualHeight));
            var mainRoot = (FrameworkElement)main.Content;
            dc.DrawImage(under, new Rect(main.Left - overlay.Left, main.Top - overlay.Top, mainRoot.ActualWidth, mainRoot.ActualHeight));
        }
        bmp.Render(bg);
        bmp.Render(root);
        Encode(bmp, path);
    }

    private static RenderTargetBitmap Render(Window w)
    {
        var root = (FrameworkElement)w.Content;
        var dpi = VisualTreeHelper.GetDpi(w);
        var bmp = new RenderTargetBitmap(
            (int)Math.Ceiling(root.ActualWidth * dpi.DpiScaleX), (int)Math.Ceiling(root.ActualHeight * dpi.DpiScaleY),
            dpi.PixelsPerInchX, dpi.PixelsPerInchY, PixelFormats.Pbgra32);
        var bg = new DrawingVisual();
        using (var dc = bg.RenderOpen())
            dc.DrawRectangle(w.Background, null, new Rect(0, 0, root.ActualWidth, root.ActualHeight));
        bmp.Render(bg);
        bmp.Render(root);
        return bmp;
    }

    private static void Encode(BitmapSource bmp, string path)
    {
        var enc = new PngBitmapEncoder();
        enc.Frames.Add(BitmapFrame.Create(bmp));
        using var f = File.Create(path);
        enc.Save(f);
    }

    private static void Save(Window w, string path) => Encode(Render(w), path);
}
