// SPDX-License-Identifier: GPL-3.0-or-later
using Xunit;

namespace HapasVault.Core.Tests;

/// <summary>Локальные токены: файлы вместо платы. Симулятор нужен только как источник «копии с платы».</summary>
public sealed class LocalTests : IDisposable
{
    private const string Master = "корова-батарея-скрепка";
    // кириллица в пути: на Windows ловит открытие файла через ANSI
    private readonly string _root = Directory.CreateTempSubdirectory("hapas-local-").FullName;
    private string Folder => Path.Combine(_root, "Профиль Иван", "tokens");

    public void Dispose() => Directory.Delete(_root, true);

    private TokenClient Client()
    {
        var c = TokenClient.CreateLocal(Folder);
        c.SetArgon(1024, 1);
        return c;
    }

    private static async Task<string> Create(TokenClient c, string label, string pw)
    {
        await c.NewLocalAsync(label);
        var words = await c.BeginSetupAsync();
        await c.CommitSetupAsync(pw);
        return string.Join(' ', words);
    }

    private static async Task<TokenException> Fails(TokenError expected, Func<Task> f)
    {
        var e = await Assert.ThrowsAsync<TokenException>(f);
        Assert.Equal(expected, e.Error);
        return e;
    }

    [Fact]
    public async Task SeveralTokensSelectedByUser()
    {
        using (var c = Client())
        {
            Assert.True(c.IsLocal);
            Assert.Empty(c.KnownTokens);
            Assert.False(c.IsAttached);
            await Create(c, "Работа", "pw-work");
            await c.AddAsync("Кат", "На работе", "u", "p1", new OtpSecret(OtpKind.Totp, "12345678901234567890"u8.ToArray()));
            await Create(c, " Дом ", "pw-home");
            await c.AddAsync("", "Дома", "u", "p2");
        }

        using var d = Client();                            // новый запуск
        Assert.False(d.IsAttached);
        Assert.Equal(["Дом", "Работа"], d.KnownTokens.Select(t => t.Label));
        await d.SelectLocalAsync(d.KnownTokens[1].Id);
        Assert.True(d.KnownTokens[1].Active);
        await Fails(TokenError.Locked, () => d.ListAsync());
        await Fails(TokenError.WrongPassword, () => d.UnlockAsync("pw-home"));
        await d.UnlockAsync("pw-work");
        var item = Assert.Single(await d.ListAsync());
        Assert.Equal("На работе", item.Name);
        Assert.Equal("p1", (await d.GetAsync(item.Id)).Password);
        Assert.Equal("287082", (await d.GetOtpAsync(item.Id, DateTimeOffset.FromUnixTimeSeconds(59))).Code);

        await d.SelectLocalAsync(d.KnownTokens[0].Id);     // прежний закрывается
        Assert.False((await d.GetInfoAsync()).Unlocked);
        await d.UnlockAsync("pw-home");
        await d.RenameTokenAsync(0, "Семья");
        Assert.Equal(["Работа", "Семья"], d.KnownTokens.Select(t => t.Label));
        await d.FactoryResetAsync();                       // удаляется только открытый
        Assert.Equal("Работа", Assert.Single(d.KnownTokens).Label);
        Assert.False(d.IsAttached);
        await d.DetachAsync();
    }

    [Fact]
    public async Task ImportsHardwareBackup()
    {
        string words;
        byte[] backup;
        using (var sim = new Sim())
        using (var hw = sim.Client())
        {
            await hw.AttachAsync();
            await hw.PairAsync();
            words = string.Join(' ', await hw.BeginSetupAsync());
            await hw.CommitSetupAsync(Master);
            for (int i = 0; i < 60; i++) await hw.AddAsync("Работа", $"VPN {i}", "ivanov", new string('s', 900));
            backup = await hw.BackupAsync();
        }
        Assert.InRange(backup.Length, 41 * 1024, TokenClient.MaxBackup);

        using var c = Client();
        async Task Import(string w, string pw, byte[] b)
        {
            await c.NewLocalAsync("С платы");
            await c.RestoreAsync(w, pw, b);
        }
        await Fails(TokenError.WrongPassword, () => Import(words, "не тот", backup));
        await Fails(TokenError.BadPhrase, () => Import("abandon", Master, backup));
        await Fails(TokenError.BadArgs, () => Import(words, Master, backup[..^5]));
        Assert.Empty(c.KnownTokens);                       // неудачный импорт ничего не оставил
        Assert.Empty(Directory.GetFiles(Folder));
        await Import(words, Master, backup);
        Assert.Equal(60, (await c.ListAsync()).Count);
        Assert.Equal("С платы", Assert.Single(c.KnownTokens).Label);

        // та же копия ещё раз — отдельный токен, первый не затёрт
        await c.AddAsync("", "Новая", "", "x");
        await Import(words, Master, await c.BackupAsync());
        Assert.Equal(61, (await c.ListAsync()).Count);
        Assert.Equal(2, c.KnownTokens.Count);
    }

    [Fact]
    public async Task DamagedFilesAreReported()
    {
        using var c = Client();
        await Create(c, "Т", Master);
        string vault = Assert.Single(Directory.GetFiles(Folder, "*.pmbak"));
        byte[] good = await File.ReadAllBytesAsync(vault);
        await c.LockAsync();
        await File.WriteAllBytesAsync(vault, good[..^1]);
        var e = await Fails(TokenError.Flash, () => c.UnlockAsync(Master));
        Assert.DoesNotContain("flash", e.Message);
        await File.WriteAllBytesAsync(vault, good);
        await c.UnlockAsync(Master);

        await File.WriteAllBytesAsync(Path.Combine(Folder, "мусор.pmkey"), [1, 2, 3]);
        Assert.Single(c.KnownTokens);                      // чужой файл в папке не мешает
        await Fails(TokenError.Disconnected, () => c.AttachAsync());   // к USB локальный клиент не обращается
    }
}
