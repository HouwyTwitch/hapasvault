// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using HapasVault.Core;

namespace HapasVault.ViewModels;

public sealed partial class LocalTokenItem(KnownToken t, ShellViewModel shell) : ObservableObject
{
    public string Title => t.Label.Length > 0 ? t.Label : "Без названия";
    public string Subtitle => $"файл {t.Id}";

    [RelayCommand]
    private Task Select() => shell.SelectLocalAsync(t.Id);
}

/// <summary>Локальное издание: выбор токена при запуске, создание и импорт из резервной копии.</summary>
public sealed partial class TokensViewModel(ShellViewModel shell, IReadOnlyList<KnownToken> tokens) : ObservableObject
{
    public IReadOnlyList<LocalTokenItem> Tokens { get; } = tokens.Select(t => new LocalTokenItem(t, shell)).ToList();
    public string Title => Tokens.Count > 0 ? "Выберите токен" : "Добро пожаловать";
    public string Text => Tokens.Count > 0
        ? "У каждого токена своё хранилище и свой мастер-пароль."
        : "Токены хранятся на этом компьютере в зашифрованном виде, плата не нужна. Создайте первый или импортируйте копию.";

    [RelayCommand]
    private void Create() => shell.Page = new SetupViewModel(shell);

    [RelayCommand]
    private void Import() => shell.Page = new RestoreViewModel(shell);

    [RelayCommand]
    private void OpenFolder()
    {
        if (shell.Local?.LocalFolder is { } dir) Process.Start(new ProcessStartInfo(dir) { UseShellExecute = true });
    }
}
