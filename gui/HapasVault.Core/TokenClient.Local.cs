// SPDX-License-Identifier: GPL-3.0-or-later
using System.Security.Cryptography;

namespace HapasVault.Core;

/// <summary>
/// Локальные токены: хранилище в файлах каталога (client/pmlocal.h), без платы и без
/// симулятора. Токенов сколько угодно; открыт один — его выбирает <see cref="SelectLocalAsync"/>.
/// Дальше работают те же операции, что и с платой, и те же резервные копии.
/// </summary>
public sealed unsafe partial class TokenClient
{
    private const string KeyExt = ".pmkey";
    private readonly string? _localDir;
    private volatile string? _localId;

    private TokenClient(DirectoryInfo dir)
    {
        dir.Create();
        _localDir = dir.FullName;
        _h = Native.pmapi_create_local();
        if (_h == 0) throw new TokenException(TokenError.Other, "Не удалось инициализировать локальное хранилище.");
    }

    public static TokenClient CreateLocal(string folder) => new(new DirectoryInfo(folder));

    public bool IsLocal => _localDir != null;
    /// <summary>Каталог локальных токенов.</summary>
    public string? LocalFolder => _localDir;
    public static int MaxBackup => (int)Native.pmapi_max_backup();

    private string LocalBase(string id) => Path.Combine(_localDir!, id);

    private List<KnownToken> LocalTokens()
    {
        var found = new List<(string Id, string Label)>();
        byte* label = stackalloc byte[64];
        try
        {
            foreach (string f in Directory.EnumerateFiles(_localDir!, "*" + KeyExt))
            {
                string id = Path.GetFileNameWithoutExtension(f);
                if (Native.pmapi_local_label(LocalBase(id), label, 64) == 0) found.Add((id, Native.Utf8(label)));
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            throw new TokenException(-8, TokenError.IdentityFile, "Не удалось прочитать папку токенов: " + e.Message);
        }
        string? active = IsAttached ? _localId : null;
        return found.OrderBy(t => t.Label, StringComparer.CurrentCultureIgnoreCase).ThenBy(t => t.Id, StringComparer.Ordinal)
                    .Select((t, i) => new KnownToken(i, t.Id, t.Label, t.Id == active)).ToList();
    }

    /// <summary>Выбрать токен (прежний закрывается). Хранилище останется закрытым до UnlockAsync.</summary>
    public Task SelectLocalAsync(string id)
    {
        string path = LocalBase(id);
        return Call(h =>
        {
            int rc = Native.pmapi_local_open(h, path);
            _localId = rc == 0 ? id : null;
            return rc;
        });
    }

    /// <summary>
    /// Начать новый токен: дальше BeginSetup/CommitSetup или Restore. Файлы появятся только
    /// после их успеха; прежний выбранный токен закрывается.
    /// </summary>
    public Task NewLocalAsync(string label)
    {
        string id = Convert.ToHexString(RandomNumberGenerator.GetBytes(8));
        string path = LocalBase(id);
        return Call(h =>
        {
            int rc = Native.pmapi_local_new(h, path, label.Trim());
            _localId = rc == 0 ? id : null;
            return rc;
        });
    }

    private Task RenameLocalAsync(int index, string label)
    {
        string path = LocalBase(LocalTokens()[index].Id);
        return Call(_ => Native.pmapi_local_rename(path, label.Trim()));
    }

    /// <summary>Те же коды, но без платы: «flash» и «ключ ПК» здесь — файлы.</summary>
    private static string? LocalMessage(TokenError e) => e switch
    {
        TokenError.Flash => "Не удалось прочитать или записать файл токена: он повреждён, удалён или нет места на диске.",
        TokenError.IdentityFile => "Не удалось прочитать или сохранить файл ключа токена.",
        TokenError.NoKey => "Ключ токена не читается: он защищён другой учётной записью Windows. Импортируйте токен заново по 24 словам и файлу .pmbak.",
        TokenError.Version => "Копия создана более новой версией. Обновите HapasVault.",
        TokenError.Full => "В токене закончилось место (1 МБ). Удалите ненужные записи.",
        TokenError.BadArgs => "Данные отклонены: слишком длинные поля или повреждённый файл.",
        _ => null,
    };
}
