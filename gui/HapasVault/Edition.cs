// SPDX-License-Identifier: GPL-3.0-or-later
namespace HapasVault;

/// <summary>
/// Издание программы. Обычное работает с USB-токеном; локальное (сборка с -p:LocalEdition=true)
/// хранит токены в файлах на этом ПК и к устройствам не обращается. Настройки, папка данных и
/// автозапуск у изданий раздельные, их можно держать на одном компьютере.
/// </summary>
public static class Edition
{
#if LOCAL_EDITION
    public static bool IsLocal => true;
#else
    public static bool IsLocal => false;
#endif
    public static string Title => IsLocal ? "HapasVault Local" : "HapasVault";
    /// <summary>Имя папки данных, автозапуска и системных объектов.</summary>
    public static string Id => IsLocal ? "HapasVaultLocal" : "HapasVault";
}

/// <summary>Тексты разметки, которые у локального издания другие.</summary>
public static class Texts
{
    private static string Pick(string usb, string local) => Edition.IsLocal ? local : usb;

    public static string SetupIntro => Pick("Три коротких шага. Пароли будут храниться и расшифровываться только на токене.",
        "Три коротких шага. Пароли будут храниться в зашифрованном файле на этом компьютере.");
    public static string SetupMaster => Pick("Нужен каждый раз, чтобы открыть хранилище. Без токена он бесполезен.",
        "Нужен каждый раз, чтобы открыть хранилище. Платы нет, поэтому выберите надёжный.");
    public static string SetupDone => Pick("Хранилище создано и открыто. Храните бумагу со словами отдельно от токена.",
        "Токен создан и открыт. Храните бумагу со словами отдельно от компьютера и сделайте резервную копию.");
    public static string RestoreTitle => Pick("Восстановление", "Импорт токена");
    public static string BackupTitle => Pick("Резервная копия (необязательно)", "Резервная копия токена");
    public static string BackupHint => Pick("Без копии восстановится доступ, но хранилище будет пустым.",
        "Файл .pmbak, сохранённый с USB-токена или из этой программы.");
    public static string RestoreButton => Pick("Восстановить", "Импортировать");
    public static string Decrypt => Pick("Логин и пароль расшифровываются на токене по запросу и стираются из памяти через 30 секунд.",
        "Логин и пароль показываются по запросу и скрываются через 30 секунд.");
    public static string Log => Pick("Токен помнит последние 32 операции с момента подключения. Время указано по часам токена.",
        "Последние 32 операции с момента выбора токена. Журнал хранится только в памяти.");
    public static string AutoLock => Pick("При бездействии в приложении. Токен сам закрывается через 5 минут простоя.",
        "При бездействии в приложении.");
    public static string ResetTitle => Pick("Сброс к заводским настройкам", "Удалить токен");
    public static string ResetHint => Pick("Удаляет записи, ключи и сопряжение. Отменить нельзя.",
        "Удаляет файлы этого токена с компьютера. Отменить нельзя.");
    public static string Autostart => Pick("Сразу в трей: горячая клавиша готова, токен подключится, когда вставите",
        "Сразу в трей: горячая клавиша готова, хранилище закрыто до ввода мастер-пароля");
}
