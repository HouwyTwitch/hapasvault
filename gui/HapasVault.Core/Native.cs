// SPDX-License-Identifier: GPL-3.0-or-later
using System.Runtime.InteropServices;

// pmapi ищется только рядом с программой (и системные DLL — в System32):
// подложенная в текущий каталог или PATH библиотека не загрузится.
[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.AssemblyDirectory | DllImportSearchPath.System32)]

namespace HapasVault.Core;

/// <summary>P/Invoke к pmapi (client/pmapi.h). Все вызовы блокирующие.</summary>
internal static unsafe partial class Native
{
    private const string Lib = "pmapi";

    [StructLayout(LayoutKind.Sequential)]
    internal struct Info
    {
        public int Paired, SetupDone, Unlocked;
        public uint Proto, Count, UptimeS;
        public uint Used, Capacity;
    }

    [LibraryImport(Lib)] internal static partial int pmapi_version();
    [LibraryImport(Lib)] internal static partial uint pmapi_max_backup();

    [LibraryImport(Lib, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial nint pmapi_create(string? identityPath);
    [LibraryImport(Lib)] internal static partial void pmapi_destroy(nint h);
    [LibraryImport(Lib)] internal static partial nint pmapi_create_local();
    [LibraryImport(Lib, StringMarshalling = StringMarshalling.Utf8)] internal static partial int pmapi_local_open(nint h, string path);
    [LibraryImport(Lib, StringMarshalling = StringMarshalling.Utf8)] internal static partial int pmapi_local_new(nint h, string path, string label);
    [LibraryImport(Lib, StringMarshalling = StringMarshalling.Utf8)] internal static partial int pmapi_local_label(string path, byte* label, nuint cap);
    [LibraryImport(Lib, StringMarshalling = StringMarshalling.Utf8)] internal static partial int pmapi_local_rename(string path, string label);
    [LibraryImport(Lib)] internal static partial int pmapi_is_paired(nint h);
    [LibraryImport(Lib)] internal static partial int pmapi_has_key(nint h);
    [LibraryImport(Lib)] internal static partial void pmapi_set_argon(nint h, uint kib, uint passes);

    [LibraryImport(Lib)] internal static partial int pmapi_has_simulator();
    [LibraryImport(Lib)] internal static partial int pmapi_attach(nint h, ushort port);
    [LibraryImport(Lib, StringMarshalling = StringMarshalling.Utf8)] internal static partial int pmapi_pair_words(nint h, string words);
    [LibraryImport(Lib)] internal static partial int pmapi_who(nint h, byte* id, out int setup, out int pcs);
    [LibraryImport(Lib)] internal static partial int pmapi_token_count(nint h);
    [LibraryImport(Lib)] internal static partial int pmapi_token_get(nint h, int index, byte* id, byte* label, nuint cap, out int active);
    [LibraryImport(Lib, StringMarshalling = StringMarshalling.Utf8)] internal static partial int pmapi_token_rename(nint h, int index, string label);
    [LibraryImport(Lib)] internal static partial int pmapi_token_forget(nint h, int index);
    [LibraryImport(Lib)] internal static partial int pmapi_pc_list(nint h, delegate* unmanaged<nint, int, int, byte*, byte*, void> cb, nint ctx);
    [LibraryImport(Lib)] internal static partial int pmapi_pc_remove(nint h, int slot);
    [LibraryImport(Lib, StringMarshalling = StringMarshalling.Utf8)] internal static partial int pmapi_pc_label(nint h, string label);
    [LibraryImport(Lib)] internal static partial int pmapi_attach_usb(nint h);
    [LibraryImport(Lib, StringMarshalling = StringMarshalling.Utf8)] internal static partial int pmapi_attach_serial(nint h, string path);
    [LibraryImport(Lib)] internal static partial int pmapi_find_usb(byte* path, nuint cap);
    [LibraryImport(Lib)] internal static partial int pmapi_transport(nint h);
    [LibraryImport(Lib)] internal static partial void pmapi_detach(nint h);
    [LibraryImport(Lib)] internal static partial int pmapi_is_attached(nint h);

    [LibraryImport(Lib)] internal static partial int pmapi_pair(nint h);
    [LibraryImport(Lib)] internal static partial int pmapi_forget_pairing(nint h);
    [LibraryImport(Lib)] internal static partial int pmapi_connect(nint h);
    [LibraryImport(Lib)] internal static partial int pmapi_info(nint h, out Info info);

    [LibraryImport(Lib)] internal static partial int pmapi_setup_begin(nint h, byte* words, nuint cap);
    [LibraryImport(Lib)] internal static partial int pmapi_setup_commit(nint h, byte* masterPassword);
    [LibraryImport(Lib)]
    internal static partial int pmapi_restore(nint h, byte* words, byte* masterPassword, byte* backup, nuint backupLen);
    [LibraryImport(Lib)] internal static partial int pmapi_unlock(nint h, byte* masterPassword);
    [LibraryImport(Lib)] internal static partial int pmapi_lock(nint h);

    [LibraryImport(Lib)]
    internal static partial int pmapi_list(nint h, delegate* unmanaged<nint, uint, byte*, byte*, byte, void> cb, nint ctx);
    [LibraryImport(Lib)]
    internal static partial int pmapi_get(nint h, uint id, byte* login, nuint loginCap, byte* password, nuint pwCap);
    [LibraryImport(Lib)]
    internal static partial int pmapi_add(nint h, byte* category, byte* name, byte* login, byte* password, out uint id);
    [LibraryImport(Lib)] internal static partial int pmapi_delete(nint h, uint id);
    [LibraryImport(Lib)]
    internal static partial int pmapi_add_otp(nint h, byte* category, byte* name, byte* login, byte* password,
                                              byte* otp, nuint otpLen, out uint id);
    [LibraryImport(Lib)]
    internal static partial int pmapi_update(nint h, uint id, byte* category, byte* name, byte* login, byte* password,
                                             int otpMode, byte* otp, nuint otpLen);
    [LibraryImport(Lib)]
    internal static partial int pmapi_otp(nint h, uint id, ulong unixTime, byte* code, nuint cap, out byte type, out byte period);
    [LibraryImport(Lib, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial int pmapi_steam_conf(nint h, uint id, ulong unixTime, string tag, byte* key);
    [LibraryImport(Lib)]
    internal static partial int pmapi_steam_info(nint h, uint id, out ulong steamId, byte* revocation, nuint cap);
    [LibraryImport(Lib)]
    internal static partial int pmapi_log(nint h, delegate* unmanaged<nint, uint, byte, byte, uint, void> cb, nint ctx);
    [LibraryImport(Lib)] internal static partial int pmapi_backup(nint h, byte* output, nuint cap, out nuint len);
    [LibraryImport(Lib)] internal static partial int pmapi_factory_reset(nint h);

    [LibraryImport(Lib)] internal static partial byte* pmapi_strerror(int code);
    [LibraryImport(Lib)] internal static partial byte* pmapi_bip39_word(int i);
    [LibraryImport(Lib)] internal static partial int pmapi_check_phrase(byte* words);

    internal static string Utf8(byte* p) => p == null ? "" : Marshal.PtrToStringUTF8((nint)p) ?? "";
}
