/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifdef _WIN32
#  define WIN32_LEAN_AND_MEAN
#  include <windows.h>
#  include <wincrypt.h>
#endif

#include "pmlocal.h"
#include "pmutil.h"
#include "bip39.h"
#include "kdf.h"
#include "monocypher.h"
#include "otp.h"
#include "store.h"
#include "wire.h"
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* Файл хранилища = слот платы (store.c):
 * [magic][seq][len][nonce 24][mac 16][BLAKE2b(0..51 || ct) 32][ct]; AD = magic, seq, len */
#define B_MAGIC 0x54564D50u   /* "PMVT" */
#define B_SEQ   4
#define B_LEN   8
#define B_NONCE 12
#define B_MAC   36
#define B_CHECK 52
#define B_HDR   STORE_VAULT_HDR
#define PLAIN_MAX (PM_MAX_BACKUP - B_HDR)

/* Открытый текст (token.c): [u16 count][u24 next_id][u8 версия], записи
 * [u32 id][str cat][str name][str login][pw password][v2: u8 otp_len, otp] */
#define V_HDR    6u
#define V_FORMAT 2u
#define V_ID_MAX 0x00FFFFFFu
#define ENTRY_MAX (4u + 3u * 256u + 2u + PM_MAX_PASSWORD + 1u + OTP_BLOB_MAX)

/* Файл ключа: [4 "PMLK"][u8 1][u8 DPAPI?][u16 len][имя 64][len байт: K_token || K_pc] */
#define K_HDR (8 + PML_LABEL)
#define K_MAX 4096

#define LOG_SIZE 32

typedef struct { uint32_t t; uint8_t cmd, st; uint32_t id; } log_ent;

struct pm_local {
    char    *base;
    char     label[PML_LABEL];
    int      open;                    /* ключи загружены */
    uint8_t  k_token[32], k_pc[32];
    uint8_t  k_vault[32];
    uint8_t *plain;                   /* не NULL — хранилище открыто */
    size_t   len;
    uint32_t seq;
    uint8_t  seed[32];
    int      seed_pending;
    uint32_t argon_kib, argon_passes;
    time_t   started;
    log_ent  log[LOG_SIZE];
    unsigned log_pos, log_cnt;
};

typedef struct {
    size_t off, size;
    uint32_t id;
    const uint8_t *cat, *name, *login, *pw, *otp;
    size_t cat_n, name_n, login_n, pw_n, otp_n;
} entry;

/* ---------------- утилиты ---------------- */

static void wipe_free(uint8_t *p, size_t n)
{
    if (!p) return;
    crypto_wipe(p, n);
    free(p);
}

static uint32_t uptime(const pm_local *l)
{
    time_t now = time(NULL);
    return now > l->started ? (uint32_t)(now - l->started) : 0;
}

static int logged(pm_local *l, uint8_t cmd, uint32_t id, int st)
{
    log_ent *e = &l->log[l->log_pos];
    e->t = uptime(l);
    e->cmd = cmd;
    e->st = (uint8_t)(st < 0 ? ST_FLASH : st);
    e->id = id;
    l->log_pos = (l->log_pos + 1) % LOG_SIZE;
    if (l->log_cnt < LOG_SIZE) l->log_cnt++;
    return st;
}

static int make_path(const char *base, const char *ext, char *out, size_t cap)
{
    int n = snprintf(out, cap, "%s%s", base, ext);
    return n > 0 && (size_t)n < cap ? 0 : PMC_E_FILE;
}

static int read_file(const char *base, const char *ext, size_t max, uint8_t **out, size_t *len)
{
    char path[1024];
    if (make_path(base, ext, path, sizeof path) != 0) return PMC_E_FILE;
    FILE *f = pm_open_utf8(path, "rb");
    if (!f) return PMC_E_FILE;
    uint8_t *b = malloc(max + 1);
    if (!b) { fclose(f); return PMC_E_MEMORY; }
    size_t n = fread(b, 1, max + 1, f);
    int bad = ferror(f) || n > max;
    fclose(f);
    if (bad) { wipe_free(b, n); return PMC_E_FILE; }
    *out = b;
    *len = n;
    return 0;
}

static int write_file(const char *base, const char *ext, const uint8_t *data, size_t len)
{
    char path[1024];
    if (make_path(base, ext, path, sizeof path) != 0) return PMC_E_FILE;
    return pm_write_atomic(path, data, len);
}

static int file_exists(const char *base, const char *ext)
{
    char path[1024];
    FILE *f = make_path(base, ext, path, sizeof path) == 0 ? pm_open_utf8(path, "rb") : NULL;
    if (f) fclose(f);
    return f != NULL;
}

/* 0 — файла больше нет. */
static int remove_file(const char *base, const char *ext)
{
    char path[1024];
    if (make_path(base, ext, path, sizeof path) != 0) return PMC_E_FILE;
#ifdef _WIN32
    wchar_t w[1024];
    if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, -1, w, 1024)) return PMC_E_FILE;
    return DeleteFileW(w) || GetLastError() == ERROR_FILE_NOT_FOUND ? 0 : PMC_E_FILE;
#else
    return remove(path) == 0 || !file_exists(base, ext) ? 0 : PMC_E_FILE;
#endif
}

static void set_label(char dst[PML_LABEL], const char *src)
{
    size_t n = strlen(src);
    if (n >= PML_LABEL) n = PML_LABEL - 1;
    while (n && ((unsigned char)src[n] & 0xC0) == 0x80) n--;   /* не резать символ UTF-8 */
    memset(dst, 0, PML_LABEL);
    memcpy(dst, src, n);
}

/* ---------------- файл ключа ---------------- */

static int key_read(const char *base, uint8_t **out, size_t *len)
{
    int rc = read_file(base, ".pmkey", K_MAX, out, len);
    if (rc != 0) return rc;
    const uint8_t *b = *out;
    if (*len < K_HDR || memcmp(b, "PMLK", 4) != 0 || b[4] != 1 ||
        *len != K_HDR + (size_t)(b[6] | b[7] << 8)) {
        wipe_free(*out, *len);
        return PMC_E_FILE;
    }
    return 0;
}

static int key_save(const pm_local *l)
{
    uint8_t keys[64], file[K_MAX];
    memcpy(keys, l->k_token, 32);
    memcpy(keys + 32, l->k_pc, 32);
    const uint8_t *data = keys;
    size_t n = sizeof keys;
    int rc = 0;
#ifdef _WIN32
    DATA_BLOB in = {(DWORD)sizeof keys, keys}, out = {0, NULL};
    if (!CryptProtectData(&in, L"hapasvault local token", NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &out)) {
        crypto_wipe(keys, sizeof keys);
        return PMC_E_FILE;
    }
    data = out.pbData;
    n = out.cbData;
#endif
    if (n > K_MAX - K_HDR) {
        rc = PMC_E_FILE;
    } else {
        memcpy(file, "PMLK", 4);
        file[4] = 1;
#ifdef _WIN32
        file[5] = 1;
#else
        file[5] = 0;
#endif
        file[6] = (uint8_t)n;
        file[7] = (uint8_t)(n >> 8);
        memcpy(file + 8, l->label, PML_LABEL);
        memcpy(file + K_HDR, data, n);
        rc = write_file(l->base, ".pmkey", file, K_HDR + n);
    }
#ifdef _WIN32
    LocalFree(out.pbData);
#endif
    crypto_wipe(keys, sizeof keys);
    crypto_wipe(file, sizeof file);
    return rc;
}

int pml_label(const char *base, char *label, size_t cap)
{
    uint8_t *b;
    size_t n;
    int rc = key_read(base, &b, &n);
    if (rc != 0) return rc;
    b[8 + PML_LABEL - 1] = 0;
    snprintf(label, cap, "%s", (const char *)b + 8);
    wipe_free(b, n);
    return 0;
}

int pml_rename(const char *base, const char *label)
{
    uint8_t *b;
    size_t n;
    int rc = key_read(base, &b, &n);
    if (rc != 0) return rc;
    char name[PML_LABEL];
    set_label(name, label);
    memcpy(b + 8, name, PML_LABEL);
    rc = write_file(base, ".pmkey", b, n);
    wipe_free(b, n);
    return rc;
}

/* ---------------- записи ---------------- */

/* Разобрать запись по смещению off. 0 = ок, -1 = повреждена или поля вне пределов. */
static int entry_parse(const uint8_t *b, size_t len, size_t off, unsigned format, entry *e)
{
    wire_r r = {b + off, len - off, 0};
    e->off = off;
    e->id = wire_u32(&r);
    e->cat_n = wire_u8(&r);   e->cat = wire_bytes(&r, e->cat_n);
    e->name_n = wire_u8(&r);  e->name = wire_bytes(&r, e->name_n);
    e->login_n = wire_u8(&r); e->login = wire_bytes(&r, e->login_n);
    e->pw_n = wire_u16(&r);   e->pw = wire_bytes(&r, e->pw_n);
    e->otp_n = format >= 2 ? wire_u8(&r) : 0;
    e->otp = wire_bytes(&r, e->otp_n);
    if (r.err || e->pw_n > PM_MAX_PASSWORD) return -1;
    if (e->otp_n && pm_otp_validate(e->otp, e->otp_n) != 0) return -1;
    e->size = len - off - r.n;
    return 0;
}

static unsigned v_count(const uint8_t *p) { return (unsigned)(p[0] | p[1] << 8); }
static uint32_t v_next(const uint8_t *p) { return wire_get32(p + 2) & V_ID_MAX; }
static void v_header(uint8_t *p, unsigned count, uint32_t next)
{
    p[0] = (uint8_t)count;
    p[1] = (uint8_t)(count >> 8);
    wire_put32(p + 2, (next & V_ID_MAX) | V_FORMAT << 24);
}

/* Проверить открытый текст и собрать его заново в формате v2 (старые копии — v1, без OTP).
 * Содержимое задаёт тот, кто знает ключи, поэтому дальше доверяем только собранному. */
static int normalize(const uint8_t *src, size_t len, uint8_t **out, size_t *out_len)
{
    if (len < V_HDR) return ST_BAD_ARGS;
    unsigned format = src[5] ? src[5] : 1, n = v_count(src);
    if (format > V_FORMAT) return PMC_E_VERSION;
    uint32_t next = v_next(src);
    size_t cap = len + n, at = V_HDR, off = V_HDR;       /* v1 -> v2: +1 байт на запись */
    if (n > len / 4) return ST_BAD_ARGS;
    uint8_t *p = malloc(cap);
    if (!p) return PMC_E_MEMORY;
    for (unsigned i = 0; i < n; i++) {
        entry e;
        if (entry_parse(src, len, off, format, &e) != 0) { wipe_free(p, cap); return ST_BAD_ARGS; }
        memcpy(p + at, src + off, e.size);
        at += e.size;
        if (format < 2) p[at++] = 0;
        off += e.size;
        if (e.id >= next) next = e.id < V_ID_MAX ? e.id + 1 : V_ID_MAX;
    }
    if (at > PLAIN_MAX) { wipe_free(p, cap); return ST_FULL; }
    v_header(p, n, next ? next : 1);
    *out = p;
    *out_len = at;
    return 0;
}

static int find(const pm_local *l, uint32_t id, entry *e)
{
    size_t off = V_HDR;
    for (unsigned i = 0; i < v_count(l->plain); i++) {
        if (entry_parse(l->plain, l->len, off, V_FORMAT, e) != 0) return ST_FLASH;
        if (e->id == id) return 0;
        off += e->size;
    }
    return ST_NOT_FOUND;
}

/* ---------------- зашифрованный файл ---------------- */

static void blob_check(const uint8_t *blob, size_t ct_len, uint8_t out[32])
{
    crypto_blake2b_ctx ctx;
    crypto_blake2b_init(&ctx, 32);
    crypto_blake2b_update(&ctx, blob, B_CHECK);
    crypto_blake2b_update(&ctx, blob + B_HDR, ct_len);
    crypto_blake2b_final(&ctx, out);
}

/* out — не меньше B_HDR + len. */
static void blob_seal(uint8_t *out, const uint8_t k_vault[32], uint32_t seq, const uint8_t *plain, size_t len)
{
    wire_put32(out, B_MAGIC);
    wire_put32(out + B_SEQ, seq);
    wire_put32(out + B_LEN, (uint32_t)len);
    pm_os_rng(out + B_NONCE, 24);
    crypto_aead_lock(out + B_HDR, out + B_MAC, k_vault, out + B_NONCE, out, B_NONCE, plain, len);
    blob_check(out, len, out + B_CHECK);
}

/* 0, ST_BAD_ARGS (повреждён), ST_WRONG_KEY, ошибки normalize. */
static int blob_open(const uint8_t *blob, size_t n, const uint8_t k_vault[32],
                     uint8_t **plain, size_t *len, uint32_t *seq)
{
    if (n < B_HDR || n > PM_MAX_BACKUP || wire_get32(blob) != B_MAGIC || wire_get32(blob + B_LEN) != n - B_HDR)
        return ST_BAD_ARGS;
    size_t ct = n - B_HDR;
    uint8_t chk[32];
    blob_check(blob, ct, chk);
    if (crypto_verify32(chk, blob + B_CHECK) != 0) return ST_BAD_ARGS;
    uint8_t *raw = malloc(ct + 1);
    if (!raw) return PMC_E_MEMORY;
    int rc = ST_WRONG_KEY;
    if (crypto_aead_unlock(raw, blob + B_MAC, k_vault, blob + B_NONCE, blob, B_NONCE, blob + B_HDR, ct) == 0) {
        rc = normalize(raw, ct, plain, len);
        *seq = wire_get32(blob + B_SEQ);
    }
    wipe_free(raw, ct);
    return rc;
}

static int vault_save(pm_local *l, const uint8_t *plain, size_t len)
{
    uint8_t *blob = malloc(B_HDR + len);
    if (!blob) return PMC_E_MEMORY;
    blob_seal(blob, l->k_vault, l->seq + 1, plain, len);
    int rc = write_file(l->base, ".pmbak", blob, B_HDR + len);
    free(blob);
    if (rc != 0) return ST_FLASH;
    l->seq++;
    return 0;
}

/* Заменить old байт с позиции off на e[0..n). Сначала файл, потом память: при сбое
 * записи открытое хранилище остаётся прежним. */
static int splice(pm_local *l, size_t off, size_t old, const uint8_t *e, size_t n, unsigned count, uint32_t next)
{
    size_t len = l->len - old + n;
    if (len > PLAIN_MAX) return ST_FULL;
    uint8_t *p = malloc(len);
    if (!p) return PMC_E_MEMORY;
    memcpy(p, l->plain, off);
    if (n) memcpy(p + off, e, n);
    memcpy(p + off + n, l->plain + off + old, l->len - off - old);
    v_header(p, count, next);
    int rc = vault_save(l, p, len);
    if (rc != 0) { wipe_free(p, len); return rc; }
    wipe_free(l->plain, l->len);
    l->plain = p;
    l->len = len;
    return 0;
}

/* ---------------- токен ---------------- */

pm_local *pml_create(void)
{
    pm_local *l = calloc(1, sizeof *l);
    if (!l) return NULL;
    l->argon_kib = 65536;      /* 64 МиБ, 3 прохода — как в pmclient: иначе копии не подойдут */
    l->argon_passes = 3;
    l->started = time(NULL);
    return l;
}

void pml_destroy(pm_local *l)
{
    if (!l) return;
    pml_close(l);
    free(l);
}

void pml_set_argon(pm_local *l, uint32_t kib, uint32_t passes)
{
    if (kib >= 8) l->argon_kib = kib;
    if (passes >= 1) l->argon_passes = passes;
}

int pml_lock(pm_local *l)
{
    wipe_free(l->plain, l->len);
    l->plain = NULL;
    l->len = 0;
    crypto_wipe(l->k_vault, 32);
    return 0;
}

void pml_close(pm_local *l)
{
    pml_lock(l);
    crypto_wipe(l->k_token, 32);
    crypto_wipe(l->k_pc, 32);
    crypto_wipe(l->seed, 32);
    l->seed_pending = 0;
    l->open = 0;
    l->log_cnt = l->log_pos = 0;
    free(l->base);
    l->base = NULL;
}

int pml_is_open(const pm_local *l) { return l->open; }

static int set_base(pm_local *l, const char *base)
{
    pml_close(l);
    size_t n = strlen(base) + 1;
    l->base = malloc(n);
    if (!l->base) return PMC_E_MEMORY;
    memcpy(l->base, base, n);
    return 0;
}

int pml_open(pm_local *l, const char *base)
{
    int rc = set_base(l, base);
    if (rc != 0) return rc;
    uint8_t *b;
    size_t n;
    rc = key_read(base, &b, &n);
    if (rc != 0) { pml_close(l); return rc; }
    memcpy(l->label, b + 8, PML_LABEL);
    l->label[PML_LABEL - 1] = 0;
    const uint8_t *keys = b + K_HDR;
    size_t kn = n - K_HDR;
    rc = PMC_E_NO_KEY;          /* другой пользователь Windows, перенесённый файл */
#ifdef _WIN32
    DATA_BLOB in = {(DWORD)kn, b + K_HDR}, out = {0, NULL};
    if (b[5] == 1 && CryptUnprotectData(&in, NULL, NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &out)) {
        keys = out.pbData;
        kn = out.cbData;
#else
    if (b[5] == 0) {
#endif
        if (kn == 64) {
            memcpy(l->k_token, keys, 32);
            memcpy(l->k_pc, keys + 32, 32);
            l->open = 1;
            rc = 0;
        }
#ifdef _WIN32
        SecureZeroMemory(out.pbData, out.cbData);
        LocalFree(out.pbData);
#endif
    }
    wipe_free(b, n);
    if (rc != 0) pml_close(l);
    return rc;
}

int pml_new(pm_local *l, const char *base, const char *label)
{
    /* существующие файлы не затираем */
    if (file_exists(base, ".pmkey") || file_exists(base, ".pmbak")) return ST_ALREADY_SETUP;
    int rc = set_base(l, base);
    if (rc == 0) set_label(l->label, label);
    return rc;
}

int pml_erase(pm_local *l)
{
    if (!l->plain) return ST_LOCKED;
    /* сначала ключ: без него оставшийся файл хранилища — просто резервная копия */
    int rc = remove_file(l->base, ".pmkey");
    if (rc == 0) rc = remove_file(l->base, ".pmbak");
    pml_close(l);
    return rc;
}

static int derive(pm_local *l, const char *password)
{
    uint8_t h[32];
    int rc = pm_password_hash(l->k_pc, password, l->argon_kib, l->argon_passes, h);
    if (rc == 0) pm_vault_key(l->k_vault, l->k_token, l->k_pc, h);
    crypto_wipe(h, 32);
    return rc;
}

/* Ключи и открытый текст готовы: записать оба файла. Хранилище раньше ключа — токен
 * появляется в списке только целиком. */
static int create_files(pm_local *l)
{
    int rc = vault_save(l, l->plain, l->len);
    if (rc == 0 && (rc = key_save(l)) != 0) remove_file(l->base, ".pmbak");
    if (rc == 0) l->open = 1;
    return rc;
}

static int empty_vault(pm_local *l)
{
    l->plain = malloc(V_HDR);
    if (!l->plain) return PMC_E_MEMORY;
    l->len = V_HDR;
    l->seq = 0;
    v_header(l->plain, 0, 1);
    return 0;
}

int pml_setup_begin(pm_local *l, char *words, size_t cap)
{
    if (!l->base || l->open) return ST_ALREADY_SETUP;
    if (cap < 256) return PMC_E_BUF;
    pm_os_rng(l->seed, 32);
    l->seed_pending = 1;
    bip39_to_string(l->seed, words, cap);
    return 0;
}

int pml_setup_commit(pm_local *l, const char *password)
{
    if (!l->seed_pending) return PMC_E_SEED;
    pm_keys_from_seed(l->seed, l->k_token, l->k_pc);
    int rc = derive(l, password);
    if (rc == 0) rc = empty_vault(l);
    if (rc == 0) rc = create_files(l);
    if (rc != 0) { pml_lock(l); return rc; }      /* слова те же: можно повторить */
    crypto_wipe(l->seed, 32);
    l->seed_pending = 0;
    return logged(l, CMD_SETUP_COMMIT, 0, 0);
}

int pml_restore(pm_local *l, const char *words, const char *password, const uint8_t *backup, size_t backup_len)
{
    if (!l->base || l->open) return ST_ALREADY_SETUP;
    uint8_t seed[32];
    if (bip39_decode(words, seed) != 0) return PMC_E_SEED;
    pm_keys_from_seed(seed, l->k_token, l->k_pc);
    crypto_wipe(seed, 32);
    int rc = derive(l, password);
    if (rc == 0) rc = backup_len ? blob_open(backup, backup_len, l->k_vault, &l->plain, &l->len, &l->seq)
                                 : empty_vault(l);
    if (rc == 0) rc = create_files(l);
    if (rc != 0) {
        pml_lock(l);
        crypto_wipe(l->k_token, 32);
        crypto_wipe(l->k_pc, 32);
        return rc;
    }
    return logged(l, CMD_RESTORE, 0, 0);
}

int pml_unlock(pm_local *l, const char *password)
{
    if (!l->open) return PMC_E_NO_KEY;
    pml_lock(l);
    uint8_t *blob;
    size_t n;
    if (read_file(l->base, ".pmbak", PM_MAX_BACKUP, &blob, &n) != 0) return logged(l, CMD_UNLOCK, 0, ST_FLASH);
    int rc = derive(l, password);
    if (rc == 0) rc = blob_open(blob, n, l->k_vault, &l->plain, &l->len, &l->seq);
    free(blob);
    if (rc != 0) pml_lock(l);
    if (rc == ST_BAD_ARGS) rc = ST_FLASH;          /* файл повреждён, а не аргументы неверны */
    return logged(l, CMD_UNLOCK, 0, rc);
}

void pml_info(const pm_local *l, pmc_info_t *info)
{
    memset(info, 0, sizeof *info);
    info->paired = info->setup_done = l->open;
    info->unlocked = l->plain != NULL;
    info->proto = PM_PROTO_VERSION;
    info->count = l->plain ? v_count(l->plain) : 0;
    info->uptime_s = uptime(l);
    info->used = (uint32_t)l->len;
    info->capacity = PLAIN_MAX;
}

/* ---------------- команды ---------------- */

static int copy_out(char *dst, size_t cap, const uint8_t *src, size_t n)
{
    if (n >= cap) return PMC_E_BUF;
    memcpy(dst, src, n);
    dst[n] = 0;
    return 0;
}

int pml_list(pm_local *l, pmc_list_cb cb, void *ctx)
{
    if (!l->plain) return ST_LOCKED;
    size_t off = V_HDR;
    for (unsigned i = 0; i < v_count(l->plain); i++) {
        entry e;
        char cat[256], name[256];
        if (entry_parse(l->plain, l->len, off, V_FORMAT, &e) != 0) return ST_FLASH;
        copy_out(cat, sizeof cat, e.cat, e.cat_n);
        copy_out(name, sizeof name, e.name, e.name_n);
        if (cb) cb(ctx, e.id, cat, name, e.otp_n ? e.otp[0] : OTP_NONE);
        off += e.size;
    }
    return 0;
}

int pml_get(pm_local *l, uint32_t id, char *login, size_t login_cap, char *password, size_t pw_cap)
{
    if (!l->plain) return ST_LOCKED;
    entry e;
    int rc = find(l, id, &e);
    if (rc == 0) rc = copy_out(login, login_cap, e.login, e.login_n);
    if (rc == 0) rc = copy_out(password, pw_cap, e.pw, e.pw_n);
    return logged(l, CMD_GET, id, rc);
}

/* Собрать запись в buf (ENTRY_MAX). 0 или ST_BAD_ARGS. */
static int build(uint8_t *buf, size_t *len, uint32_t id, const char *category, const char *name, const char *login,
                 const char *password, const uint8_t *otp, size_t otp_len)
{
    size_t pl = strlen(password);
    if (!*name || pl > PM_MAX_PASSWORD || otp_len > OTP_BLOB_MAX ||
        (otp_len && pm_otp_validate(otp, otp_len) != 0)) return ST_BAD_ARGS;
    wire_w w = {buf, ENTRY_MAX, 0, 0};
    wire_put_u32(&w, id);
    wire_put_str(&w, category);
    wire_put_str(&w, name);
    wire_put_str(&w, login);
    wire_put_u16(&w, (uint16_t)pl);
    wire_put_bytes(&w, password, pl);
    wire_put_u8(&w, (uint8_t)otp_len);
    if (otp_len) wire_put_bytes(&w, otp, otp_len);
    *len = w.n;
    return w.err ? ST_BAD_ARGS : 0;
}

int pml_add_otp(pm_local *l, const char *category, const char *name, const char *login, const char *password,
                const uint8_t *otp, size_t otp_len, uint32_t *id_out)
{
    if (!l->plain) return ST_LOCKED;
    uint32_t id = v_next(l->plain);
    unsigned n = v_count(l->plain);
    if (n == 0xFFFF || id >= V_ID_MAX) return ST_FULL;
    uint8_t buf[ENTRY_MAX];
    size_t len = 0;
    int rc = build(buf, &len, id, category, name, login, password, otp, otp_len);
    if (rc == 0) rc = splice(l, l->len, 0, buf, len, n + 1, id + 1);
    crypto_wipe(buf, sizeof buf);
    if (rc == 0 && id_out) *id_out = id;
    return logged(l, CMD_ADD, rc == 0 ? id : 0, rc);
}

int pml_update(pm_local *l, uint32_t id, const char *category, const char *name, const char *login,
               const char *password, int otp_mode, const uint8_t *otp, size_t otp_len)
{
    if (otp_mode < PMC_OTP_REMOVE || otp_mode > PMC_OTP_KEEP || (otp_mode == PMC_OTP_SET && otp_len == 0))
        return ST_BAD_ARGS;
    if (!l->plain) return ST_LOCKED;
    entry e;
    int rc = find(l, id, &e);
    if (rc == 0) {
        if (otp_mode == PMC_OTP_KEEP) { otp = e.otp; otp_len = e.otp_n; }
        else if (otp_mode == PMC_OTP_REMOVE) otp_len = 0;
        uint8_t buf[ENTRY_MAX];
        size_t len = 0;
        rc = build(buf, &len, id, category, name, login, password, otp, otp_len);
        if (rc == 0) rc = splice(l, e.off, e.size, buf, len, v_count(l->plain), v_next(l->plain));
        crypto_wipe(buf, sizeof buf);
    }
    return logged(l, CMD_UPDATE, id, rc);
}

int pml_delete(pm_local *l, uint32_t id)
{
    if (!l->plain) return ST_LOCKED;
    entry e;
    int rc = find(l, id, &e);
    if (rc == 0) rc = splice(l, e.off, e.size, NULL, 0, v_count(l->plain) - 1, v_next(l->plain));
    return logged(l, CMD_DELETE, id, rc);
}

int pml_otp(pm_local *l, uint32_t id, uint64_t unix_time, char *code, size_t cap, uint8_t *type, uint8_t *period)
{
    if (!l->plain) return ST_LOCKED;
    entry e;
    char tmp[OTP_CODE_MAX + 1];
    int rc = find(l, id, &e);
    if (rc == 0 && !e.otp_n) rc = ST_NO_OTP;
    if (rc == 0) {
        int n = pm_otp_code(e.otp, e.otp_n, unix_time, tmp);
        rc = n < 0 ? ST_FLASH : copy_out(code, cap, (const uint8_t *)tmp, (size_t)n);
        if (type) *type = e.otp[0];
        if (period) *period = e.otp[3];
        crypto_wipe(tmp, sizeof tmp);
    }
    return logged(l, CMD_OTP, id, rc);
}

int pml_steam_conf(pm_local *l, uint32_t id, uint64_t unix_time, const char *tag, uint8_t key[20])
{
    size_t tl = strlen(tag);
    const uint8_t *t = (const uint8_t *)tag;
    if (!pm_steam_tag_ok(t, tl)) return ST_BAD_ARGS;
    if (!l->plain) return ST_LOCKED;
    entry e;
    int rc = find(l, id, &e);
    if (rc == 0 && (!e.otp_n || e.otp[0] != OTP_STEAM_MOBILE)) rc = ST_NO_OTP;
    if (rc == 0 && pm_steam_conf_key(e.otp, e.otp_n, unix_time, t, tl, key) != 0) rc = ST_FLASH;
    /* в журнал — только одобрения и отказы, как на плате */
    return pm_steam_tag_is_action(t, tl) ? logged(l, CMD_STEAM_CONF, id, rc) : rc;
}

int pml_steam_info(pm_local *l, uint32_t id, uint64_t *steamid, char *revocation, size_t cap)
{
    if (!l->plain) return ST_LOCKED;
    entry e;
    const uint8_t *rev = NULL;
    size_t rl = 0;
    int rc = find(l, id, &e);
    if (rc == 0 && (!e.otp_n || pm_steam_parts(e.otp, e.otp_n, NULL, NULL, NULL, NULL, steamid, &rev, &rl) != 0))
        rc = ST_NO_OTP;
    if (!revocation) return rc;
    if (rc == 0) rc = copy_out(revocation, cap, rev, rl);
    return logged(l, CMD_STEAM_INFO, id, rc);
}

int pml_log(pm_local *l, pmc_log_cb cb, void *ctx)
{
    if (!l->plain) return ST_LOCKED;
    for (unsigned i = 0; i < l->log_cnt; i++) {
        const log_ent *e = &l->log[(l->log_pos + LOG_SIZE - l->log_cnt + i) % LOG_SIZE];
        if (cb) cb(ctx, e->t, e->cmd, e->st, e->id);
    }
    return 0;
}

int pml_backup(pm_local *l, uint8_t *out, size_t cap, size_t *len)
{
    if (!l->plain) return ST_LOCKED;
    if (cap < B_HDR + l->len) return PMC_E_BUF;
    blob_seal(out, l->k_vault, l->seq, l->plain, l->len);
    *len = B_HDR + l->len;
    return logged(l, CMD_BACKUP, 0, 0);
}
