/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Локальные токены (client/pmlocal.c): файлы, несколько токенов рядом, перенос резервных
 * копий плата -> файл и файл -> плата. «Плата» здесь — ядро токена с flash в файле:
 * оно нужно только тесту, сам локальный движок его не использует.
 */
#include "../client/pmlocal.c"     /* внутренности: собрать копию с испорченным содержимым */
#include "hal_sim.h"
#include "token.h"

static int g_fail, g_pass;
#define CHECK(cond, msg) do { if (cond) g_pass++; else { g_fail++; \
    printf("  FAIL %s:%d: %s\n", __FILE__, __LINE__, msg); } } while (0)
#define CHECK_RC(expr, want, msg) do { int _r = (expr); if (_r == (want)) g_pass++; else { \
    g_fail++; printf("  FAIL %s:%d: %s: получено %d, ожидалось %d\n", __FILE__, __LINE__, msg, _r, (want)); } } while (0)

#define A "pml_test_a"
#define B "pml_test_b"
#define FLASH "pml_test_flash.bin"

static void clean(void)
{
    remove_file(A, ".pmkey"); remove_file(A, ".pmbak");
    remove_file(B, ".pmkey"); remove_file(B, ".pmbak");
    remove(FLASH);
}

static uint8_t g_out[PM_MAX_FRAME + 64];
static long direct(void *ctx, const uint8_t *req, size_t len, uint8_t *resp, size_t cap)
{
    (void)ctx;
    size_t n = token_handle(req, len, g_out, sizeof g_out);
    if (n > cap) return -1;
    memcpy(resp, g_out, n);
    return (long)n;
}

static void board(pm_client *c)        /* чистая «плата», уже привязанная */
{
    token_disconnect();
    remove(FLASH);
    hal_sim_open(FLASH);
    token_init();
    pmc_init(c, direct, NULL);
    c->argon_blocks = 64;
    c->argon_passes = 1;
    CHECK_RC(pmc_pair(c), 0, "плата: pair");
    CHECK_RC(pmc_connect(c), 0, "плата: connect");
}

static pm_local *local(void)
{
    pm_local *l = pml_create();
    pml_set_argon(l, 64, 1);
    return l;
}

static int g_n;
static uint32_t g_ids[2000];
static uint8_t g_otp_type;
static void on_item(void *ctx, uint32_t id, const char *cat, const char *name, uint8_t otp)
{
    (void)ctx; (void)cat; (void)name;
    g_ids[g_n++] = id;
    g_otp_type = otp;
}
static int count(pm_local *l) { g_n = 0; return pml_list(l, on_item, NULL) == 0 ? g_n : -1; }

static const uint8_t TOTP[] = {OTP_TOTP, 1, 8, 30, '1','2','3','4','5','6','7','8','9','0','1','2','3','4','5','6','7','8','9','0'};
static char g_login[256], g_pw[PM_MAX_PASSWORD + 1];
static uint8_t g_blob[PM_MAX_BACKUP];

static void test_basic(void)
{
    printf("== локальный токен: создание, записи, перезапуск\n");
    clean();
    char words[256], label[PML_LABEL], code[16];
    uint32_t id, id2;
    pmc_info_t info;
    pm_local *l = local();
    CHECK_RC(pml_open(l, A), PMC_E_FILE, "нет файла");
    CHECK_RC(pml_new(l, A, "Рабочий"), 0, "new");
    CHECK_RC(pml_setup_begin(l, words, sizeof words), 0, "begin");
    CHECK(!pml_is_open(l) && !file_exists(A, ".pmkey"), "до мастер-пароля файлов нет");
    CHECK_RC(pml_setup_commit(l, "мастер"), 0, "commit");
    CHECK_RC(pml_add_otp(l, "Кат", "Сайт", "user", "пароль", TOTP, sizeof TOTP, &id), 0, "add");
    CHECK_RC(pml_add_otp(l, "", "Второй", "u2", "p2", NULL, 0, &id2), 0, "add 2");
    CHECK_RC(pml_add_otp(l, "", "", "u", "p", NULL, 0, NULL), ST_BAD_ARGS, "без названия");
    CHECK_RC(pml_new(l, A, "x"), ST_ALREADY_SETUP, "поверх существующего нельзя");
    CHECK_RC(pml_update(l, id, "Кат", "Сайт", "user2", "новый", PMC_OTP_KEEP, NULL, 0), 0, "update");
    CHECK_RC(pml_otp(l, id, 59, code, sizeof code, NULL, NULL), 0, "otp");
    CHECK(!strcmp(code, "94287082"), "TOTP по RFC 6238; секрет пережил update");
    CHECK_RC(pml_otp(l, id2, 59, code, sizeof code, NULL, NULL), ST_NO_OTP, "нет OTP");
    CHECK_RC(pml_delete(l, id2), 0, "delete");
    CHECK_RC(pml_get(l, id2, g_login, sizeof g_login, g_pw, sizeof g_pw), ST_NOT_FOUND, "удалена");
    pml_destroy(l);

    l = local();                                             /* новый запуск программы */
    CHECK_RC(pml_open(l, A), 0, "open");
    CHECK_RC(pml_list(l, NULL, NULL), ST_LOCKED, "закрыт до пароля");
    CHECK_RC(pml_erase(l), ST_LOCKED, "стереть закрытый нельзя");
    CHECK_RC(pml_unlock(l, "не тот"), ST_WRONG_KEY, "неверный пароль");
    CHECK_RC(pml_unlock(l, "мастер"), 0, "unlock");
    CHECK(count(l) == 1, "одна запись");
    CHECK_RC(pml_get(l, id, g_login, sizeof g_login, g_pw, sizeof g_pw), 0, "get");
    CHECK(!strcmp(g_login, "user2") && !strcmp(g_pw, "новый"), "содержимое");
    pml_info(l, &info);
    CHECK(info.unlocked && info.count == 1 && info.used == l->len && info.capacity == PLAIN_MAX, "info");
    CHECK_RC(pml_rename(A, "Домашний"), 0, "rename");
    CHECK_RC(pml_label(A, label, sizeof label), 0, "label");
    CHECK(!strcmp(label, "Домашний"), "имя сменилось");
    pml_lock(l);
    CHECK_RC(pml_open(l, A), 0, "ключи после rename целы");
    CHECK_RC(pml_unlock(l, "мастер"), 0, "и подходят");

    /* в файлах нет открытых данных */
    uint8_t *raw; size_t n;
    CHECK_RC(read_file(A, ".pmbak", PM_MAX_BACKUP, &raw, &n), 0, "файл хранилища");
    int leak = 0;
    for (size_t i = 0; i + 5 <= n; i++) leak |= !memcmp(raw + i, "user2", 5);
    CHECK(!leak, "логина нет в файле");
    raw[n - 1] ^= 1;                                         /* порча диска */
    CHECK_RC(write_file(A, ".pmbak", raw, n), 0, "портим");
    CHECK_RC(pml_unlock(l, "мастер"), ST_FLASH, "порча — не «неверный пароль»");
    raw[n - 1] ^= 1;
    CHECK_RC(write_file(A, ".pmbak", raw, n), 0, "чиним");
    free(raw);
    CHECK_RC(pml_unlock(l, "мастер"), 0, "unlock");

    /* второй токен рядом: свои слова, пароль и записи */
    pm_local *m = local();
    CHECK_RC(pml_new(m, B, "Второй"), 0, "new B");
    CHECK_RC(pml_setup_begin(m, words, sizeof words), 0, "begin B");
    CHECK_RC(pml_setup_commit(m, "другой"), 0, "commit B");
    CHECK(count(m) == 0 && count(l) == 1, "токены независимы");
    CHECK_RC(pml_open(m, A), 0, "переключились на A");
    CHECK_RC(pml_unlock(m, "другой"), ST_WRONG_KEY, "пароль B не открывает A");
    CHECK_RC(pml_open(m, B), 0, "обратно на B");
    CHECK_RC(pml_unlock(m, "другой"), 0, "unlock B");
    CHECK_RC(pml_erase(m), 0, "erase B");
    CHECK(!file_exists(B, ".pmkey") && !file_exists(B, ".pmbak") && file_exists(A, ".pmkey"), "стёрт только B");
    pml_destroy(m);
    pml_destroy(l);
}

static void test_transfer(void)
{
    printf("== резервные копии: плата -> файл -> плата\n");
    clean();
    static pm_client c;
    char words[256], code[16];
    uint32_t id;
    size_t n;
    board(&c);
    CHECK_RC(pmc_setup_begin(&c, words, sizeof words), 0, "плата: begin");
    CHECK_RC(pmc_setup_commit(&c, "мастер"), 0, "плата: commit");
    CHECK_RC(pmc_add_otp(&c, "Кат", "С платы", "user", "секрет", TOTP, sizeof TOTP, &id), 0, "плата: add");
    memset(g_pw, 'p', 900); g_pw[900] = 0;
    for (int i = 0; i < 100; i++) CHECK_RC(pmc_add(&c, "", "Много", "u", g_pw, NULL), 0, "плата: ещё");
    CHECK_RC(pmc_backup(&c, g_blob, sizeof g_blob, &n), 0, "плата: backup");
    CHECK(n > 90000, "копия большая");

    pm_local *l = local();
    CHECK_RC(pml_new(l, A, "С платы"), 0, "new");
    CHECK_RC(pml_restore(l, "abandon abandon", "мастер", g_blob, n), PMC_E_SEED, "не фраза");
    CHECK_RC(pml_restore(l, words, "не тот", g_blob, n), ST_WRONG_KEY, "не тот пароль");
    CHECK_RC(pml_restore(l, words, "мастер", g_blob, n - 1), ST_BAD_ARGS, "обрезанная копия");
    CHECK(!pml_is_open(l) && !file_exists(A, ".pmkey") && !file_exists(A, ".pmbak"), "неудачный импорт ничего не создал");
    CHECK_RC(pml_restore(l, words, "мастер", g_blob, n), 0, "импорт копии платы");
    CHECK(count(l) == 101, "все записи");
    CHECK_RC(pml_otp(l, id, 59, code, sizeof code, NULL, NULL), 0, "otp");
    CHECK(!strcmp(code, "94287082"), "секрет 2FA перенесён");
    uint32_t nid;
    CHECK_RC(pml_add_otp(l, "", "Локальная", "x", "y", NULL, 0, &nid), 0, "add");
    CHECK(nid == 102, "id продолжаются");
    CHECK_RC(pml_backup(l, g_blob, 100, &n), PMC_E_BUF, "мал буфер");
    CHECK_RC(pml_backup(l, g_blob, sizeof g_blob, &n), 0, "backup");
    pml_close(l);
    CHECK_RC(pml_open(l, A), 0, "open");
    CHECK_RC(pml_unlock(l, "мастер"), 0, "после перезапуска");
    CHECK(count(l) == 102, "записи на месте");
    pml_destroy(l);

    board(&c);                                               /* и обратно, на чистую плату */
    CHECK_RC(pmc_restore(&c, words, "мастер", g_blob, n), 0, "плата приняла локальную копию");
    CHECK_RC(pmc_get(&c, nid, g_login, sizeof g_login, g_pw, sizeof g_pw), 0, "плата: get");
    CHECK(!strcmp(g_login, "x") && !strcmp(g_pw, "y"), "запись на плате");
    token_disconnect();
    pmc_wipe(&c);
}

/* Открытый текст с верными ключами, но собранный руками: не принимать и не падать. */
static int craft(const uint8_t *plain, size_t len, uint8_t **out, size_t *out_len)
{
    static const uint8_t k[32] = {7};
    static uint8_t blob[70000];
    uint32_t seq;
    blob_seal(blob, k, 1, plain, len);
    return blob_open(blob, B_HDR + len, k, out, out_len, &seq);
}

static void test_crafted(void)
{
    printf("== копии v1 и испорченное содержимое\n");
    /* v1: одна запись без поля OTP, next_id меньше её id */
    static const uint8_t v1[] = {1,0, 2,0,0,0, 5,0,0,0, 1,'c', 1,'n', 1,'l', 1,0,'p'};
    uint8_t *p = NULL;
    size_t n = 0;
    CHECK_RC(craft(v1, sizeof v1, &p, &n), 0, "v1 принят");
    CHECK(n == sizeof v1 + 1 && p[5] == V_FORMAT && p[n - 1] == 0 && v_next(p) == 6, "переведён в v2");
    wipe_free(p, n);
    for (size_t cut = 0; cut < sizeof v1; cut++)
        CHECK_RC(craft(v1, cut, &p, &n), ST_BAD_ARGS, "обрезанный текст");
    uint8_t v3[sizeof v1];
    memcpy(v3, v1, sizeof v1);
    v3[5] = 3;
    CHECK_RC(craft(v3, sizeof v3, &p, &n), PMC_E_VERSION, "формат из будущего");

    /* случайная порча v2: либо отказ, либо структура, которую команды читают без сбоев (ASan) */
    uint8_t buf[ENTRY_MAX * 2], good[ENTRY_MAX * 2];
    size_t at = V_HDR, el;
    for (uint32_t i = 1; i <= 2; i++) {
        CHECK_RC(build(good + at, &el, i, "cat", "name", "login", "password", TOTP, sizeof TOTP), 0, "build");
        at += el;
    }
    v_header(good, 2, 3);
    uint32_t r = 1;
    for (int i = 0; i < 20000; i++) {
        memcpy(buf, good, at);
        for (int k = 0; k < 3; k++) { r = r * 1103515245u + 12345u; buf[(r >> 8) % at] = (uint8_t)(r >> 24); }
        pm_local l;
        memset(&l, 0, sizeof l);
        if (craft(buf, at, &l.plain, &l.len) != 0) continue;
        CHECK(l.len <= at, "не больше исходного");
        g_n = 0;
        if (pml_list(&l, on_item, NULL) != 0) g_fail++;
        pml_get(&l, 1, g_login, sizeof g_login, g_pw, sizeof g_pw);
        wipe_free(l.plain, l.len);
    }
}

int main(void)
{
    test_basic();
    test_transfer();
    test_crafted();
    clean();
    printf("\npmlocal: %d ок, %d ошибок\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
