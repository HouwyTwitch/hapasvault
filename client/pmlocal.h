/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Локальный токен: хранилище в файлах на ПК. Не симулятор — нет ни прошивки, ни
 * протокола, ни «flash»: движок сам читает и пишет зашифрованный файл.
 *
 * Токен — два файла:
 *   base.pmbak  хранилище, ровно в формате резервной копии платы (store.c), поэтому копии
 *               переносятся в обе стороны: плата -> файл и файл -> плата;
 *   base.pmkey  имя (открыто) и обе половины ключа K_token, K_pc (Windows: под DPAPI).
 * Ключ хранилища K_vault = KDF(K_token, K_pc || Argon2id(мастер-пароль)) — как у платы (kdf.h),
 * живёт в памяти процесса, пока хранилище открыто.
 *
 * Коды возврата — как у pmc_* (pmclient.h).
 */
#ifndef PM_LOCAL_H
#define PM_LOCAL_H

#include "pmclient.h"

#define PML_LABEL 64          /* имя токена: до 63 байт UTF-8 и ноль */

typedef struct pm_local pm_local;

pm_local *pml_create(void);
void pml_destroy(pm_local *l);
void pml_set_argon(pm_local *l, uint32_t kib, uint32_t passes);

int  pml_open(pm_local *l, const char *base);
int  pml_new(pm_local *l, const char *base, const char *label);
void pml_close(pm_local *l);
int  pml_is_open(const pm_local *l);     /* токен выбран (не обязательно расшифрован) */
int  pml_label(const char *base, char *label, size_t cap);
int  pml_rename(const char *base, const char *label);
int  pml_erase(pm_local *l);             /* удалить файлы открытого токена */

int  pml_setup_begin(pm_local *l, char *words, size_t cap);
int  pml_setup_commit(pm_local *l, const char *password);
/* backup_len = 0 — пустое хранилище. Файлы появляются только после успешной проверки. */
int  pml_restore(pm_local *l, const char *words, const char *password, const uint8_t *backup, size_t backup_len);
int  pml_unlock(pm_local *l, const char *password);
int  pml_lock(pm_local *l);
void pml_info(const pm_local *l, pmc_info_t *info);

int  pml_list(pm_local *l, pmc_list_cb cb, void *ctx);
int  pml_get(pm_local *l, uint32_t id, char *login, size_t login_cap, char *password, size_t pw_cap);
int  pml_add_otp(pm_local *l, const char *category, const char *name, const char *login, const char *password,
                 const uint8_t *otp, size_t otp_len, uint32_t *id_out);
int  pml_update(pm_local *l, uint32_t id, const char *category, const char *name, const char *login,
                const char *password, int otp_mode, const uint8_t *otp, size_t otp_len);
int  pml_delete(pm_local *l, uint32_t id);
int  pml_otp(pm_local *l, uint32_t id, uint64_t unix_time, char *code, size_t cap, uint8_t *type, uint8_t *period);
int  pml_steam_conf(pm_local *l, uint32_t id, uint64_t unix_time, const char *tag, uint8_t key[20]);
int  pml_steam_info(pm_local *l, uint32_t id, uint64_t *steamid, char *revocation, size_t cap);
int  pml_log(pm_local *l, pmc_log_cb cb, void *ctx);
int  pml_backup(pm_local *l, uint8_t *out, size_t cap, size_t *len);

#endif
