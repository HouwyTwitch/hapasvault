/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Общее для pmclient.c и pmlocal.c: случайность ОС, файлы (пути UTF-8), хэш пароля. */
#ifndef PM_UTIL_H
#define PM_UTIL_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

void  pm_os_rng(void *buf, size_t len);
FILE *pm_open_utf8(const char *path, const char *mode);
/* Через временный файл и переименование; на POSIX сразу 0600. 0 или PMC_E_FILE. */
int   pm_write_atomic(const char *path, const uint8_t *data, size_t len);
/* Argon2id с солью из K_pc. 0 или PMC_E_MEMORY. */
int   pm_password_hash(const uint8_t k_pc[32], const char *password, uint32_t kib, uint32_t passes,
                       uint8_t pw_hash[32]);

#endif
