/* Overseer core — module API (M0 skeleton). */
#ifndef OVERSEER_H
#define OVERSEER_H

#include <stddef.h>

#define OVERSEER_VERSION "0.0.1-m0"
#define OVERSEER_MAX_MODULES 8
#define OVERSEER_LINE_MAX 4096

/* M1+: carries engine state (sessions, before-snapshots, locks). */
typedef struct overseer_ctx overseer_ctx_t;

typedef struct {
  const char *name; /* "core", "net", "wifi", "bt", "cell", "sys" */
  int (*init)(overseer_ctx_t *ctx);
  int (*shutdown)(overseer_ctx_t *ctx);
  /* cmd = "<domain>.<sub>" without the domain prefix; args_json = raw line. */
  int (*dispatch)(overseer_ctx_t *ctx, const char *cmd,
                  const char *args_json, char *out, size_t out_len);
} overseer_module_t;

#endif /* OVERSEER_H */
