/* Overseer core — session engine (M2).
 *
 * Spec section 5: a session is a named set of mutations; every mutation
 * records its before-state and its internal undo command. Stop = undo in
 * reverse order via the module registry (no shell); verify = caller
 * re-reads kernel state against `before`. One active session at a time
 * (M2 constraint).
 */
#define _GNU_SOURCE

#include "overseer.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int ovr_session_start(overseer_ctx_t *ctx, const char *name)
{
  session_t *s = &ctx->session;
  if (s->active)
    return -1;
  if (name == 0 || name[0] == 0 || strlen(name) >= OVERSEER_NAME_MAX)
    return -1;
  memset(s, 0, sizeof(*s));
  memcpy(s->name, name, strlen(name) + 1);
  s->active = 1;
  return 0;
}

int ovr_session_add(overseer_ctx_t *ctx, mut_kind_t kind, const char *target,
                    const char *before, const char *undo_cmd)
{
  session_t *s = &ctx->session;
  if (!s->active || s->n >= OVERSEER_MAX_MUTATIONS)
    return -1;
  mutation_t *m = &s->muts[s->n++];
  m->kind = kind;
  snprintf(m->target, sizeof(m->target), "%s", target);
  snprintf(m->before, sizeof(m->before), "%s", before ? before : "");
  snprintf(m->undo, sizeof(m->undo), "%s", undo_cmd ? undo_cmd : "");
  m->undone = 0;
  m->undo_failed = 0;
  return 0;
}

int ovr_session_stop(overseer_ctx_t *ctx, char *report, size_t len)
{
  session_t *s = &ctx->session;
  if (!s->active)
    return -1;
  size_t off = 0;
  off += (size_t)snprintf(report + off, len - off, "{\"mutations\":[");
  int failures = 0;
  for (int i = s->n - 1; i >= 0; i--) {
    mutation_t *m = &s->muts[i];
    if (m->undone)
      continue;
    int rc = -1; /* not handled */
    for (int mi = 0; mi < ctx->nmodules; mi++) {
      const overseer_module_t *mod = ctx->modules[mi];
      if (!mod || !mod->undo)
        continue;
      int r = mod->undo(ctx, m->undo);
      if (r == -2)
        continue; /* not this module's command */
      rc = r;
      break;
    }
    m->undone = 1;
    m->undo_failed = (rc != 0);
    if (rc != 0)
      failures++;
    off += (size_t)snprintf(report + off, len - off,
                            "%s{\"target\":\"%s\",\"undo_rc\":%d}",
                            i == s->n - 1 ? "" : ",", m->target, rc);
  }
  off += (size_t)snprintf(report + off, len - off, "],\"failures\":%d}",
                          failures);
  s->active = 0;
  return failures ? -1 : 0;
}

int ovr_session_status(overseer_ctx_t *ctx, char *out, size_t len)
{
  session_t *s = &ctx->session;
  if (!s->active) {
    snprintf(out, len, "{\"active\":false}");
    return 0;
  }
  size_t off = (size_t)snprintf(out, len,
                                "{\"active\":true,\"name\":\"%s\",\"n\":%d,"
                                "\"muts\":[",
                                s->name, s->n);
  for (int i = 0; i < s->n; i++)
    off += (size_t)snprintf(
        out + off, len - off,
        "%s{\"target\":\"%s\",\"before\":\"%s\",\"undone\":%d}",
        i ? "," : "", s->muts[i].target, s->muts[i].before,
        s->muts[i].undone);
  snprintf(out + off, len - off, "]}");
  return 0;
}

/* ---- minimal JSON arg extraction ---- */

/* Find "key" : "value" (string) in a flat JSON object. 0 on success. */
int ovr_arg_str(const char *json, const char *key, char *out, size_t len)
{
  char pat[128];
  snprintf(pat, sizeof(pat), "\"%s\"", key);
  const char *p = strstr(json, pat);
  if (!p)
    return -1;
  p += strlen(pat);
  while (*p == ' ' || *p == '\t')
    p++;
  if (*p != ':')
    return -1;
  p++;
  while (*p == ' ' || *p == '\t')
    p++;
  if (*p != '"')
    return -1;
  p++;
  size_t i = 0;
  while (*p && *p != '"' && *p != '\\' && i + 1 < len)
    out[i++] = *p++;
  out[i] = 0;
  return 0;
}

/* Find "key" : number in a flat JSON object. 0 on success. */
int ovr_arg_i(const char *json, const char *key, long *out)
{
  char pat[128];
  snprintf(pat, sizeof(pat), "\"%s\"", key);
  const char *p = strstr(json, pat);
  if (!p)
    return -1;
  p += strlen(pat);
  while (*p == ' ' || *p == '\t')
    p++;
  if (*p != ':')
    return -1;
  p++;
  while (*p == ' ' || *p == '\t')
    p++;
  char *end = 0;
  long v = strtol(p, &end, 10);
  if (end == p)
    return -1;
  *out = v;
  return 0;
}
