/* See LICENSE for licensing information */

/**
 * \file darknames.h
 * \brief Header for darknames.c
 **/

#ifndef TOR_DARKNAMES_H
#define TOR_DARKNAMES_H

#include "lib/cc/torint.h"
#include "lib/testsupport/testsupport.h"

#include <stdbool.h>
#include <stddef.h>
#include <time.h>

/** The shortest and the longest that a name can be. A service address is
 * longer than the longest name, so the two are never mistaken. */
#define DARKNAME_MIN_LEN 3
#define DARKNAME_MAX_LEN 32

/** The root key of the registry that this build trusts, in base64. Names
 * resolve against it where DarkNamesRootKey is not set; the option still
 * overrides it, which is how test networks keep working. */
#define DARKNAMES_BUILTIN_ROOT_KEY \
  "tLxKkReE2NoOb4S7PU0pbERDz6uQzFzdWD9pxA4weSc"

/** What became of looking a name up. */
typedef enum darkname_result_t {
  /** The name is registered, and here is the address it points to. */
  DARKNAME_FOUND,
  /** There is a snapshot to trust, and it does not list this name. */
  DARKNAME_NOT_FOUND,
  /** There is no snapshot to trust right now: none was fetched, or the one
   * that was is out of date. Whether the name exists is not known. */
  DARKNAME_UNAVAILABLE,
} darkname_result_t;

bool darknames_name_is_valid(const char *name);
bool darknames_root_key_is_valid(const char *base64);
darkname_result_t darknames_lookup(const char *name, char *address_out);

const char *darknames_get_pin(const char *name);
void darknames_note_connected(const char *name, const char *address);
bool darknames_forget_pin(const char *name);
int darknames_forget_all(void);

/** What names are resolved from right now. */
typedef enum darknames_state_t {
  /** There is no snapshot that we trust. */
  DARKNAMES_STATE_NONE,
  /** A snapshot is in force. */
  DARKNAMES_STATE_VALID,
  /** We hold a snapshot, but it is out of date: names do not resolve. */
  DARKNAMES_STATE_EXPIRED,
} darknames_state_t;

/** Why the snapshot file was not taken the last time we looked at it. */
typedef enum darknames_reason_t {
  /** It was taken: there was nothing wrong with it. */
  DARKNAMES_REASON_NONE,
  /** There is no root key to check it against. */
  DARKNAMES_REASON_NO_ROOT_KEY,
  /** It is not there, or cannot be read. */
  DARKNAMES_REASON_NO_FILE,
  /** It is not made the way the format says. */
  DARKNAMES_REASON_MALFORMED,
  /** Its signing key is not certified by the root key. */
  DARKNAMES_REASON_BAD_CERTIFICATE,
  /** It is not signed by the signing key. */
  DARKNAMES_REASON_BAD_SIGNATURE,
  /** It says that it was never valid. */
  DARKNAMES_REASON_NEVER_VALID,
  /** It is no longer valid. */
  DARKNAMES_REASON_EXPIRED,
  /** The certificate of its signing key has expired. */
  DARKNAMES_REASON_CERTIFICATE_EXPIRED,
  /** It is older than one that was accepted before. */
  DARKNAMES_REASON_ROLLBACK,
} darknames_reason_t;

/** The snapshot as this daemon sees it, for the control port. It holds no
 * name: only what is true of the snapshot as a whole. */
typedef struct darknames_status_t {
  /** What names are resolved from, if anything. */
  darknames_state_t state;
  /** Why the file was not taken, or DARKNAMES_REASON_NONE if it was. */
  darknames_reason_t reason;
  /** valid-until of the snapshot in force, or 0 if there is none. */
  uint64_t valid_until;
  /** Head of the log that the snapshot in force came from, or 0. */
  uint64_t head_index;
  /** How many names the snapshot in force holds, or 0. */
  int names;
  /** When the snapshot file was last examined; 0 if it never was. */
  time_t checked_at;
} darknames_status_t;

void darknames_get_status(darknames_status_t *out);
char *darknames_status_format(const darknames_status_t *status);

void darknames_free_all(void);

#ifdef DARKNAMES_PRIVATE

struct ed25519_public_key_t;

/** What we remember of the last snapshot that we accepted, so as not to
 * take an older one after it. */
typedef struct darknames_freshness_t {
  uint64_t head_index;
  uint64_t created;
} darknames_freshness_t;

typedef struct darknames_snapshot_t darknames_snapshot_t;

STATIC darknames_snapshot_t *darknames_snapshot_parse(
                                const char *text, size_t len,
                                const struct ed25519_public_key_t *root_key,
                                time_t now,
                                const darknames_freshness_t *accepted,
                                darknames_reason_t *problem_out);
STATIC darkname_result_t darknames_snapshot_lookup(
                                const darknames_snapshot_t *snapshot,
                                const char *name, time_t now,
                                char *address_out);
STATIC int darknames_snapshot_n_names(const darknames_snapshot_t *snapshot);
STATIC void darknames_snapshot_free_(darknames_snapshot_t *snapshot);
#define darknames_snapshot_free(snapshot) \
  FREE_AND_NULL(darknames_snapshot_t, darknames_snapshot_free_, (snapshot))

#endif /* defined(DARKNAMES_PRIVATE) */

#endif /* !defined(TOR_DARKNAMES_H) */
