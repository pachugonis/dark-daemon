/* See LICENSE for licensing information */

/**
 * \file darknames.c
 * \brief Resolve registered names from the registry's signed snapshot.
 *
 * A helper program fetches the snapshot of the name registry and leaves it
 * in our data directory. We do not trust the helper: everything that lets a
 * name resolve is checked here again, starting from the registry's root key.
 *
 * The format is in docs/registry-spec.md of the Dark repository, section 7.
 * Its other implementation is in Python, and both are tested against the
 * same vectors.
 *
 * A name is pinned to the address that it led to when a connection by that
 * name was first made. The registry can say later that the name leads
 * elsewhere; we do not follow it there until the user says so.
 *
 * Nothing in this file may log a name. The addresses and counts that it does
 * log say nothing about what the user asked for.
 **/

#define DARKNAMES_PRIVATE

#include "core/or/or.h"
#include "feature/darknames/darknames.h"

#include "app/config/config.h"
#include "feature/hs/hs_common.h"
#include "lib/container/map.h"
#include "lib/container/smartlist.h"
#include "lib/crypt_ops/crypto_ed25519.h"
#include "lib/crypt_ops/crypto_format.h"
#include "lib/fs/dir.h"
#include "lib/fs/files.h"
#include "lib/log/ratelim.h"
#include "lib/wallclock/approx_time.h"

#ifdef HAVE_SYS_STAT_H
#include <sys/stat.h>
#endif

/** How often, in seconds, we look whether the snapshot file has changed. */
#define DARKNAMES_CHECK_INTERVAL 60

#define SNAPSHOT_VERSION_LINE "dark-names-snapshot 1"
#define SIGNING_KEY_DOMAIN "dark names signing key v1"
#define SNAPSHOT_DOMAIN "dark names snapshot v1"

/** A decimal integer of the format has at most this many digits, which keeps
 * it below 2^63. */
#define MAX_UINT_DIGITS 18

/** The most fields of a line that we look at. A name line may have more,
 * which belong to a later revision of the format. */
#define MAX_FIELDS 5

/** No name line is shorter than this: the shortest name, an address, a
 * one-digit time, a key, a one-digit number, four spaces and a newline. */
#define MIN_NAME_LINE_LEN \
  (DARKNAME_MIN_LEN + HS_SERVICE_ADDR_LEN_BASE32 + ED25519_BASE64_LEN + 7)

/** What a snapshot says about one name. */
typedef struct darkname_entry_t {
  char address[HS_SERVICE_ADDR_LEN_BASE32 + 1];
  uint64_t expires;
} darkname_entry_t;

/** A snapshot that has been verified. */
struct darknames_snapshot_t {
  uint64_t head_index;
  uint64_t created;
  uint64_t valid_until;
  uint64_t certificate_expires;
  /** Map from name to darkname_entry_t. */
  strmap_t *names;
};

/** A field of a line: it is not NUL-terminated. */
typedef struct field_t {
  const char *s;
  size_t len;
} field_t;

/** Return true iff <b>name</b> may be registered: see section 2 of the
 * specification. */
bool
darknames_name_is_valid(const char *name)
{
  const size_t len = strlen(name);
  if (len < DARKNAME_MIN_LEN || len > DARKNAME_MAX_LEN)
    return false;
  if (name[0] == '-' || name[len - 1] == '-')
    return false;
  /* "--" in the third and fourth places would make an ACE prefix, such as
   * "xn--": there are no punycode names. */
  if (name[2] == '-' && len > 3 && name[3] == '-')
    return false;
  return strspn(name, "abcdefghijklmnopqrstuvwxyz0123456789-") == len;
}

/** Set <b>key_out</b> to the key that <b>base64</b> spells, and return true.
 * Return false if it does not spell a key, or does not spell it in the one
 * way that the format allows. */
static bool
parse_public_key(const char *base64, ed25519_public_key_t *key_out)
{
  char canonical[ED25519_BASE64_LEN + 1];
  if (strlen(base64) != ED25519_BASE64_LEN ||
      ed25519_public_from_base64(key_out, base64) < 0)
    return false;
  ed25519_public_to_base64(canonical, key_out);
  return !strcmp(canonical, base64);
}

/** As parse_public_key(), for a signature. */
static bool
parse_signature(const char *base64, ed25519_signature_t *sig_out)
{
  char canonical[ED25519_SIG_BASE64_LEN + 1];
  if (ed25519_signature_from_base64(sig_out, base64) < 0)
    return false;
  ed25519_signature_to_base64(canonical, sig_out);
  return !strcmp(canonical, base64);
}

/** Return true iff <b>base64</b> can be a value of DarkNamesRootKey. */
bool
darknames_root_key_is_valid(const char *base64)
{
  ed25519_public_key_t key;
  return parse_public_key(base64, &key);
}

/** Copy the field <b>f</b> into <b>buf</b> as a string, and return true; or
 * return false if it does not fit, or is not as long as <b>len</b>. */
static bool
field_to_str(const field_t *f, size_t len, char *buf, size_t buflen)
{
  if (f->len != len || len + 1 > buflen)
    return false;
  memcpy(buf, f->s, len);
  buf[len] = '\0';
  return true;
}

static bool
field_is(const field_t *f, const char *keyword)
{
  return f->len == strlen(keyword) && fast_memeq(f->s, keyword, f->len);
}

/** Set <b>out</b> to the integer that <b>f</b> spells, and return true.
 * There is one way to spell an integer: in decimal digits and nothing else,
 * with no zero before another digit. */
static bool
field_to_uint(const field_t *f, uint64_t *out)
{
  uint64_t value = 0;
  if (f->len == 0 || f->len > MAX_UINT_DIGITS)
    return false;
  if (f->s[0] == '0' && f->len > 1)
    return false;
  for (size_t i = 0; i < f->len; ++i) {
    if (f->s[i] < '0' || f->s[i] > '9')
      return false;
    value = value * 10 + (uint64_t)(f->s[i] - '0');
  }
  *out = value;
  return true;
}

static bool
field_to_public_key(const field_t *f, ed25519_public_key_t *key_out)
{
  char buf[ED25519_BASE64_LEN + 1];
  return field_to_str(f, ED25519_BASE64_LEN, buf, sizeof(buf)) &&
    parse_public_key(buf, key_out);
}

static bool
field_to_signature(const field_t *f, ed25519_signature_t *sig_out)
{
  char buf[ED25519_SIG_BASE64_LEN + 1];
  return field_to_str(f, ED25519_SIG_BASE64_LEN, buf, sizeof(buf)) &&
    parse_signature(buf, sig_out);
}

/** Return true iff <b>f</b> is <b>len</b> characters, all of them from
 * <b>alphabet</b>. */
static bool
field_is_spelled_in(const field_t *f, size_t len, const char *alphabet)
{
  if (f->len != len)
    return false;
  for (size_t i = 0; i < len; ++i) {
    if (!strchr(alphabet, f->s[i]))
      return false;
  }
  return true;
}

/** Take the next line of the text that runs from *<b>cp</b> to <b>end</b>,
 * leave *<b>cp</b> after it, and split it into fields, which one space
 * separates. Set *<b>n_fields</b> to how many fields the line has; no more
 * than MAX_FIELDS of them are stored in <b>fields</b>.
 *
 * Return false if there is no whole line left, or if the line has an empty
 * field: that is, a space at either end of it, or two in a row. */
static bool
next_line(const char **cp, const char *end, field_t *fields, int *n_fields)
{
  const char *eol = memchr(*cp, '\n', end - *cp);
  const char *s = *cp;
  int n = 0;
  if (!eol)
    return false;
  *cp = eol + 1;
  while (1) {
    const char *space = memchr(s, ' ', eol - s);
    const char *field_end = space ? space : eol;
    if (field_end == s)
      return false;
    if (n < MAX_FIELDS) {
      fields[n].s = s;
      fields[n].len = field_end - s;
    }
    ++n;
    if (!space)
      break;
    s = space + 1;
  }
  *n_fields = n;
  return true;
}

/** Take the next line, which has to be the keyword <b>keyword</b> and then
 * exactly <b>n_values</b> more fields. Return false if it is not. */
static bool
next_keyword_line(const char **cp, const char *end, const char *keyword,
                  int n_values, field_t *fields)
{
  int n;
  return next_line(cp, end, fields, &n) && n == n_values + 1 &&
    field_is(&fields[0], keyword);
}

/** Free a snapshot. */
STATIC void
darknames_snapshot_free_(darknames_snapshot_t *snapshot)
{
  if (!snapshot)
    return;
  strmap_free(snapshot->names, tor_free_);
  tor_free(snapshot);
}

/** Parse the names of a snapshot whose signatures have been checked. The
 * lines to parse run from <b>cp</b> to <b>end</b>, and are all that is left
 * of the snapshot after its first two lines and before its last.
 *
 * Return false, and set *<b>problem_out</b> to why, if they are not what the
 * format says they are. */
static bool
parse_authenticated_body(darknames_snapshot_t *snapshot, const char *cp,
                         const char *end, darknames_reason_t *problem_out)
{
  field_t f[MAX_FIELDS];
  uint64_t n_names;
  char previous[DARKNAME_MAX_LEN + 1] = "";

  *problem_out = DARKNAMES_REASON_MALFORMED;
  if (!next_keyword_line(&cp, end, "head", 2, f) ||
      !field_to_uint(&f[1], &snapshot->head_index) ||
      !field_is_spelled_in(&f[2], HEX_DIGEST256_LEN, "0123456789abcdef"))
    return false;
  if (!next_keyword_line(&cp, end, "created", 1, f) ||
      !field_to_uint(&f[1], &snapshot->created))
    return false;
  if (!next_keyword_line(&cp, end, "valid-until", 1, f) ||
      !field_to_uint(&f[1], &snapshot->valid_until))
    return false;
  if (!next_keyword_line(&cp, end, "names", 1, f) ||
      !field_to_uint(&f[1], &n_names))
    return false;

  /* The names are found by their count, and not by how their lines begin:
   * a name may be spelled like a keyword of this format. Check the count
   * against what is left before believing it. */
  if (n_names > (uint64_t)(end - cp) / MIN_NAME_LINE_LEN)
    return false;

  for (uint64_t i = 0; i < n_names; ++i) {
    char name[DARKNAME_MAX_LEN + 1];
    darkname_entry_t *entry;
    ed25519_public_key_t owner;
    uint64_t expires, seq;
    int n;

    /* Fields after the fifth belong to a later revision of the format. */
    if (!next_line(&cp, end, f, &n) || n < 5)
      return false;
    if (f[0].len > DARKNAME_MAX_LEN ||
        !field_to_str(&f[0], f[0].len, name, sizeof(name)) ||
        !darknames_name_is_valid(name))
      return false;
    /* Sorted, and so never repeated. */
    if (strcmp(previous, name) >= 0)
      return false;
    strlcpy(previous, name, sizeof(previous));

    /* Only the shape of the address is checked. Were a single bad address to
     * make the snapshot unusable, registering one would take every name away
     * from everyone; a bad address fails for its own name, when it is used. */
    if (!field_is_spelled_in(&f[1], HS_SERVICE_ADDR_LEN_BASE32,
                             "abcdefghijklmnopqrstuvwxyz234567") ||
        !field_to_uint(&f[2], &expires) ||
        !field_to_public_key(&f[3], &owner) ||
        !field_to_uint(&f[4], &seq) || seq < 1)
      return false;

    entry = tor_malloc_zero(sizeof(*entry));
    memcpy(entry->address, f[1].s, HS_SERVICE_ADDR_LEN_BASE32);
    entry->expires = expires;
    strmap_set(snapshot->names, name, entry);
  }

  /* The names must be all that was left. */
  return cp == end;
}

/** Parse and verify the snapshot in the <b>len</b> bytes at <b>text</b>.
 *
 * Its signing key has to be certified by <b>root_key</b>, and it has to be
 * in force at the time <b>now</b>. If <b>accepted</b> is not NULL, it is the
 * freshness of the last snapshot that we accepted, and this one must not be
 * older.
 *
 * Return a new snapshot, or NULL if this one must not be used; then
 * *<b>problem_out</b> is set to the reason.
 */
STATIC darknames_snapshot_t *
darknames_snapshot_parse(const char *text, size_t len,
                         const ed25519_public_key_t *root_key,
                         time_t now,
                         const darknames_freshness_t *accepted,
                         darknames_reason_t *problem_out)
{
  const char *cp = text, *end = text + len;
  const char *certified, *last_line;
  darknames_snapshot_t *snapshot = NULL;
  ed25519_public_key_t signing_key;
  ed25519_signature_t signature;
  uint64_t certificate_expires;
  field_t f[MAX_FIELDS];
  int n;

  /* Until the signatures have been checked, we look at as little of the text
   * as it takes to check them: three lines. */
  *problem_out = DARKNAMES_REASON_MALFORMED;
  if (len < 2 || text[len - 1] != '\n' || memchr(text, '\0', len))
    return NULL;
  if (!next_line(&cp, end, f, &n) || n != 2 ||
      (size_t)(cp - text) != strlen(SNAPSHOT_VERSION_LINE) + 1 ||
      fast_memneq(text, SNAPSHOT_VERSION_LINE, strlen(SNAPSHOT_VERSION_LINE)))
    return NULL;

  /* The certificate: the root key's signature on the signing key and on
   * when the certificate expires, as those two fields are spelled. */
  if (!next_keyword_line(&cp, end, "signing-key", 3, f) ||
      !field_to_public_key(&f[1], &signing_key) ||
      !field_to_uint(&f[2], &certificate_expires) ||
      !field_to_signature(&f[3], &signature))
    return NULL;
  certified = f[1].s;
  if (ed25519_checksig_prefixed(&signature, (const uint8_t *)certified,
                                (size_t)(f[2].s + f[2].len - certified),
                                SIGNING_KEY_DOMAIN, root_key) < 0) {
    *problem_out = DARKNAMES_REASON_BAD_CERTIFICATE;
    return NULL;
  }

  /* The last line is the signing key's signature on all the lines before
   * it. */
  last_line = end - 1;
  while (last_line > cp && last_line[-1] != '\n')
    --last_line;
  if (last_line < cp)
    return NULL;
  {
    const char *lp = last_line;
    if (!next_keyword_line(&lp, end, "signature", 1, f) || lp != end ||
        !field_to_signature(&f[1], &signature))
      return NULL;
  }
  if (ed25519_checksig_prefixed(&signature, (const uint8_t *)text,
                                (size_t)(last_line - text),
                                SNAPSHOT_DOMAIN, &signing_key) < 0) {
    *problem_out = DARKNAMES_REASON_BAD_SIGNATURE;
    return NULL;
  }

  /* From here on the text is the registry's own. */
  snapshot = tor_malloc_zero(sizeof(*snapshot));
  snapshot->names = strmap_new();
  snapshot->certificate_expires = certificate_expires;
  if (!parse_authenticated_body(snapshot, cp, last_line, problem_out))
    goto err;

  if (snapshot->created > snapshot->valid_until) {
    *problem_out = DARKNAMES_REASON_NEVER_VALID;
    goto err;
  }
  if (now < 0 || (uint64_t)now > snapshot->valid_until) {
    *problem_out = DARKNAMES_REASON_EXPIRED;
    goto err;
  }
  if ((uint64_t)now > snapshot->certificate_expires) {
    *problem_out = DARKNAMES_REASON_CERTIFICATE_EXPIRED;
    goto err;
  }
  if (accepted && (snapshot->head_index < accepted->head_index ||
                   snapshot->created < accepted->created)) {
    *problem_out = DARKNAMES_REASON_ROLLBACK;
    goto err;
  }

  *problem_out = DARKNAMES_REASON_NONE;
  return snapshot;

 err:
  darknames_snapshot_free(snapshot);
  return NULL;
}

/** Look <b>name</b> up in <b>snapshot</b> at the time <b>now</b>. If it is
 * found, write the address it points to, which is HS_SERVICE_ADDR_LEN_BASE32
 * characters and a NUL, to <b>address_out</b>. */
STATIC darkname_result_t
darknames_snapshot_lookup(const darknames_snapshot_t *snapshot,
                          const char *name, time_t now, char *address_out)
{
  const darkname_entry_t *entry;

  /* A snapshot goes out of date while we hold it. */
  if (now < 0 || (uint64_t)now > snapshot->valid_until ||
      (uint64_t)now > snapshot->certificate_expires)
    return DARKNAME_UNAVAILABLE;

  entry = strmap_get(snapshot->names, name);
  /* So does a name, and that may be sooner. */
  if (!entry || entry->expires <= (uint64_t)now)
    return DARKNAME_NOT_FOUND;

  strlcpy(address_out, entry->address, HS_SERVICE_ADDR_LEN_BASE32 + 1);
  return DARKNAME_FOUND;
}

STATIC int
darknames_snapshot_n_names(const darknames_snapshot_t *snapshot)
{
  return strmap_size(snapshot->names);
}

/** How each reason is named in the control port, and said in a log. */
static const struct {
  darknames_reason_t reason;
  const char *token;
  const char *description;
} darknames_reasons[] = {
  { DARKNAMES_REASON_NONE, "none", "it was accepted" },
  { DARKNAMES_REASON_NO_ROOT_KEY, "no_root_key",
    "there is no root key to check it against" },
  { DARKNAMES_REASON_NO_FILE, "no_file", "it could not be read" },
  { DARKNAMES_REASON_MALFORMED, "malformed", "it is malformed" },
  { DARKNAMES_REASON_BAD_CERTIFICATE, "bad_certificate",
    "its signing key is not certified by the root key" },
  { DARKNAMES_REASON_BAD_SIGNATURE, "bad_signature",
    "it is not signed by the signing key" },
  { DARKNAMES_REASON_NEVER_VALID, "never_valid", "it was never valid" },
  { DARKNAMES_REASON_EXPIRED, "expired", "it is no longer valid" },
  { DARKNAMES_REASON_CERTIFICATE_EXPIRED, "certificate_expired",
    "the certificate of its signing key has expired" },
  { DARKNAMES_REASON_ROLLBACK, "rollback",
    "it is older than one that was accepted before" },
};

/** The token that a reason is known by in the control port. */
static const char *
reason_token(darknames_reason_t reason)
{
  for (unsigned i = 0; i < ARRAY_LENGTH(darknames_reasons); ++i) {
    if (darknames_reasons[i].reason == reason)
      return darknames_reasons[i].token;
  }
  return "unknown";
}

/** How to say in a log why the snapshot file was not taken. */
static const char *
reason_description(darknames_reason_t reason)
{
  for (unsigned i = 0; i < ARRAY_LENGTH(darknames_reasons); ++i) {
    if (darknames_reasons[i].reason == reason)
      return darknames_reasons[i].description;
  }
  return "it is not what the registry signed";
}

/** The token that a state is known by in the control port. */
static const char *
state_token(darknames_state_t state)
{
  switch (state) {
    case DARKNAMES_STATE_NONE:
      return "none";
    case DARKNAMES_STATE_VALID:
      return "valid";
    case DARKNAMES_STATE_EXPIRED:
      return "expired";
  }
  return "none";
}

/** The snapshot that names are resolved from, or NULL if there is none. */
static darknames_snapshot_t *current_snapshot = NULL;
/** The root key that current_snapshot was verified with, in base64. */
static char *current_root_key = NULL;
/** When we last looked at the snapshot file. */
static time_t last_checked = 0;
/** When we last examined the snapshot file, and what came of it. A file
 * that has not changed is not examined again, and both stay as they were. */
static time_t last_examined_at = 0;
static darknames_reason_t last_reason = DARKNAMES_REASON_NONE;
/** How the snapshot file ended when we last examined it, whether or not what
 * it held was any good. A snapshot ends with its signature, so two that
 * differ anywhere end differently: this is how we tell that the file has
 * changed. Its size and time would not do, since both can stay the same. */
static char examined_tail[ED25519_SIG_BASE64_LEN + 16] = "";

/** Return the base64 of the root key that is in force, or NULL. */
static const char *
get_root_key_base64(const or_options_t *options)
{
  return options->DarkNamesRootKey ? options->DarkNamesRootKey
                                   : DARKNAMES_BUILTIN_ROOT_KEY;
}

/** Set <b>freshness_out</b> to what we wrote down of the last snapshot that
 * we accepted, and return true; or return false if we wrote nothing down. */
static bool
read_accepted(darknames_freshness_t *freshness_out)
{
  char *fname = get_datadir_fname2("dark_names", "accepted");
  char *text = read_file_to_str(fname, RFTS_BIN | RFTS_IGNORE_MISSING, NULL);
  bool ok = false;
  if (text) {
    const char *cp = text, *end = text + strlen(text);
    field_t f[MAX_FIELDS];
    int n;
    ok = next_line(&cp, end, f, &n) && n == 2 && cp == end &&
      field_to_uint(&f[0], &freshness_out->head_index) &&
      field_to_uint(&f[1], &freshness_out->created);
    if (!ok)
      log_warn(LD_GENERAL, "Ignoring %s: it is malformed.", escaped(fname));
  }
  tor_free(text);
  tor_free(fname);
  return ok;
}

static void
write_accepted(const darknames_snapshot_t *snapshot)
{
  char *fname = get_datadir_fname2("dark_names", "accepted");
  char buf[64];
  tor_snprintf(buf, sizeof(buf), "%"PRIu64" %"PRIu64"\n",
               snapshot->head_index, snapshot->created);
  if (write_str_to_file(fname, buf, 1) < 0)
    log_warn(LD_GENERAL, "Could not write %s.", escaped(fname));
  tor_free(fname);
}

/** Read the snapshot file if it has changed since we last read it, and make
 * it the one that names are resolved from if it is good. A file that is not
 * good changes nothing: the snapshot we have stays for as long as it is
 * valid. */
static void
maybe_reload(time_t now)
{
  static ratelim_t problem_limit = RATELIM_INIT(3600);
  const or_options_t *options = get_options();
  const char *root_key_base64 = get_root_key_base64(options);
  const int interval = options->TestingTorNetwork ? 0
                                                  : DARKNAMES_CHECK_INTERVAL;
  ed25519_public_key_t root_key;
  darknames_freshness_t accepted;
  darknames_snapshot_t *snapshot;
  struct stat st;
  char *fname, *text;
  bool key_changed;

  if (last_checked && now >= last_checked && now - last_checked < interval)
    return;
  last_checked = now;

  key_changed = !current_root_key != !root_key_base64 ||
    (root_key_base64 && strcmp(current_root_key, root_key_base64));
  if (key_changed) {
    /* What we hold was vouched for by a key that is no longer the one we
     * trust. */
    darknames_snapshot_free(current_snapshot);
    tor_free(current_root_key);
    if (root_key_base64)
      current_root_key = tor_strdup(root_key_base64);
    examined_tail[0] = '\0';
  }
  if (!root_key_base64 || !parse_public_key(root_key_base64, &root_key)) {
    last_reason = DARKNAMES_REASON_NO_ROOT_KEY;
    last_examined_at = now;
    return;
  }

  fname = get_datadir_fname2("dark_names", "snapshot");
  text = read_file_to_str(fname, RFTS_BIN | RFTS_IGNORE_MISSING, &st);
  if (!text) {
    last_reason = DARKNAMES_REASON_NO_FILE;
    last_examined_at = now;
    goto done;
  }
  {
    const size_t len = (size_t)st.st_size;
    const size_t tail_len = MIN(len, sizeof(examined_tail) - 1);
    const char *tail = text + len - tail_len;
    if (strlen(examined_tail) == tail_len &&
        fast_memeq(examined_tail, tail, tail_len))
      goto done;
    /* A NUL in here makes the two never compare equal, which only means
     * that such a file is examined again each time. */
    memcpy(examined_tail, tail, tail_len);
    examined_tail[tail_len] = '\0';
  }
  last_examined_at = now;

  snapshot = darknames_snapshot_parse(text, (size_t)st.st_size, &root_key, now,
                                      read_accepted(&accepted) ? &accepted
                                                               : NULL,
                                      &last_reason);
  if (!snapshot) {
    log_fn_ratelim(&problem_limit, LOG_WARN, LD_GENERAL,
                   "Not using the names snapshot in %s: %s.",
                   escaped(fname), reason_description(last_reason));
    goto done;
  }
  darknames_snapshot_free(current_snapshot);
  current_snapshot = snapshot;
  last_reason = DARKNAMES_REASON_NONE;
  write_accepted(snapshot);
  log_notice(LD_GENERAL, "Loaded a names snapshot with %d names.",
             darknames_snapshot_n_names(snapshot));

 done:
  tor_free(text);
  tor_free(fname);
}

/** Look <b>name</b> up in the registry's snapshot. If it is registered,
 * write the service address that it points to, which is
 * HS_SERVICE_ADDR_LEN_BASE32 characters and a NUL, to <b>address_out</b>,
 * and return DARKNAME_FOUND.
 *
 * The address is as the registry gave it: the caller has to validate it
 * like any other address. */
darkname_result_t
darknames_lookup(const char *name, char *address_out)
{
  const time_t now = approx_time();
  maybe_reload(now);
  if (!current_snapshot)
    return DARKNAME_UNAVAILABLE;
  return darknames_snapshot_lookup(current_snapshot, name, now, address_out);
}

/** Set <b>out</b> to the snapshot as we see it now. The file is looked at
 * again first, unless it was looked at a moment ago. */
void
darknames_get_status(darknames_status_t *out)
{
  const time_t now = approx_time();

  maybe_reload(now);
  memset(out, 0, sizeof(*out));
  out->reason = last_reason;
  out->checked_at = last_examined_at;
  if (!current_snapshot)
    return;
  out->valid_until = current_snapshot->valid_until;
  out->head_index = current_snapshot->head_index;
  out->names = darknames_snapshot_n_names(current_snapshot);
  if (now < 0 || (uint64_t)now > current_snapshot->valid_until ||
      (uint64_t)now > current_snapshot->certificate_expires)
    out->state = DARKNAMES_STATE_EXPIRED;
  else
    out->state = DARKNAMES_STATE_VALID;
}

/** Put the status in the one line that the control port answers with, and
 * return a newly allocated string. It says nothing about any name. */
char *
darknames_status_format(const darknames_status_t *status)
{
  char *line = NULL;

  tor_asprintf(&line,
               "state=%s reason=%s valid_until=%"PRIu64" head_index=%"PRIu64
               " names=%d checked_at=%"PRId64,
               state_token(status->state), reason_token(status->reason),
               status->valid_until, status->head_index, status->names,
               (int64_t)status->checked_at);
  return line;
}

/** Map from a name to the address that it is pinned to, or NULL if the pins
 * have not been loaded. */
static strmap_t *pins = NULL;
/** Whether the pins are kept in a file: the value that DarkNamesPinsOnDisk
 * had when we last looked. */
static int pins_on_disk = -1;

/** Read the pins from their file into <b>pins</b>. A line that is not a pin
 * is passed over: what a damaged file has lost, it has lost. */
static void
pins_read(void)
{
  char *fname = get_datadir_fname2("dark_names", "pins");
  char *text = read_file_to_str(fname, RFTS_BIN | RFTS_IGNORE_MISSING, NULL);
  int n_bad = 0;

  if (text) {
    const char *cp = text, *end = text + strlen(text);
    field_t f[MAX_FIELDS];
    int n;
    while (cp < end) {
      char name[DARKNAME_MAX_LEN + 1];
      if (!next_line(&cp, end, f, &n)) {
        /* Not a whole line: there is no more to read. */
        ++n_bad;
        break;
      }
      if (n != 2 || f[0].len > DARKNAME_MAX_LEN ||
          !field_to_str(&f[0], f[0].len, name, sizeof(name)) ||
          !darknames_name_is_valid(name) ||
          !field_is_spelled_in(&f[1], HS_SERVICE_ADDR_LEN_BASE32,
                               "abcdefghijklmnopqrstuvwxyz234567") ||
          strmap_get(pins, name)) {
        ++n_bad;
        continue;
      }
      strmap_set(pins, name, tor_strndup(f[1].s, f[1].len));
    }
  }
  if (n_bad)
    log_warn(LD_GENERAL, "Passed over %d lines of %s that are not pins. "
             "The names on them are not pinned any more.",
             n_bad, escaped(fname));
  tor_free(text);
  tor_free(fname);
}

/** Write <b>pins</b> to their file, replacing it as a whole. */
static void
pins_write(void)
{
  char *directory = get_datadir_fname("dark_names");
  char *fname = get_datadir_fname2("dark_names", "pins");
  smartlist_t *lines = smartlist_new();
  char *text;

  STRMAP_FOREACH(pins, name, const char *, address) {
    smartlist_add_asprintf(lines, "%s %s\n", name, address);
  } STRMAP_FOREACH_END;
  smartlist_sort_strings(lines);
  text = smartlist_join_strings(lines, "", 0, NULL);

  if (check_private_dir(directory, CPD_CREATE, NULL) < 0 ||
      write_str_to_file(fname, text, 1) < 0)
    log_warn(LD_GENERAL, "Could not write %s. Names pinned in this run will "
             "be forgotten when it ends.", escaped(fname));

  SMARTLIST_FOREACH(lines, char *, line, tor_free(line));
  smartlist_free(lines);
  tor_free(text);
  tor_free(fname);
  tor_free(directory);
}

/** Remove the file of pins, if there is one. It lists the names that the
 * user has been to, and whoever keeps pins in memory alone has asked for
 * that not to be on a disk. */
static void
pins_remove_file(void)
{
  char *fname = get_datadir_fname2("dark_names", "pins");
  const file_status_t status = file_status(fname);
  /* An empty file lists no names, but it is still a file that memory-only
   * mode has asked not to keep. */
  if (status == FN_FILE || status == FN_EMPTY) {
    if (tor_unlink(fname) < 0)
      log_warn(LD_GENERAL, "Could not remove %s.", escaped(fname));
    else
      log_notice(LD_GENERAL, "Removed %s: pins are kept in memory only.",
                 escaped(fname));
  }
  tor_free(fname);
}

/** Return the pins, loaded and stored as DarkNamesPinsOnDisk says. */
static strmap_t *
get_pins(void)
{
  const int on_disk = get_options()->DarkNamesPinsOnDisk;
  if (!pins) {
    pins = strmap_new();
    pins_on_disk = on_disk;
    if (on_disk)
      pins_read();
    else
      pins_remove_file();
  } else if (on_disk != pins_on_disk) {
    pins_on_disk = on_disk;
    if (on_disk)
      pins_write();
    else
      pins_remove_file();
  }
  return pins;
}

/** Return the address that <b>name</b> is pinned to, or NULL if it is not
 * pinned. The string lasts until the pins change. */
const char *
darknames_get_pin(const char *name)
{
  return strmap_get(get_pins(), name);
}

/** A connection that was asked for by <b>name</b> has been made to
 * <b>address</b>. If the name is not pinned yet, pin it there.
 *
 * A name is pinned when a connection is made, and not when the name is
 * resolved: an address that never answered is not one to hold a name to. */
void
darknames_note_connected(const char *name, const char *address)
{
  strmap_t *map = get_pins();
  if (strmap_get(map, name))
    return;
  strmap_set(map, name, tor_strdup(address));
  if (pins_on_disk)
    pins_write();
}

/** Forget what <b>name</b> is pinned to, so that the address it leads to
 * next is the one it gets pinned to. Return true iff it was pinned. */
bool
darknames_forget_pin(const char *name)
{
  strmap_t *map = get_pins();
  char *address = strmap_remove(map, name);
  if (!address)
    return false;
  tor_free(address);
  if (pins_on_disk)
    pins_write();
  return true;
}

/** Forget every pin, so that each name is pinned anew at the next connection
 * by it. The file that lists the names is emptied with them. Return the
 * number of pins that were forgotten. */
int
darknames_forget_all(void)
{
  strmap_t *map = get_pins();
  int n = strmap_size(map);

  if (n == 0)
    return 0;
  /* The names go first: what is left of them must not be written back. */
  strmap_free(pins, tor_free_);
  pins = strmap_new();
  if (pins_on_disk)
    pins_write();
  log_notice(LD_GENERAL, "Forgot every pinned name.");
  return n;
}

/** Free all storage held in this file. */
void
darknames_free_all(void)
{
  darknames_snapshot_free(current_snapshot);
  tor_free(current_root_key);
  strmap_free(pins, tor_free_);
  pins_on_disk = -1;
  last_checked = 0;
  last_examined_at = 0;
  last_reason = DARKNAMES_REASON_NONE;
  examined_tail[0] = '\0';
}
