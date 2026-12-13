/* PS5 Etcher - image analysis and ID/seal patch layer
 * Copyright (C) 2026
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include "image.h"

#include <ctype.h>
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* ------------------------------------------------------------------ */
/* CRC32 (poly 0xEDB88320, reflected)                                  */
/* ------------------------------------------------------------------ */

static uint32_t crc_table[256];
static int      crc_ready;

static void
crc_init(void) {
  if(crc_ready) {
    return;
  }
  for(uint32_t i = 0; i < 256; i++) {
    uint32_t c = i;
    for(int k = 0; k < 8; k++) {
      c = (c & 1) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
    }
    crc_table[i] = c;
  }
  crc_ready = 1;
}

static uint32_t
crc32_buf(const void *buf, size_t len) {
  crc_init();
  uint32_t             c = 0xFFFFFFFFu;
  const unsigned char *p = buf;

  for(size_t i = 0; i < len; i++) {
    c = crc_table[(c ^ *p++) & 0xFFu] ^ (c >> 8);
  }
  return c ^ 0xFFFFFFFFu;
}

/* exFAT boot region checksum: checksum = ror31(checksum) + byte */
static uint32_t
exfat_checksum(const unsigned char *buf, size_t len) {
  uint32_t c = 0;

  for(size_t i = 0; i < len; i++) {
    c = ((c >> 1) | ((c & 1) << 31)) + buf[i];
  }
  return c;
}

/* ------------------------------------------------------------------ */
/* little-endian helpers                                               */
/* ------------------------------------------------------------------ */

static uint16_t rd16(const unsigned char *p) {
  return (uint16_t)(p[0] | (p[1] << 8));
}
static uint32_t rd32(const unsigned char *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
         ((uint32_t)p[3] << 24);
}
static uint64_t rd64(const unsigned char *p) {
  return (uint64_t)rd32(p) | ((uint64_t)rd32(p + 4) << 32);
}
static void wr32(unsigned char *p, uint32_t v) {
  p[0] = v & 0xFF;
  p[1] = (v >> 8) & 0xFF;
  p[2] = (v >> 16) & 0xFF;
  p[3] = (v >> 24) & 0xFF;
}
static void wr64(unsigned char *p, uint64_t v) {
  wr32(p, (uint32_t)(v & 0xFFFFFFFFu));
  wr32(p + 4, (uint32_t)(v >> 32));
}

/* ------------------------------------------------------------------ */
/* RNG (splitmix64)                                                    */
/* ------------------------------------------------------------------ */

typedef struct {
  uint64_t s;
} rng_t;

static void
rng_seed(rng_t *r, uint64_t a, uint64_t b) {
  r->s = a ^ (b * 0x9E3779B97F4A7C15ull) ^ 0xD1B54A32D192ED03ull;
  if(!r->s) {
    r->s = 0x2545F4914F6CDD1Dull;
  }
}

static uint64_t
rng_next(rng_t *r) {
  uint64_t z = (r->s += 0x9E3779B97F4A7C15ull);

  z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
  z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
  return z ^ (z >> 31);
}

static void
rng_bytes(rng_t *r, unsigned char *out, size_t n) {
  while(n >= 8) {
    uint64_t v = rng_next(r);
    for(int i = 0; i < 8; i++) {
      *out++ = (unsigned char)(v >> (8 * i));
    }
    n -= 8;
  }
  if(n) {
    uint64_t v = rng_next(r);
    while(n--) {
      *out++ = (unsigned char)(v >> (8 * n));
    }
  }
}

/* ------------------------------------------------------------------ */
/* GUID helpers (on-disk little-endian layout)                         */
/* ------------------------------------------------------------------ */

static const unsigned char GPT_ESP_TYPE[16] = {
    0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11,
    0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B};
static const unsigned char GPT_MSR_TYPE[16] = {
    0x16, 0xE3, 0xC9, 0xE3, 0x5C, 0x0B, 0xB8, 0x4D,
    0x81, 0x7D, 0xF9, 0x2D, 0xF0, 0x02, 0x15, 0xAE};

static void
guid_to_text(const unsigned char g[16], char *out, size_t outsz) {
  image_guid_text(g, out, outsz);
}

static int guid_from_hex(const char *hex, unsigned char out[16]);

void
image_guid_text(const unsigned char g[16], char *out, size_t outsz) {
  snprintf(out, outsz,
           "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x"
           "%02x",
           g[3], g[2], g[1], g[0], g[5], g[4], g[7], g[6], g[8], g[9], g[10],
           g[11], g[12], g[13], g[14], g[15]);
}

int
image_guid_parse(const char *hex, unsigned char out[16]) {
  return guid_from_hex(hex, out);
}

/* Parse "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx" or 32 hex chars into the
 * on-disk byte layout. Returns 0 on success. */
static int
guid_from_hex(const char *hex, unsigned char out[16]) {
  unsigned char canon[16];
  int           hi = 0;

  memset(canon, 0, sizeof(canon));

  for(const char *p = hex; *p; p++) {
    if(*p == '-') {
      continue;
    }
    int v;
    if(*p >= '0' && *p <= '9') {
      v = *p - '0';
    } else if(*p >= 'a' && *p <= 'f') {
      v = *p - 'a' + 10;
    } else if(*p >= 'A' && *p <= 'F') {
      v = *p - 'A' + 10;
    } else {
      return -1;
    }
    if(hi >= 32) {
      return -1;
    }
    if(hi % 2) {
      canon[hi / 2] |= (unsigned char)v;
    } else {
      canon[hi / 2] = (unsigned char)(v << 4);
    }
    hi++;
  }

  if(hi != 32) {
    return -1;
  }

  out[0] = canon[3];
  out[1] = canon[2];
  out[2] = canon[1];
  out[3] = canon[0];
  out[4] = canon[5];
  out[5] = canon[4];
  out[6] = canon[7];
  out[7] = canon[6];
  memcpy(out + 8, canon + 8, 8);
  return 0;
}

/* Deterministic per-partition GUID derived from a custom disk GUID:
 * a copy with (index + 1) added to the trailing four bytes
 * (big-endian carry).  Used only in CUSTOM mode so partition IDs
 * are specific-but-distinct instead of silently random when the
 * user asked for a specific GUID. */
static void
guid_derive(const unsigned char base[16], uint32_t index,
            unsigned char out[16]) {
  uint32_t add = index + 1;

  memcpy(out, base, 16);
  for(int i = 15; i >= 12 && add; i--) {
    uint32_t v = (uint32_t)out[i] + add;

    out[i] = (unsigned char)(v & 0xffu);
    add    = v >> 8;
  }
}

/* Per-filesystem derivation for CUSTOM mode: copy with (index + 1)
 * added to the first four bytes as a little-endian integer.  Two
 * same-type volumes on one stick get distinct serials instead of
 * the identical leading bytes of the custom GUID. */
static void
guid_derive_fs(const unsigned char base[16], uint32_t index,
               unsigned char out[16]) {
  uint32_t add = index + 1;

  memcpy(out, base, 16);
  for(int i = 0; i < 4 && add; i++) {
    uint32_t v = (uint32_t)out[i] + add;

    out[i] = (unsigned char)(v & 0xffu);
    add    = v >> 8;
  }
}

/* ------------------------------------------------------------------ */
/* patch management                                                    */
/* ------------------------------------------------------------------ */

static image_patch_t *
patch_add(image_patchset_t *ps, uint64_t off, uint32_t len, int zero) {
  if(ps->count >= IMAGE_MAX_PATCHES) {
    return NULL;
  }
  image_patch_t *p = &ps->patches[ps->count++];
  p->off  = off;
  p->len  = len;
  p->zero = zero;
  if(!zero && len) {
    p->data = malloc(len);
    if(!p->data) {
      ps->count--;
      return NULL;
    }
  } else {
    p->data = NULL;
  }
  return p;
}

static void
patch_note(image_patchset_t *ps, const char *fmt, ...) {
  va_list ap;

  if(ps->nnotes >= IMAGE_MAX_NOTES) {
    return;
  }
  va_start(ap, fmt);
  vsnprintf(ps->notes[ps->nnotes], IMAGE_NOTE_LEN, fmt, ap);
  va_end(ap);
  ps->nnotes++;
}

static int
read_at(int fd, uint64_t off, void *buf, size_t len) {
  unsigned char *p = buf;

  if(lseek(fd, (off_t)off, SEEK_SET) < 0) {
    return -1;
  }
  while(len) {
    ssize_t n = read(fd, p, len);
    if(n < 0 && errno == EINTR) {
      continue;
    }
    if(n <= 0) {
      return -1;
    }
    p += n;
    len -= (size_t)n;
  }
  return 0;
}

void
image_patch_buffer(const image_patchset_t *ps, uint64_t pos, unsigned char *buf,
                   size_t len) {
  const uint64_t cend = pos + len;

  for(int i = 0; i < ps->count; i++) {
    const image_patch_t *p   = &ps->patches[i];
    const uint64_t       pend = p->off + p->len;

    if(pend <= pos || p->off >= cend) {
      continue;
    }

    uint64_t s = pos > p->off ? pos : p->off;
    uint64_t e = pend < cend ? pend : cend;
    size_t   bi = (size_t)(s - pos);   /* index into buf */
    size_t   pi = (size_t)(s - p->off); /* index into patch data */
    size_t   n  = (size_t)(e - s);

    if(p->zero) {
      memset(buf + bi, 0, n);
    } else if(p->data) {
      memcpy(buf + bi, p->data + pi, n);
    }
  }
}

void
image_patchset_free(image_patchset_t *ps) {
  for(int i = 0; i < ps->count; i++) {
    free(ps->patches[i].data);
    ps->patches[i].data = NULL;
  }
  ps->count  = 0;
  ps->nnotes = 0;
}

void
image_patchset_json(const image_patchset_t *ps, sbuf_t *out) {
  sbuf_printf(out, "{\"table\":\"%s\",\"partitions\":%u,\"filesystems\":[",
              ps->table_type == 2
                  ? "gpt"
                  : (ps->table_type == 1 ? "mbr" : "none"),
              (unsigned)ps->n_parts);
  {
    int first = 1;
    if(ps->fs_kind & IMAGE_FS_ISO) {
      sbuf_puts(out, "\"ISO9660\"");
      first = 0;
    }
    if(ps->fs_kind & IMAGE_FS_FAT) {
      if(!first) sbuf_putc(out, ',');
      sbuf_puts(out, "\"FAT\"");
      first = 0;
    }
    if(ps->fs_kind & IMAGE_FS_EXFAT) {
      if(!first) sbuf_putc(out, ',');
      sbuf_puts(out, "\"exFAT\"");
      first = 0;
    }
    if(ps->fs_kind & IMAGE_FS_NTFS) {
      if(!first) sbuf_putc(out, ',');
      sbuf_puts(out, "\"NTFS\"");
      first = 0;
    }
    if(ps->fs_kind & IMAGE_FS_EXT) {
      if(!first) sbuf_putc(out, ',');
      sbuf_puts(out, "\"ext\"");
      first = 0;
    }
  }
  sbuf_puts(out, "],\"ids_patched\":");
  sbuf_puts(out, ps->fs_patched ? "true" : "false");
  sbuf_printf(out, ",\"reserve\":%u,\"reserve_start\":%llu",
              ps->reserve_used, (unsigned long long)ps->reserve_start);
  sbuf_printf(out, ",\"gpt_relocated\":%s,\"notes\":[",
              ps->gpt_grown ? "true" : "false");
  for(int i = 0; i < ps->nnotes; i++) {
    if(i) {
      sbuf_putc(out, ',');
    }
    sbuf_json_string(out, ps->notes[i]);
  }
  sbuf_puts(out, "]}");
}

/* ------------------------------------------------------------------ */
/* GPT                                                                 */
/* ------------------------------------------------------------------ */

typedef struct {
  int            valid;
  uint64_t       my_lba, alt_lba, entries_lba, last_usable;
  uint32_t       num, esz, entries_crc;
  unsigned char  hdr[512];
  unsigned char *entries;
  size_t         entries_len;
  int            backup_valid;
  unsigned char  bhdr[512];
  unsigned char *bentries;
  uint64_t       b_entries_lba;
} gpt_t;

static void
gpt_free(gpt_t *g) {
  free(g->entries);
  free(g->bentries);
  g->entries     = NULL;
  g->bentries    = NULL;
  g->valid       = 0;
  g->backup_valid = 0;
}

static void
gpt_header_crc(unsigned char *hdr) {
  uint32_t size = rd32(hdr + 12);
  uint32_t crc;

  if(size < 92 || size > 512) {
    return;
  }
  wr32(hdr + 16, 0);
  crc = crc32_buf(hdr, size);
  wr32(hdr + 16, crc);
}

static void
gpt_read(int fd, uint64_t image_size, gpt_t *g) {
  memset(g, 0, sizeof(*g));

  if(image_size < 1024) {
    return;
  }
  if(read_at(fd, 512, g->hdr, 512) != 0) {
    return;
  }
  if(memcmp(g->hdr, "EFI PART", 8) != 0) {
    return;
  }

  uint32_t rev  = rd32(g->hdr + 8);
  uint32_t hsz  = rd32(g->hdr + 12);
  uint32_t hcrc = rd32(g->hdr + 16);

  g->my_lba      = rd64(g->hdr + 24);
  g->alt_lba     = rd64(g->hdr + 32);
  g->last_usable = rd64(g->hdr + 48);
  g->entries_lba = rd64(g->hdr + 72);
  g->num         = rd32(g->hdr + 80);
  g->esz         = rd32(g->hdr + 84);
  g->entries_crc = rd32(g->hdr + 88);

  if(rev != 0x00010000u || hsz < 92 || hsz > 512) {
    return;
  }
  if(g->esz < 128 || g->esz > 512 || (g->esz % 8) || !g->num || g->num > 1024) {
    return;
  }

  g->entries_len = (size_t)g->num * g->esz;
  if(g->entries_len > (1u << 20)) {
    return;
  }
  /* Bounds-check by division, never entries_lba * 512: a hostile LBA
   * near 2^55 wraps the product back into the image and would pass a
   * multiply-first check, accepting out-of-image entries at the
   * wrapped offset. */
  if(image_size < g->entries_len ||
     g->entries_lba > (image_size - g->entries_len) / 512) {
    return;
  }
  if(g->my_lba != 1) {
    return;
  }

  g->entries = malloc(g->entries_len);
  if(!g->entries) {
    return;
  }
  if(read_at(fd, g->entries_lba * 512, g->entries, g->entries_len) != 0) {
    gpt_free(g);
    return;
  }

  unsigned char check[512];
  memcpy(check, g->hdr, 512);
  wr32(check + 16, 0);
  if(crc32_buf(check, hsz) != hcrc) {
    gpt_free(g);
    return;
  }
  if(crc32_buf(g->entries, g->entries_len) != g->entries_crc) {
    gpt_free(g);
    return;
  }

  g->valid = 1;

  /* Same division form as the primary entries bound above: alt_lba
   * and b_entries_lba are untrusted header fields, and *512 wraps. */
  if(g->alt_lba && image_size >= 512 &&
     g->alt_lba <= (image_size - 512) / 512) {
    if(read_at(fd, g->alt_lba * 512, g->bhdr, 512) == 0 &&
       !memcmp(g->bhdr, "EFI PART", 8) && rd64(g->bhdr + 24) == g->alt_lba) {
      g->b_entries_lba = rd64(g->bhdr + 72);
      if(image_size >= g->entries_len &&
         g->b_entries_lba <= (image_size - g->entries_len) / 512) {
        g->bentries = malloc(g->entries_len);
        if(g->bentries &&
           read_at(fd, g->b_entries_lba * 512, g->bentries, g->entries_len) ==
               0 &&
           crc32_buf(g->bentries, g->entries_len) == g->entries_crc) {
          unsigned char bc[512];
          uint32_t      bsz = rd32(g->bhdr + 12);
          memcpy(bc, g->bhdr, 512);
          wr32(bc + 16, 0);
          if(crc32_buf(bc, bsz) == rd32(g->bhdr + 16)) {
            g->backup_valid = 1;
          }
        }
      }
    }
  }
}

static void
gpt_note_parts(image_patchset_t *ps, const gpt_t *g) {
  uint32_t used = 0;

  for(uint32_t i = 0; i < g->num; i++) {
    const unsigned char *e = g->entries + (size_t)i * g->esz;
    for(int k = 0; k < 16; k++) {
      if(e[k]) {
        used++;
        break;
      }
    }
  }
  ps->n_parts = used;
}

/* ------------------------------------------------------------------ */
/* filesystem detection / serial rewrite                               */
/* ------------------------------------------------------------------ */

static int
is_pow2(uint32_t v) {
  return v && !(v & (v - 1));
}

static void
note_serial(image_patchset_t *ps, const char *what, const unsigned char *s,
            size_t n) {
  char hex[24];
  for(size_t i = 0; i < n && i < 8; i++) {
    snprintf(hex + i * 2, 3, "%02x", s[i]);
  }
  hex[n * 2] = '\0';
  patch_note(ps, "%s -> %s", what, hex);
}

/* --- minimal FAT32 reader for in-place GRUB cmdline edits -----
 * Finds grub.cfg on a FAT32 ESP volume inside the image and
 * appends extra kernel parameters to its linux/linuxefi lines.
 * Only ever rewrites within the file's already-allocated cluster
 * chain (plus the directory-entry size); if the edited file does
 * not fit, the flash is refused rather than half-edited.  BIOS /
 * ISO9660 grub.cfg is deliberately not touched. */

typedef struct {
  uint32_t bps, spc, rsv, nfats, fat_secs, root_cluster;
  uint64_t part_off;
  uint64_t fat_off;
  uint64_t data_off;
} fat32_view_t;

typedef struct {
  uint32_t cluster;
  uint32_t size;
  uint32_t attr;
  uint64_t entry_off; /* absolute image offset of the dir entry */
} fat32_hit_t;

static int
fat32_chain(int fd, const fat32_view_t *v, uint32_t first, uint32_t **out,
            uint32_t *out_n) {
  uint32_t *chain = NULL;
  uint32_t  cap = 0, n = 0, c = first;

  *out     = NULL;
  *out_n   = 0;
  while(c >= 2 && c < 0x0FFFFFF8u) {
    unsigned char b[4];
    uint32_t      next;

    if(n >= 65536) {
      free(chain);
      return -1;
    }
    if(n == cap) {
      uint32_t *nc = realloc(chain, (cap ? cap * 2 : 16) * sizeof(uint32_t));

      if(!nc) {
        free(chain);
        return -1;
      }
      chain = nc;
      cap   = cap ? cap * 2 : 16;
    }
    chain[n++] = c;
    if(read_at(fd, v->fat_off + (uint64_t)c * 4, b, 4) != 0) {
      free(chain);
      return -1;
    }
    next = rd32(b) & 0x0FFFFFFFu;
    if(next == c) {
      free(chain);
      return -1;
    }
    c = next;
  }
  *out   = chain;
  *out_n = n;
  return 0;
}

static uint64_t
fat32_cluster_off(const fat32_view_t *v, uint32_t c) {
  return v->data_off + (uint64_t)(c - 2) * v->spc * v->bps;
}

/* --- FAT long-filename assembly -------------------------------------
 * On disk, LFN fragments appear LAST-fragment-first: the entry with
 * the 0x40 flag carries the highest sequence number and the tail of
 * the name; sequence then descends to 1 immediately before the
 * short entry. Assembly must therefore START on the flagged entry
 * and count down. (Resetting on sequence 1 — the last fragment
 * read — truncates every name longer than 13 chars: confirmed
 * against the real Dakota ESP, whose entries were all missed.)
 * Fragments are validated: contiguous descending sequence, same
 * checksum byte throughout, and the checksum must match the short
 * entry's name when the assembled name is consumed. */
typedef struct {
  char          text[256];
  size_t        len;
  uint32_t      expect; /* next sequence expected; 0 = complete/idle */
  unsigned char csum;
  int           valid;
} fat32_lfn_t;

static void
fat32_lfn_reset(fat32_lfn_t *s) {
  memset(s, 0, sizeof(*s));
}

static unsigned char
fat32_checksum(const unsigned char *name11) {
  unsigned char sum = 0;
  int           i;

  for(i = 0; i < 11; i++) {
    sum = (unsigned char)(((sum & 1) << 7) + (sum >> 1) + name11[i]);
  }
  return sum;
}

static void
fat32_lfn_feed(fat32_lfn_t *s, const unsigned char e[32]) {
  static const int pos[13] = {1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30};
  uint32_t         seq = (uint32_t)e[0] & 0x1F;
  int              k;

  if(seq == 0 || seq > 20) {
    fat32_lfn_reset(s);
    return;
  }
  if(e[0] & 0x40) {
    /* Last fragment (highest sequence): assembly starts here. */
    memset(s->text, 0, sizeof(s->text));
    s->len    = 0;
    s->csum   = e[13];
    s->valid  = 1;
    s->expect = seq;
  }
  if(!s->valid || seq != s->expect || e[13] != s->csum) {
    fat32_lfn_reset(s);
    return;
  }
  for(k = 0; k < 13; k++) {
    uint16_t ch = rd16(e + pos[k]);
    size_t   at = (size_t)(seq - 1) * 13 + (size_t)k;

    if(at >= sizeof(s->text) - 1) {
      break;
    }
    if(ch >= 0x20 && ch < 0x7F) {
      s->text[at] = (char)ch;
      if(at + 1 > s->len) {
        s->len = at + 1;
      }
    }
    /* 0x0000 terminator and 0xFFFF padding contribute no chars;
     * s->len already covers the name end from the tail fragment. */
  }
  s->expect = seq - 1;
}

/* Assembled name usable only when the full descending sequence was
 * seen, is non-empty, and its checksum matches this short entry. */
static int
fat32_lfn_complete(const fat32_lfn_t *s, const unsigned char *name11) {
  return s->valid && s->expect == 0 && s->len > 0 &&
         s->csum == fat32_checksum(name11);
}

/* Find one entry (8.3 padded name and/or lowercase LFN) in a
 * directory cluster chain.  Returns 1 found, 0 not found, -1 error. */
static int
fat32_find(int fd, const fat32_view_t *v, uint32_t dir_cluster,
           const char *want83, const char *want_lfn, fat32_hit_t *hit) {
  uint32_t *chain = NULL;
  uint32_t  nch = 0, ci;
  fat32_lfn_t lfn;

  if(fat32_chain(fd, v, dir_cluster, &chain, &nch) != 0) {
    return -1;
  }
  fat32_lfn_reset(&lfn);
  for(ci = 0; ci < nch; ci++) {
    uint64_t off = fat32_cluster_off(v, chain[ci]);
    uint32_t coff = 0;
    uint32_t clen = v->spc * v->bps;

    while(coff < clen) {
      unsigned char e[32];

      if(read_at(fd, off + coff, e, 32) != 0) {
        free(chain);
        return -1;
      }
      if(e[0] == 0x00) {
        free(chain);
        return 0;
      }
      if(e[0] == 0xE5) {
        fat32_lfn_reset(&lfn);
        coff += 32;
        continue;
      }
      if(e[11] == 0x0F) {
        fat32_lfn_feed(&lfn, e);
        coff += 32;
        continue;
      }
      {
        int match = 0;

        if(want83 && memcmp(e, want83, 11) == 0) {
          match = 1;
        }
        if(want_lfn && fat32_lfn_complete(&lfn, e)) {
          char   got[256];
          size_t gi;

          lfn.text[lfn.len] = '\0';
          for(gi = 0; gi < lfn.len; gi++) {
            got[gi] = (char)tolower((unsigned char)lfn.text[gi]);
          }
          got[lfn.len] = '\0';
          if(strcmp(got, want_lfn) == 0) {
            match = 1;
          }
        }
        if(match) {
          hit->cluster   = ((uint32_t)rd16(e + 20) << 16) | rd16(e + 26);
          hit->size      = rd32(e + 28);
          hit->attr      = e[11];
          hit->entry_off = off + coff;
          free(chain);
          return 1;
        }
      }
      fat32_lfn_reset(&lfn);
      coff += 32;
    }
  }
  free(chain);
  return 0;
}

static int
fat32_resolve(int fd, const fat32_view_t *v, const char *const *parts83,
              const char *const *parts_lfn, int nparts, fat32_hit_t *hit) {
  uint32_t dir = v->root_cluster;
  int      i, r;

  for(i = 0; i < nparts; i++) {
    fat32_hit_t h;

    r = fat32_find(fd, v, dir, parts83[i], parts_lfn[i], &h);
    if(r <= 0) {
      return r;
    }
    if(i == nparts - 1) {
      *hit = h;
      return 1;
    }
    if(!(h.attr & 0x10)) {
      return 0;
    }
    dir = h.cluster;
  }
  return 0;
}

/* Locate + read grub.cfg on one FAT32 volume. 1 found, 0 absent,
 * -1 error.  On found, loc owns content+chain (freed by caller). */
typedef struct {
  fat32_view_t v;
  fat32_hit_t  hit;
  uint32_t    *chain;
  uint32_t     nch;
  char        *content; /* NUL-terminated */
  uint32_t     size;
  int          cand_idx;
} grub_loc_t;

static const char *const grub_cand83[3][3] = {
    {"EFI        ", "BOOT       ", "GRUB    CFG"},
    {"BOOT       ", "GRUB    CFG", NULL},
    {"GRUB    CFG", NULL, NULL}};
static const char *const grub_candlfn[3][3] = {
    {"efi", "boot", "grub.cfg"}, {"boot", "grub.cfg", NULL},
    {"grub.cfg", NULL, NULL}};
static const char *const grub_candpath[3] = {"/EFI/BOOT/GRUB.CFG",
                                             "/BOOT/GRUB.CFG", "/GRUB.CFG"};

static int
grub_edits_requested(const image_opts_t *o) {
  return (o->grub_params[0] || o->grub_default >= 0 ||
          o->grub_timeout >= 0 || o->grub_entry_params[0]);
}

static void
grub_loc_free(grub_loc_t *loc) {
  free(loc->chain);
  free(loc->content);
  memset(loc, 0, sizeof(*loc));
}

static int
grub_locate(int fd, uint64_t part_off, const unsigned char *bs,
            grub_loc_t *loc) {
  int ci;

  memset(loc, 0, sizeof(*loc));
  loc->v.bps          = rd16(bs + 11);
  loc->v.spc          = bs[13];
  loc->v.rsv          = rd16(bs + 14);
  loc->v.nfats        = bs[16];
  loc->v.fat_secs     = rd32(bs + 36);
  loc->v.root_cluster = rd32(bs + 44);
  loc->v.part_off     = part_off;
  loc->v.fat_off      = part_off + (uint64_t)loc->v.rsv * loc->v.bps;
  loc->v.data_off     = part_off +
                        ((uint64_t)loc->v.rsv +
                         (uint64_t)loc->v.nfats * loc->v.fat_secs) *
                        loc->v.bps;
  if(!loc->v.bps || !loc->v.spc || !loc->v.root_cluster ||
     loc->v.root_cluster < 2) {
    return 0;
  }

  for(ci = 0; ci < 3; ci++) {
    int nparts = grub_cand83[ci][1] ? (grub_cand83[ci][2] ? 3 : 2) : 1;
    int r = fat32_resolve(fd, &loc->v, grub_cand83[ci], grub_candlfn[ci],
                          nparts, &loc->hit);

    if(r < 0) {
      return -1;
    }
    if(r > 0 && !(loc->hit.attr & 0x10)) {
      loc->cand_idx = ci;
      break;
    }
  }
  if(ci >= 3) {
    return 0;
  }
  if(loc->hit.size == 0 || loc->hit.size > 16u * 1024u * 1024u ||
     fat32_chain(fd, &loc->v, loc->hit.cluster, &loc->chain,
                 &loc->nch) != 0 ||
     loc->nch == 0) {
    return -1;
  }
  loc->size    = loc->hit.size;
  loc->content = malloc((size_t)loc->size + 1);
  if(!loc->content) {
    return -1;
  }
  loc->content[loc->size] = '\0';
  {
    uint32_t clen = loc->v.spc * loc->v.bps;
    size_t   done = 0;
    uint32_t i;

    if(loc->size > (size_t)loc->nch * clen) {
      return -1;
    }
    for(i = 0; i < loc->nch && done < loc->size; i++) {
      size_t want = clen;

      if(want > loc->size - done) {
        want = loc->size - done;
      }
      if(read_at(fd, fat32_cluster_off(&loc->v, loc->chain[i]),
                 loc->content + done, want) != 0) {
        return -1;
      }
      done += want;
    }
    if(done < loc->size) {
      return -1;
    }
  }
  return 1;
}

/* Trim helpers for line classification. */
static const char *
grub_skip_ws(const char *p, const char *end) {
  while(p < end && (*p == ' ' || *p == '\t')) {
    p++;
  }
  return p;
}

static int
grub_is_cmd(const char *p, const char *end, const char *kw) {
  size_t n = strlen(kw);

  if((size_t)(end - p) < n || memcmp(p, kw, n) != 0) {
    return 0;
  }
  return p + n == end || p[n] == ' ' || p[n] == '\t';
}

/* Parse menuentries + timeout/default from grub.cfg content. */
static void
grub_parse_entries(const char *content, size_t size, grub_scan_t *out) {
  size_t ls = 0;
  int    idx = -1;

  memset(out, 0, sizeof(*out));
  out->timeout = -1;
  out->deflt   = -1;
  while(ls < size) {
    size_t      le = ls, line_end;
    const char *p;
    int         prev_nl = 0;

    while(le < size && content[le] != '\n') {
      le++;
    }
    line_end = le;
    if(line_end > ls && content[line_end - 1] == '\r') {
      line_end--;
    }
    p = grub_skip_ws(content + ls, content + line_end);
    if(grub_is_cmd(p, content + line_end, "menuentry")) {
      idx++;
      if(idx < 16) {
        const char *q1 = NULL, *q2 = NULL, *s;

        for(s = p; s < content + line_end; s++) {
          if(!q1 && (*s == '\'' || *s == '"')) {
            q1 = s;
          } else if(q1 && *s == *q1) {
            q2 = s;
            break;
          }
        }
        if(q1 && q2 && (size_t)(q2 - q1 - 1) < sizeof(out->entries[idx].title)) {
          memcpy(out->entries[idx].title, q1 + 1, (size_t)(q2 - q1 - 1));
        }
        out->nentries = idx + 1;
      }
    } else if(idx >= 0 && idx < 16 &&
              (grub_is_cmd(p, content + line_end, "linuxefi") ||
               (grub_is_cmd(p, content + line_end, "linux") &&
                !grub_is_cmd(p, content + line_end, "linuxefi")))) {
      /* params = tokens after the kernel path token */
      const char *k = p;
      int         tok = 0;

      while(k < content + line_end && tok < 2) {
        while(k < content + line_end && (*k == ' ' || *k == '\t')) {
          k++;
        }
        while(k < content + line_end && *k != ' ' && *k != '\t') {
          k++;
        }
        tok++;
      }
      while(k < content + line_end && (*k == ' ' || *k == '\t')) {
        k++;
      }
      if(k < content + line_end) {
        /* Truncate-copy (never blank): an over-long params line
         * still shows its head in the editor preview. */
        size_t pl = (size_t)(content + line_end - k);

        if(pl >= sizeof(out->entries[idx].params)) {
          pl = sizeof(out->entries[idx].params) - 1;
        }
        memcpy(out->entries[idx].params, k, pl);
        out->entries[idx].params[pl] = '\0';
      }
    } else if(grub_is_cmd(p, content + line_end, "set")) {
      const char *q = grub_skip_ws(p + 3, content + line_end);
      const char *eq = NULL;
      const char *s;

      for(s = q; s < content + line_end; s++) {
        if(*s == '=') {
          eq = s;
          break;
        }
      }
      if(eq) {
        const char *v = grub_skip_ws(eq + 1, content + line_end);
        char        num[32];
        size_t      nl = 0;

        while(v < content + line_end && *v != ' ' && *v != '\t' &&
              nl < sizeof(num) - 1) {
          if(*v != '"' && *v != '\'') {
            num[nl++] = *v;
          }
          v++;
        }
        num[nl] = '\0';
        if((size_t)(eq - q) >= 7 && !memcmp(q, "timeout", 7) &&
           (eq - q == 7)) {
          out->timeout = atoi(num);
        } else if((size_t)(eq - q) >= 7 && !memcmp(q, "default", 7) &&
                  (eq - q == 7)) {
          char *e2 = NULL;
          long  dv = strtol(num, &e2, 10);

          out->deflt = (e2 != num && *e2 == '\0') ? (int)dv : -1;
        }
      }
    }
    (void)prev_nl;
    ls = le + 1;
  }
}

/* Per-entry append map from "idx:params|idx:params" (validated
 * enough: segments without ':' or bad idx are ignored). */
static void
grub_entry_param_for(const char *spec, int idx, char *out, size_t outsz) {
  const char *p = spec;

  out[0] = '\0';
  if(!spec || !spec[0]) {
    return;
  }
  while(*p) {
    const char *bar = strchr(p, '|');
    const char *colon = NULL;
    const char *s;
    size_t      seglen = bar ? (size_t)(bar - p) : strlen(p);
    long        want = -1;

    for(s = p; s < p + seglen; s++) {
      if(*s == ':') {
        colon = s;
        break;
      }
    }
    if(colon && colon > p) {
      char tmp[16];
      size_t tl = (size_t)(colon - p);

      if(tl < sizeof(tmp)) {
        memcpy(tmp, p, tl);
        tmp[tl] = '\0';
        want = strtol(tmp, NULL, 10);
      }
    }
    if(want == idx && colon) {
      size_t pl = seglen - (size_t)(colon + 1 - p);

      if(pl >= outsz) {
        pl = outsz - 1;
      }
      memcpy(out, colon + 1, pl);
      out[pl] = '\0';
      return;
    }
    if(!bar) {
      break;
    }
    p = bar + 1;
  }
}

typedef struct {
  char  *buf;
  size_t len, cap;
} dyn_buf_t;

static int
dyn_putn(dyn_buf_t *d, const char *s, size_t n) {
  if(d->len + n > d->cap) {
    size_t nc = d->cap ? d->cap * 2 : 4096;
    char  *nb;

    while(nc < d->len + n) {
      nc *= 2;
    }
    nb = realloc(d->buf, nc);
    if(!nb) {
      return -1;
    }
    d->buf = nb;
    d->cap = nc;
  }
  memcpy(d->buf + d->len, s, n);
  d->len += n;
  return 0;
}

static int
dyn_puts(dyn_buf_t *d, const char *s) {
  return dyn_putn(d, s, strlen(s));
}

/* Transform grub.cfg content per opts. Returns 1 changed,
 * 0 unchanged, -1 alloc failure. *out is malloc'd (caller frees)
 * only when changed. */
static int
grub_transform(const char *content, size_t size, const image_opts_t *opts,
               char **out, size_t *outsize) {
  dyn_buf_t   d = {0};
  size_t      ls = 0;
  int         idx = -1;
  int         changed = 0;
  int         timeout_done = 0, default_done = 0;
  char        header[256];
  size_t      hlen = 0;

  *out     = NULL;
  *outsize = 0;
  if(opts->grub_timeout >= 0) {
    hlen += (size_t)snprintf(header + hlen, sizeof(header) - hlen,
                             "set timeout=%d\n", opts->grub_timeout);
    timeout_done = 0;
  }
  if(opts->grub_default >= 0) {
    hlen += (size_t)snprintf(header + hlen, sizeof(header) - hlen,
                             "set default=\"%d\"\n", opts->grub_default);
  }

  while(ls < size) {
    size_t      le = ls, line_end;
    const char *p;
    int         is_entry = 0, is_linux = 0;

    while(le < size && content[le] != '\n') {
      le++;
    }
    line_end = le;
    if(line_end > ls && content[line_end - 1] == '\r') {
      line_end--;
    }
    p = grub_skip_ws(content + ls, content + line_end);

    if(grub_is_cmd(p, content + line_end, "menuentry")) {
      is_entry = 1;
      idx++;
    } else if(grub_is_cmd(p, content + line_end, "linuxefi") ||
              (grub_is_cmd(p, content + line_end, "linux") &&
               !grub_is_cmd(p, content + line_end, "linuxefi"))) {
      is_linux = 1;
    } else if(grub_is_cmd(p, content + line_end, "set")) {
      const char *q = grub_skip_ws(p + 3, content + line_end);
      const char *eq = NULL;
      const char *s2;

      for(s2 = q; s2 < content + line_end; s2++) {
        if(*s2 == '=') {
          eq = s2;
          break;
        }
      }
      if(eq && opts->grub_timeout >= 0 && (size_t)(eq - q) == 7 &&
         !memcmp(q, "timeout", 7)) {
        char   repl[64];
        int    rn = snprintf(repl, sizeof(repl), "set timeout=%d",
                             opts->grub_timeout);
        size_t pre = (size_t)(p - (content + ls));

        if(dyn_putn(&d, content + ls, pre) != 0 ||
           dyn_putn(&d, repl, (size_t)rn) != 0) {
          free(d.buf);
          return -1;
        }
        changed      = 1;
        timeout_done = 1;
        goto next_line;
      }
      if(eq && opts->grub_default >= 0 && (size_t)(eq - q) == 7 &&
         !memcmp(q, "default", 7)) {
        char   repl[64];
        int    rn = snprintf(repl, sizeof(repl), "set default=\"%d\"",
                             opts->grub_default);
        size_t pre = (size_t)(p - (content + ls));

        if(dyn_putn(&d, content + ls, pre) != 0 ||
           dyn_putn(&d, repl, (size_t)rn) != 0) {
          free(d.buf);
          return -1;
        }
        changed      = 1;
        default_done = 1;
        goto next_line;
      }
    }

    if(is_linux) {
      char   extra[768];
      size_t elen = 0;
      int    have = 0;

      extra[0] = '\0';
      if(opts->grub_params[0]) {
        size_t pl = strlen(opts->grub_params);

        if(pl >= sizeof(extra)) {
          pl = sizeof(extra) - 1;
        }
        memcpy(extra, opts->grub_params, pl);
        extra[pl] = '\0';
        elen      = pl;
        have      = 1;
      }
      if(idx >= 0) {
        char   ep[512];
        size_t pl;

        grub_entry_param_for(opts->grub_entry_params, idx, ep, sizeof(ep));
        if(ep[0]) {
          pl = strlen(ep);
          if(have && elen + 1 + pl >= sizeof(extra)) {
            pl = sizeof(extra) - elen - 2;
          }
          if(have) {
            extra[elen++] = ' ';
          }
          memcpy(extra + elen, ep, pl);
          elen += pl;
          extra[elen] = '\0';
          have       = 1;
        }
      }
      if(have) {
        /* skip params already present on this line */
        int already = 0;

        for(size_t k = ls; k + elen <= line_end && !already; k++) {
          if(!memcmp(content + k, extra, elen)) {
            already = 1;
          }
        }
        if(!already) {
          if(dyn_putn(&d, content + ls, line_end - ls) != 0 ||
             dyn_putn(&d, " ", 1) != 0 || dyn_putn(&d, extra, elen) != 0) {
            free(d.buf);
            return -1;
          }
          changed = 1;
          goto next_line;
        }
      }
    }

    if(dyn_putn(&d, content + ls, line_end - ls) != 0) {
      free(d.buf);
      return -1;
    }

  next_line:
    if(le < size) {
      if(dyn_putn(&d, "\n", 1) != 0) {
        free(d.buf);
        return -1;
      }
    }
    ls = le + 1;
  }

  if((opts->grub_timeout >= 0 && !timeout_done) ||
     (opts->grub_default >= 0 && !default_done)) {
    dyn_buf_t nd = {0};

    if(dyn_putn(&nd, header, hlen) != 0 ||
       dyn_putn(&nd, d.buf ? d.buf : "", d.len) != 0) {
      free(d.buf);
      free(nd.buf);
      return -1;
    }
    free(d.buf);
    d = nd;
    changed = 1;
  }

  if(!changed) {
    free(d.buf);
    return 0;
  }
  *out     = d.buf;
  *outsize = d.len;
  return 1;
}

/* --- systemd-boot (Dakota) support --------------------------------
 * Dakota boots via systemd-boot: /loader/loader.conf (default,
 * timeout) + /loader/entries/*.conf (title/linux/initrd/options).
 * Same fits-or-refuse patch discipline as the GRUB path. */

typedef struct {
  char        name83[12];
  char        lfn[128];
  fat32_hit_t hit;
} fat32_listent_t;

/* List one directory (non-LFN entries with assembled LFN). */
static int
fat32_list_dir(int fd, const fat32_view_t *v, uint32_t dir_cluster,
               fat32_listent_t *out, int max) {
  uint32_t *chain = NULL;
  uint32_t  nch = 0, ci;
  int       n = 0;
  fat32_lfn_t lfn;

  if(fat32_chain(fd, v, dir_cluster, &chain, &nch) != 0) {
    return -1;
  }
  fat32_lfn_reset(&lfn);
  for(ci = 0; ci < nch; ci++) {
    uint64_t off  = fat32_cluster_off(v, chain[ci]);
    uint32_t coff = 0;
    uint32_t clen = v->spc * v->bps;

    while(coff < clen) {
      unsigned char e[32];

      if(read_at(fd, off + coff, e, 32) != 0) {
        free(chain);
        return -1;
      }
      if(e[0] == 0x00) {
        free(chain);
        return n;
      }
      if(e[0] == 0xE5) {
        fat32_lfn_reset(&lfn);
        coff += 32;
        continue;
      }
      if(e[11] == 0x0F) {
        fat32_lfn_feed(&lfn, e);
        coff += 32;
        continue;
      }
      if(n < max) {
        fat32_listent_t *le = &out[n];

        memset(le, 0, sizeof(*le));
        memcpy(le->name83, e, 11);
        le->name83[11] = '\0';
        if(fat32_lfn_complete(&lfn, e)) {
          lfn.text[lfn.len] = '\0';
          snprintf(le->lfn, sizeof(le->lfn), "%s", lfn.text);
        }
        le->hit.cluster   = ((uint32_t)rd16(e + 20) << 16) | rd16(e + 26);
        le->hit.size      = rd32(e + 28);
        le->hit.attr      = e[11];
        le->hit.entry_off = off + coff;
        n++;
      }
      fat32_lfn_reset(&lfn);
      coff += 32;
    }
  }
  free(chain);
  return n;
}

/* Read a whole file via its cluster chain. */
static int
fat32_read_file(int fd, const fat32_view_t *v, const fat32_hit_t *hit,
                char **out, uint32_t **out_chain, uint32_t *out_nch) {
  uint32_t *chain = NULL;
  uint32_t  nch = 0, clen = v->spc * v->bps, i;
  char     *buf;
  size_t    done = 0;

  *out = NULL;
  *out_chain = NULL;
  *out_nch = 0;
  if(hit->size == 0 || hit->size > 16u * 1024u * 1024u ||
     fat32_chain(fd, v, hit->cluster, &chain, &nch) != 0 || nch == 0 ||
     hit->size > (size_t)nch * clen) {
    free(chain);
    return -1;
  }
  buf = malloc((size_t)hit->size + 1);
  if(!buf) {
    free(chain);
    return -1;
  }
  buf[hit->size] = '\0';
  for(i = 0; i < nch && done < hit->size; i++) {
    size_t want = clen;

    if(want > hit->size - done) {
      want = hit->size - done;
    }
    if(read_at(fd, fat32_cluster_off(v, chain[i]), buf + done, want) != 0) {
      free(buf);
      free(chain);
      return -1;
    }
    done += want;
  }
  if(done < hit->size) {
    free(buf);
    free(chain);
    return -1;
  }
  *out       = buf;
  *out_chain = chain;
  *out_nch   = nch;
  return 0;
}

/* Write edited content back as patches over the existing chain
 * (fits-or-refuse). Returns 1 ok, 0 cannot fit, -1 patch table. */
static int
boot_patch_file(image_patchset_t *ps, const fat32_view_t *v,
                const fat32_hit_t *hit, uint32_t *chain, uint32_t nch,
                const char *data, size_t size) {
  size_t cap = (size_t)nch * v->spc * v->bps;
  size_t done = 0;
  uint32_t i;

  if(size > cap) {
    return 0;
  }
  for(i = 0; i < nch && done < size; i++) {
    size_t want = (size_t)v->spc * v->bps;
    image_patch_t *pp;

    if(want > size - done) {
      want = size - done;
    }
    pp = patch_add(ps, fat32_cluster_off(v, chain[i]), (uint32_t)want, 0);
    if(!pp) {
      return -1;
    }
    memcpy(pp->data, data + done, want);
    done += want;
  }
  {
    unsigned char szb[4];
    image_patch_t *pp;

    wr32(szb, (uint32_t)size);
    pp = patch_add(ps, hit->entry_off + 28, 4, 0);
    if(!pp) {
      return -1;
    }
    memcpy(pp->data, szb, 4);
  }
  return 1;
}

typedef struct {
  fat32_view_t  v;
  fat32_hit_t   loader_hit;
  int           has_loader;
  char         *loader_content;
  uint32_t      loader_size;
  uint32_t     *loader_chain;
  uint32_t      loader_nch;
  int           nentries;
  struct {
    char        filename[64];
    fat32_hit_t hit;
    char       *content;
    uint32_t    size;
    uint32_t   *chain;
    uint32_t    nch;
  } entries[16];
} sb_loc_t;

static void
sb_loc_free(sb_loc_t *loc) {
  int i;

  free(loc->loader_content);
  free(loc->loader_chain);
  for(i = 0; i < loc->nentries; i++) {
    free(loc->entries[i].content);
    free(loc->entries[i].chain);
  }
  memset(loc, 0, sizeof(*loc));
}

static int
sb_name_is_conf(const fat32_listent_t *e) {
  size_t n;

  if(e->lfn[0]) {
    n = strlen(e->lfn);
    return n > 5 && !strcasecmp(e->lfn + n - 5, ".conf");
  }
  return !memcmp(e->name83 + 8, "CON", 3); /* 8.3 alias truncates .conf */
}

/* 1 = systemd-boot config found, 0 = absent, -1 = error. */
static int
sb_locate(int fd, uint64_t part_off, const unsigned char *bs,
          sb_loc_t *loc) {
  static const char *const loader83[1] = {"LOADER     "};
  static const char *const loaderlfn[1] = {"loader"};
  static const char *const entries83[1] = {"ENTRIES    "};
  static const char *const entrieslfn[1] = {"entries"};
  fat32_hit_t        dirhit;
  fat32_listent_t    listed[40];
  int                n, i, r;

  memset(loc, 0, sizeof(*loc));
  loc->v.bps          = rd16(bs + 11);
  loc->v.spc          = bs[13];
  loc->v.rsv          = rd16(bs + 14);
  loc->v.nfats        = bs[16];
  loc->v.fat_secs     = rd32(bs + 36);
  loc->v.root_cluster = rd32(bs + 44);
  loc->v.part_off     = part_off;
  loc->v.fat_off      = part_off + (uint64_t)loc->v.rsv * loc->v.bps;
  loc->v.data_off     = part_off +
                        ((uint64_t)loc->v.rsv +
                         (uint64_t)loc->v.nfats * loc->v.fat_secs) *
                        loc->v.bps;
  if(!loc->v.bps || !loc->v.spc || !loc->v.root_cluster ||
     loc->v.root_cluster < 2) {
    return 0;
  }
  r = fat32_resolve(fd, &loc->v, loader83, loaderlfn, 1, &dirhit);
  if(r <= 0) {
    return r < 0 ? -1 : 0;
  }
  /* loader.conf (optional but expected) */
  {
    static const char *const lc83[1] = {"LOADER  CONF"};
    static const char *const lclfn[1] = {"loader.conf"};
    const char *const *pp83[1] = {lc83};
    const char *const *ppl[1] = {lclfn};
    fat32_hit_t saved_root = {0};
    uint32_t    saved = loc->v.root_cluster;

    (void)saved_root;
    loc->v.root_cluster = dirhit.cluster;
    r = fat32_resolve(fd, &loc->v, pp83[0], ppl[0], 1, &loc->loader_hit);
    loc->v.root_cluster = saved;
    if(r > 0) {
      loc->has_loader = 1;
    } else if(r < 0) {
      return -1;
    }
  }
  if(loc->has_loader &&
     fat32_read_file(fd, &loc->v, &loc->loader_hit, &loc->loader_content,
                     &loc->loader_chain, &loc->loader_nch) != 0) {
    return -1;
  }
  if(loc->has_loader) {
    loc->loader_size = loc->loader_hit.size;
  }
  /* entries dir */
  {
    fat32_hit_t edhit;
    uint32_t    saved = loc->v.root_cluster;

    loc->v.root_cluster = dirhit.cluster;
    r = fat32_resolve(fd, &loc->v, entries83, entrieslfn, 1, &edhit);
    loc->v.root_cluster = saved;
    if(r <= 0) {
      return r < 0 ? -1 : 0;
    }
    n = fat32_list_dir(fd, &loc->v, edhit.cluster, listed, 40);
    if(n < 0) {
      return -1;
    }
    for(i = 0; i < n && loc->nentries < 16; i++) {
      if(listed[i].hit.attr & 0x10) {
        continue;
      }
      if(!sb_name_is_conf(&listed[i])) {
        continue;
      }
      {
        int idx = loc->nentries;
        const char *nm = listed[i].lfn[0] ? listed[i].lfn : listed[i].name83;
        char       *content = NULL;
        uint32_t   *chain = NULL;
        uint32_t    nch = 0;

        /* display name: LFN as-is; 8.3 rendered as NAME.EXT */
        if(listed[i].lfn[0]) {
          snprintf(loc->entries[idx].filename,
                   sizeof(loc->entries[idx].filename), "%s", nm);
        } else {
          char   base[9], ext[4];
          size_t bl = 8;

          while(bl > 0 && listed[i].name83[bl - 1] == ' ') {
            bl--;
          }
          memcpy(base, listed[i].name83, bl);
          base[bl] = '\0';
          {
            size_t el = 3;

            while(el > 0 && listed[i].name83[8 + el - 1] == ' ') {
              el--;
            }
            memcpy(ext, listed[i].name83 + 8, el);
            ext[el] = '\0';
          }
          if(ext[0]) {
            snprintf(loc->entries[idx].filename,
                     sizeof(loc->entries[idx].filename), "%s.%s", base,
                     ext);
          } else {
            snprintf(loc->entries[idx].filename,
                     sizeof(loc->entries[idx].filename), "%s", base);
          }
        }
        loc->entries[idx].hit = listed[i].hit;
        if(fat32_read_file(fd, &loc->v, &listed[i].hit, &content, &chain,
                           &nch) != 0) {
          return -1;
        }
        loc->entries[idx].content = content;
        loc->entries[idx].size    = listed[i].hit.size;
        loc->entries[idx].chain   = chain;
        loc->entries[idx].nch     = nch;
        loc->nentries++;
      }
    }
  }
  return loc->nentries > 0 ? 1 : 0;
}

/* Parse one systemd-boot entry/config line value. */
static void
sb_line_value(const char *content, size_t size, const char *key,
              char *out, size_t outsz) {
  size_t ls = 0;
  size_t klen = strlen(key);

  out[0] = '\0';
  while(ls < size) {
    size_t      le = ls, line_end;
    const char *p;

    while(le < size && content[le] != '\n') {
      le++;
    }
    line_end = le;
    if(line_end > ls && content[line_end - 1] == '\r') {
      line_end--;
    }
    p = grub_skip_ws(content + ls, content + line_end);
    if((size_t)(content + line_end - p) > klen &&
       !memcmp(p, key, klen) &&
       (p[klen] == ' ' || p[klen] == '\t')) {
      const char *v = grub_skip_ws(p + klen, content + line_end);
      size_t      vl = (size_t)(content + line_end - v);

      /* Truncate-copy (never blank): over-long values (Dakota
       * options ~950 chars) still display their head. */
      if(vl >= outsz) {
        vl = outsz - 1;
      }
      memcpy(out, v, vl);
      out[vl] = '\0';
      return;
    }
    ls = le + 1;
  }
}

/* Append params to the options line of one entry file.
 * 1 changed, 0 unchanged, -1 error. */
static int
sb_transform_entry(const char *content, size_t size, const char *append,
                   char **out, size_t *outsize) {
  dyn_buf_t   d = {0};
  size_t      ls = 0;
  int         changed = 0;
  size_t      alen = strlen(append);

  *out     = NULL;
  *outsize = 0;
  while(ls < size) {
    size_t      le = ls, line_end;
    const char *p;
    int         is_opts = 0;

    while(le < size && content[le] != '\n') {
      le++;
    }
    line_end = le;
    if(line_end > ls && content[line_end - 1] == '\r') {
      line_end--;
    }
    p = grub_skip_ws(content + ls, content + line_end);
    if(grub_is_cmd(p, content + line_end, "options")) {
      is_opts = 1;
    }
    if(is_opts && alen > 0) {
      int already = 0;

      for(size_t k = ls; k + alen <= line_end && !already; k++) {
        if(!memcmp(content + k, append, alen)) {
          already = 1;
        }
      }
      if(!already) {
        if(dyn_putn(&d, content + ls, line_end - ls) != 0 ||
           dyn_putn(&d, " ", 1) != 0 || dyn_putn(&d, append, alen) != 0) {
          free(d.buf);
          return -1;
        }
        changed = 1;
        goto sb_next;
      }
    }
    if(dyn_putn(&d, content + ls, line_end - ls) != 0) {
      free(d.buf);
      return -1;
    }
  sb_next:
    if(le < size && dyn_putn(&d, "\n", 1) != 0) {
      free(d.buf);
      return -1;
    }
    ls = le + 1;
  }
  if(!changed) {
    free(d.buf);
    return 0;
  }
  *out     = d.buf;
  *outsize = d.len;
  return 1;
}

/* Rewrite/insert default+timeout in loader.conf content. */
static int
sb_transform_loader(const char *content, size_t size, const image_opts_t *opts,
                    const char *default_name, char **out, size_t *outsize) {
  dyn_buf_t   d = {0};
  size_t      ls = 0;
  int         changed = 0, have_def = 0, have_to = 0;
  char        header[256];
  size_t      hlen = 0;

  *out     = NULL;
  *outsize = 0;
  if(opts->grub_timeout >= 0) {
    hlen += (size_t)snprintf(header + hlen, sizeof(header) - hlen,
                             "timeout %d\n", opts->grub_timeout);
  }
  if(opts->grub_default >= 0 && default_name) {
    hlen += (size_t)snprintf(header + hlen, sizeof(header) - hlen,
                             "default %s\n", default_name);
  }
  while(ls < size) {
    size_t      le = ls, line_end;
    const char *p;
    int         replaced = 0;

    while(le < size && content[le] != '\n') {
      le++;
    }
    line_end = le;
    if(line_end > ls && content[line_end - 1] == '\r') {
      line_end--;
    }
    p = grub_skip_ws(content + ls, content + line_end);
    if(opts->grub_timeout >= 0 &&
       grub_is_cmd(p, content + line_end, "timeout")) {
      char repl[64];
      int  rn = snprintf(repl, sizeof(repl), "timeout %d",
                         opts->grub_timeout);

      if(dyn_putn(&d, repl, (size_t)rn) != 0) {
        free(d.buf);
        return -1;
      }
      changed  = 1;
      have_to  = 1;
      replaced = 1;
    } else if(opts->grub_default >= 0 && default_name &&
              grub_is_cmd(p, content + line_end, "default")) {
      char repl[192];
      int  rn = snprintf(repl, sizeof(repl), "default %s", default_name);

      if(dyn_putn(&d, repl, (size_t)rn) != 0) {
        free(d.buf);
        return -1;
      }
      changed  = 1;
      have_def = 1;
      replaced = 1;
    }
    if(!replaced &&
       dyn_putn(&d, content + ls, line_end - ls) != 0) {
      free(d.buf);
      return -1;
    }
    if(le < size && dyn_putn(&d, "\n", 1) != 0) {
      free(d.buf);
      return -1;
    }
    ls = le + 1;
  }
  if((opts->grub_timeout >= 0 && !have_to) ||
     (opts->grub_default >= 0 && default_name && !have_def)) {
    dyn_buf_t nd = {0};

    if(dyn_putn(&nd, header, hlen) != 0 ||
       dyn_putn(&nd, d.buf ? d.buf : "", d.len) != 0) {
      free(d.buf);
      free(nd.buf);
      return -1;
    }
    free(d.buf);
    d       = nd;
    changed = 1;
  }
  if(!changed) {
    free(d.buf);
    return 0;
  }
  *out     = d.buf;
  *outsize = d.len;
  return 1;
}

/* Apply edits to a systemd-boot ESP. 1 = handled (edited or
 * failed), 0 = no systemd-boot config on this volume. */
static int
sb_try_edit(image_patchset_t *ps, int fd, uint64_t part_off,
            const unsigned char *bs, const image_opts_t *opts) {
  sb_loc_t loc;
  int      r = sb_locate(fd, part_off, bs, &loc);
  int      i;

  if(r == 0) {
    return 0;
  }
  if(r < 0) {
    ps->grub_failed = 1;
    patch_note(ps, "boot edit failed: cannot read systemd-boot config at +%llu",
               (unsigned long long)part_off);
    sb_loc_free(&loc);
    return 1;
  }

  for(i = 0; i < loc.nentries; i++) {
    char   append[768];
    char   ep[512];
    size_t alen = 0;
    char  *edited = NULL;
    size_t edited_size = 0;
    int    tr, pr;

    append[0] = '\0';
    if(opts->grub_params[0]) {
      size_t pl = strlen(opts->grub_params);

      if(pl >= sizeof(append)) {
        pl = sizeof(append) - 1;
      }
      memcpy(append, opts->grub_params, pl);
      append[pl] = '\0';
      alen       = pl;
    }
    grub_entry_param_for(opts->grub_entry_params, i, ep, sizeof(ep));
    if(ep[0]) {
      size_t pl = strlen(ep);

      if(alen > 0 && alen + 1 < sizeof(append)) {
        append[alen++] = ' ';
      }
      if(alen + pl >= sizeof(append)) {
        pl = sizeof(append) - alen - 1;
      }
      memcpy(append + alen, ep, pl);
      alen += pl;
      append[alen] = '\0';
    }
    if(!append[0]) {
      continue;
    }
    tr = sb_transform_entry(loc.entries[i].content, loc.entries[i].size,
                            append, &edited, &edited_size);
    if(tr < 0) {
      ps->grub_failed = 1;
      patch_note(ps, "boot edit failed: out of memory at +%llu",
                 (unsigned long long)part_off);
      sb_loc_free(&loc);
      return 1;
    }
    if(tr == 0) {
      continue;
    }
    pr = boot_patch_file(ps, &loc.v, &loc.entries[i].hit,
                         loc.entries[i].chain, loc.entries[i].nch, edited,
                         edited_size);
    free(edited);
    if(pr == 0) {
      ps->grub_failed = 1;
      patch_note(ps,
                 "boot edit refused: edited %s does not fit its "
                 "allocated clusters; not edited",
                 loc.entries[i].filename);
      sb_loc_free(&loc);
      return 1;
    }
    if(pr < 0) {
      ps->grub_failed = 1;
      patch_note(ps, "boot edit failed: patch table full at +%llu",
                 (unsigned long long)part_off);
      sb_loc_free(&loc);
      return 1;
    }
    ps->grub_edited = 1;
    patch_note(ps, "systemd-boot options += '%s' in %s at +%llu", append,
               loc.entries[i].filename, (unsigned long long)part_off);
  }

  if(loc.has_loader &&
     (opts->grub_default >= 0 || opts->grub_timeout >= 0)) {
    const char *dfltname = NULL;
    char       *edited = NULL;
    size_t      edited_size = 0;
    int         tr, pr;

    if(opts->grub_default >= 0) {
      if(opts->grub_default >= loc.nentries) {
        ps->grub_failed = 1;
        patch_note(ps, "boot edit refused: default entry %d out of range",
                   opts->grub_default);
        sb_loc_free(&loc);
        return 1;
      }
      dfltname = loc.entries[opts->grub_default].filename;
    }
    tr = sb_transform_loader(loc.loader_content, loc.loader_size, opts,
                             dfltname, &edited, &edited_size);
    if(tr < 0) {
      ps->grub_failed = 1;
      patch_note(ps, "boot edit failed: out of memory (loader.conf)");
      sb_loc_free(&loc);
      return 1;
    }
    if(tr > 0) {
      pr = boot_patch_file(ps, &loc.v, &loc.loader_hit, loc.loader_chain,
                           loc.loader_nch, edited, edited_size);
      free(edited);
      if(pr == 0) {
        ps->grub_failed = 1;
        patch_note(ps,
                   "boot edit refused: edited loader.conf does not fit; "
                   "not edited");
        sb_loc_free(&loc);
        return 1;
      }
      if(pr < 0) {
        ps->grub_failed = 1;
        patch_note(ps, "boot edit failed: patch table full (loader.conf)");
        sb_loc_free(&loc);
        return 1;
      }
      ps->grub_edited = 1;
      patch_note(ps, "systemd-boot loader.conf updated at +%llu",
                 (unsigned long long)part_off);
    }
  }

  if((opts->grub_default >= 0 || opts->grub_timeout >= 0) &&
     !loc.has_loader) {
    patch_note(ps,
               "note: no loader.conf on this ESP; default/timeout "
               "were not applied");
    if(!ps->grub_edited && !ps->grub_failed) {
      ps->grub_failed = 1;
    }
  } else if(!ps->grub_failed && !ps->grub_edited) {
    /* Config found and everything requested is already in
     * effect: that is success, not refusal (mirrors GRUB). */
    ps->grub_edited = 1;
    patch_note(ps, "boot settings already present in systemd-boot "
                   "config at +%llu",
               (unsigned long long)part_off);
  }

  sb_loc_free(&loc);
  return 1;
}

/* Apply GRUB edits to one FAT32 volume at flash-patch time. */
static void
grub_try_edit_fat32(image_patchset_t *ps, int fd, uint64_t part_off,
                    const unsigned char *bs, const image_opts_t *opts) {
  grub_loc_t loc;
  int        r = grub_locate(fd, part_off, bs, &loc);
  char      *edited = NULL;
  size_t     edited_size = 0;
  int        tr;

  if(r == 0) {
    (void)sb_try_edit(ps, fd, part_off, bs, opts);
    return;
  }
  if(r < 0) {
    ps->grub_failed = 1;
    patch_note(ps, "GRUB edit failed: cannot read grub.cfg at +%llu",
               (unsigned long long)part_off);
    grub_loc_free(&loc);
    return;
  }

  tr = grub_transform(loc.content, loc.size, opts, &edited, &edited_size);
  if(tr < 0) {
    ps->grub_failed = 1;
    patch_note(ps, "GRUB edit failed: out of memory at +%llu",
               (unsigned long long)part_off);
    grub_loc_free(&loc);
    return;
  }
  if(tr == 0) {
    patch_note(ps, "GRUB settings already present in %s at +%llu",
               grub_candpath[loc.cand_idx],
               (unsigned long long)part_off);
    ps->grub_edited = 1;
    grub_loc_free(&loc);
    return;
  }
  {
    size_t cap = (size_t)loc.nch * loc.v.spc * loc.v.bps;

    if(edited_size > cap) {
      ps->grub_failed = 1;
      patch_note(ps,
                 "GRUB edit refused: edited %s needs %llu bytes but "
                 "only %llu are allocated; not edited",
                 grub_candpath[loc.cand_idx],
                 (unsigned long long)edited_size,
                 (unsigned long long)cap);
      free(edited);
      grub_loc_free(&loc);
      return;
    }
  }
  {
    size_t done = 0;
    int    failed = 0;
    uint32_t i;

    for(i = 0; i < loc.nch && done < edited_size; i++) {
      size_t want = (size_t)loc.v.spc * loc.v.bps;
      image_patch_t *pp;

      if(want > edited_size - done) {
        want = edited_size - done;
      }
      pp = patch_add(ps, fat32_cluster_off(&loc.v, loc.chain[i]),
                     (uint32_t)want, 0);
      if(!pp) {
        failed = 1;
        break;
      }
      memcpy(pp->data, edited + done, want);
      done += want;
    }
    if(!failed) {
      unsigned char szb[4];
      image_patch_t *pp;

      wr32(szb, (uint32_t)edited_size);
      pp = patch_add(ps, loc.hit.entry_off + 28, 4, 0);
      if(pp) {
        memcpy(pp->data, szb, 4);
      } else {
        failed = 1;
      }
    }
    if(failed) {
      ps->grub_failed = 1;
      patch_note(ps, "GRUB edit failed: patch table full at +%llu",
                 (unsigned long long)part_off);
    } else {
      ps->grub_edited = 1;
      patch_note(ps, "GRUB edited in %s at +%llu (%llu -> %llu bytes)",
                 grub_candpath[loc.cand_idx],
                 (unsigned long long)part_off,
                 (unsigned long long)loc.size,
                 (unsigned long long)edited_size);
    }
  }
  free(edited);
  grub_loc_free(&loc);
}

/* Try one volume for GRUB, then systemd-boot. 1 = filled out. */
static int
grub_scan_volume(int fd, uint64_t part_off, const unsigned char *bs,
                 grub_scan_t *out) {
  grub_loc_t loc;
  int        r = grub_locate(fd, part_off, bs, &loc);

  if(r > 0) {
    grub_parse_entries(loc.content, loc.size, out);
    out->found = 1;
    out->kind  = 1;
    snprintf(out->path, sizeof(out->path), "%s",
             grub_candpath[loc.cand_idx]);
    grub_loc_free(&loc);
    return 1;
  }
  if(r < 0) {
    grub_loc_free(&loc);
  }
  {
    sb_loc_t sb;
    int      sr = sb_locate(fd, part_off, bs, &sb);

    if(sr > 0) {
      char tbuf[128], dbuf[128];

      memset(out, 0, sizeof(*out));
      out->found   = 1;
      out->kind    = 2;
      out->timeout = -1;
      out->deflt   = -1;
      snprintf(out->path, sizeof(out->path), "/loader/entries");
      for(int i = 0; i < sb.nentries; i++) {
        grub_entry_t *ge = &out->entries[out->nentries];

        sb_line_value(sb.entries[i].content, sb.entries[i].size, "title",
                      ge->title, sizeof(ge->title));
        sb_line_value(sb.entries[i].content, sb.entries[i].size, "options",
                      ge->params, sizeof(ge->params));
        snprintf(ge->id, sizeof(ge->id), "%s", sb.entries[i].filename);
        out->nentries++;
      }
      if(sb.has_loader) {
        sb_line_value(sb.loader_content, sb.loader_size, "timeout", tbuf,
                      sizeof(tbuf));
        if(tbuf[0]) {
          out->timeout = atoi(tbuf);
        }
        sb_line_value(sb.loader_content, sb.loader_size, "default", dbuf,
                      sizeof(dbuf));
        if(dbuf[0]) {
          for(int i = 0; i < out->nentries; i++) {
            const char *fn = out->entries[i].id;
            size_t      fl = strlen(fn);
            int         stem_match =
                (fl > 5 && !strcasecmp(fn + fl - 5, ".conf") &&
                 strlen(dbuf) == fl - 5 &&
                 !strncasecmp(fn, dbuf, fl - 5)) ||
                !strcmp(dbuf, fn) || !strcmp(dbuf, out->entries[i].title);

            if(stem_match) {
              out->deflt = i;
              break;
            }
          }
        }
      }
      sb_loc_free(&sb);
      return 1;
    }
    if(sr < 0) {
      sb_loc_free(&sb);
    }
  }
  return 0;
}

/* Read-only scan used by the boot editor UI. */
int
image_grub_scan(int fd, uint64_t image_size, grub_scan_t *out, char *err,
                size_t errlen) {
  unsigned char mbr[512];
  gpt_t         g;
  int           have_mbr = 0;

  memset(out, 0, sizeof(*out));
  out->timeout = -1;
  out->deflt   = -1;
  if(err && errlen) {
    err[0] = '\0';
  }
  gpt_read(fd, image_size, &g);
  if(g.valid) {
    for(uint32_t i = 0; i < g.num; i++) {
      const unsigned char *e = g.entries + (size_t)i * g.esz;
      uint64_t             first = rd64(e + 32), last = rd64(e + 40);
      unsigned char        bs[512];

      /* Division bound: first * 512 below must not wrap (untrusted
       * entry LBA near 2^55 would read at a wrapped in-image offset). */
      if(!first || last < first || image_size < 512 ||
         first > (image_size - 512) / 512 ||
         memcmp(e, GPT_ESP_TYPE, 16) != 0) {
        continue;
      }
      if(read_at(fd, first * 512, bs, 512) != 0) {
        continue;
      }
      if(grub_scan_volume(fd, first * 512, bs, out)) {
        gpt_free(&g);
        return 1;
      }
    }
    gpt_free(&g);
    return 0;
  }
  if(image_size >= 512 && read_at(fd, 0, mbr, 512) == 0) {
    have_mbr = (mbr[510] == 0x55 && mbr[511] == 0xAA);
  }
  if(have_mbr) {
    for(int i = 0; i < 4; i++) {
      const unsigned char *e = mbr + 446 + i * 16;
      uint32_t             st = rd32(e + 8), sz = rd32(e + 12);
      unsigned char        bs[512];

      if(!e[4] || !sz) {
        continue;
      }
      if(read_at(fd, (uint64_t)st * 512, bs, 512) != 0) {
        continue;
      }
      if(grub_scan_volume(fd, (uint64_t)st * 512, bs, out)) {
        return 1;
      }
    }
  }
  {
    unsigned char bs[512];

    if(image_size >= 512 && read_at(fd, 0, bs, 512) == 0 &&
       grub_scan_volume(fd, 0, bs, out)) {
      return 1;
    }
  }
  return 0;
}

/* Detect the filesystem that starts at part_off and, when patching is
 * enabled, rewrite its volume serial / UUID. Returns an IMAGE_FS_* bit. */
static int
detect_and_patch_fs(image_patchset_t *ps, int fd, uint64_t part_off,
                    uint64_t part_size, int uuid_mode,
                    const unsigned char *guid, uint32_t part_index,
                    rng_t *rng, const image_opts_t *gopts) {
  unsigned char bs[512];
  int           patch = (uuid_mode != IMAGE_UUID_KEEP);

  if(part_size < 512 || read_at(fd, part_off, bs, 512) != 0) {
    return IMAGE_FS_NONE;
  }

  /* --- ISO9660 (pure image: no serial to change) --- */
  {
    unsigned char pvd[8];
    if(part_off == 0 && part_size > 0x8008 &&
       read_at(fd, 0x8001, pvd, 8) == 0 && !memcmp(pvd, "CD001", 5)) {
      patch_note(ps, "ISO9660 volume detected (no rewritable UUID)");
      return IMAGE_FS_ISO;
    }
  }

  /* --- exFAT --- */
  if(!memcmp(bs + 3, "EXFAT   ", 8)) {
    uint32_t shift = bs[108];
    uint32_t bps   = (shift >= 9 && shift <= 12) ? (512u << (shift - 9)) : 512;

    ps->fs_kind |= IMAGE_FS_EXFAT;
    patch_note(ps, "exFAT volume at +%llu", (unsigned long long)part_off);
    if(!patch || bps > 4096) {
      return IMAGE_FS_EXFAT;
    }

    unsigned char *boot = malloc(bps);
    if(!boot || read_at(fd, part_off, boot, bps) != 0) {
      free(boot);
      return IMAGE_FS_EXFAT;
    }

    unsigned char serial[4];
    if(uuid_mode == IMAGE_UUID_CUSTOM) { unsigned char derived[16]; guid_derive_fs(guid, part_index, derived); memcpy(serial, derived, 4); } else rng_bytes(rng, serial, 4);
    memcpy(boot + 100, serial, 4);
    note_serial(ps, "exFAT volume serial", serial, 4);

    image_patch_t *p = patch_add(ps, part_off, bps, 0);
    if(p) {
      memcpy(p->data, boot, bps);
    }

    unsigned char *region = malloc(11 * (size_t)bps);
    if(region && read_at(fd, part_off, region, 11 * (size_t)bps) == 0) {
      memcpy(region, boot, bps);
      uint32_t       ck = exfat_checksum(region, 11 * (size_t)bps);
      image_patch_t *pc = patch_add(ps, part_off + 11 * (uint64_t)bps, bps, 0);
      if(pc) {
        for(uint32_t i = 0; i < bps; i += 4) {
          memcpy(pc->data + i, &ck, 4);
        }
      }
    }
    free(region);

    if(part_size >= (uint64_t)24 * bps) {
      unsigned char *bboot = malloc(bps);
      if(bboot && read_at(fd, part_off + 12 * (uint64_t)bps, bboot, bps) == 0 &&
         !memcmp(bboot + 3, "EXFAT   ", 8)) {
        memcpy(bboot + 100, serial, 4);
        image_patch_t *p2 = patch_add(ps, part_off + 12 * (uint64_t)bps, bps, 0);
        if(p2) {
          memcpy(p2->data, bboot, bps);
        }
        unsigned char *reg2 = malloc(11 * (size_t)bps);
        if(reg2 && read_at(fd, part_off + 12 * (uint64_t)bps, reg2,
                           11 * (size_t)bps) == 0) {
          memcpy(reg2, bboot, bps);
          uint32_t       ck = exfat_checksum(reg2, 11 * (size_t)bps);
          image_patch_t *pc =
              patch_add(ps, part_off + 23 * (uint64_t)bps, bps, 0);
          if(pc) {
            for(uint32_t i = 0; i < bps; i += 4) {
              memcpy(pc->data + i, &ck, 4);
            }
          }
        }
        free(reg2);
      }
      free(bboot);
    }

    free(boot);
    ps->fs_patched = 1;
    return IMAGE_FS_EXFAT;
  }

  /* --- NTFS --- */
  if(!memcmp(bs + 3, "NTFS    ", 8)) {
    ps->fs_kind |= IMAGE_FS_NTFS;
    patch_note(ps, "NTFS volume at +%llu", (unsigned long long)part_off);
    if(!patch) {
      return IMAGE_FS_NTFS;
    }

    unsigned char serial[8];
    if(uuid_mode == IMAGE_UUID_CUSTOM) {
      unsigned char derived[16];

      guid_derive_fs(guid, part_index, derived);
      memcpy(serial, derived, 8);
    } else {
      rng_bytes(rng, serial, 8);
    }
    memcpy(bs + 0x48, serial, 8);
    note_serial(ps, "NTFS volume serial", serial, 8);

    image_patch_t *p1 = patch_add(ps, part_off, 512, 0);
    if(p1) {
      memcpy(p1->data, bs, 512);
    }

    if(part_size >= 1024) {
      unsigned char  bb[512];
      uint64_t       back = part_off + part_size - 512;
      image_patch_t *p2;
      if(read_at(fd, back, bb, 512) == 0 && !memcmp(bb + 3, "NTFS    ", 8)) {
        memcpy(bb + 0x48, serial, 8);
        p2 = patch_add(ps, back, 512, 0);
        if(p2) {
          memcpy(p2->data, bb, 512);
        }
      }
    }
    ps->fs_patched = 1;
    return IMAGE_FS_NTFS;
  }

  /* --- FAT12/16/32 --- */
  {
    uint32_t bps = rd16(bs + 11);

    uint32_t spc = bs[13];
    uint32_t rsv = rd16(bs + 14);
    uint32_t nf  = bs[16];
    uint32_t t16 = rd16(bs + 19);
    uint32_t t32 = rd32(bs + 32);
    uint32_t f16 = rd16(bs + 22);
    uint32_t f32 = rd32(bs + 36);

    int fat_ok = bs[510] == 0x55 && bs[511] == 0xAA &&
                 (bps == 512 || bps == 1024 || bps == 2048 || bps == 4096) &&
                 is_pow2(spc) && spc <= 128 && rsv > 0 && nf >= 1 && nf <= 4 &&
                 ((t16 && f16) || (t32 && f32));


    if(fat_ok) {
      ps->fs_kind |= IMAGE_FS_FAT;
      int is32 = !f16;
      patch_note(ps, "%s volume at +%llu", is32 ? "FAT32" : "FAT",
                 (unsigned long long)part_off);

      if(patch) {
        unsigned char serial[4];
        if(uuid_mode == IMAGE_UUID_CUSTOM) { unsigned char derived[16]; guid_derive_fs(guid, part_index, derived); memcpy(serial, derived, 4); } else rng_bytes(rng, serial, 4);
        memcpy(bs + (is32 ? 67 : 39), serial, 4);
        note_serial(ps, is32 ? "FAT32 volume serial" : "FAT volume serial",
                    serial, 4);

        image_patch_t *p1 = patch_add(ps, part_off, 512, 0);
        if(p1) {
          memcpy(p1->data, bs, 512);
        }

        if(is32) {
          uint32_t backup = bs[50];
          if(backup && part_size >= (uint64_t)(backup + 1) * 512) {
            unsigned char  bb[512];
            image_patch_t *p2;
            if(read_at(fd, part_off + backup * 512, bb, 512) == 0) {
              memcpy(bb + 67, serial, 4);
              p2 = patch_add(ps, part_off + backup * 512, 512, 0);
              if(p2) {
                memcpy(p2->data, bb, 512);
              }
            }
          }
        }
        ps->fs_patched = 1;
      }
      if(is32 && gopts && grub_edits_requested(gopts)) {
        grub_try_edit_fat32(ps, fd, part_off, bs, gopts);
      }
      return IMAGE_FS_FAT;
    }
  }

  /* --- ext2/3/4 --- */
  {
    unsigned char sb[2];
    if(part_size >= 2048 && read_at(fd, part_off + 1024 + 0x38, sb, 2) == 0 &&
       sb[0] == 0xEF && sb[1] == 0x53) {
      ps->fs_kind |= IMAGE_FS_EXT;
      patch_note(ps, "ext2/3/4 volume at +%llu",
                 (unsigned long long)part_off);

      if(patch) {
        unsigned char feat[4];
        if(read_at(fd, part_off + 1024 + 0x60, feat, 4) == 0 &&
           (rd32(feat) & 0x200u)) {
          patch_note(ps, "ext4 metadata_csum: UUID left unchanged");
        } else {
          unsigned char  u[16];
          if(uuid_mode == IMAGE_UUID_CUSTOM) {
            guid_derive_fs(guid, part_index, u);
          } else {
            rng_bytes(rng, u, 16);
          }
          image_patch_t *p = patch_add(ps, part_off + 1024 + 0x68, 16, 0);
          if(p) {
            memcpy(p->data, u, 16);
          }
          char txt[40];
          guid_to_text(u, txt, sizeof(txt));
          patch_note(ps, "ext UUID -> %s", txt);
          ps->fs_patched = 1;
        }
      }
      return IMAGE_FS_EXT;
    }
  }

  return IMAGE_FS_NONE;
}

/* ------------------------------------------------------------------ */
/* partition table handling                                            */
/* ------------------------------------------------------------------ */

static uint64_t
align_up_1m(uint64_t v) {
  return (v + 0xFFFFF) & ~(uint64_t)0xFFFFF;
}

/* Grow the GPT so its backup lands at the real end of the drive, rewrite
 * IDs and optionally add a hidden "Microsoft Reserved" entry covering the
 * leftover space. */
static const unsigned char GPT_MSBASIC_TYPE[16] = {
    0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44,
    0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7};

/* Does this GPT entry look like a FAT volume (ESP/MS-basic type
 * and a plausible FAT boot sector)?  Used only for the opt-in
 * FAT-partition removal. */
static int
gpt_entry_is_fat(int fd, const unsigned char *e, uint64_t image_size) {
  uint64_t      first = rd64(e + 32);
  uint64_t      last  = rd64(e + 40);
  unsigned char bs[512];
  uint32_t      bps, spc, rsv, nf, t16, t32, f16, f32;

  /* Division bound before first * 512 (see gpt_read): a wrapping
   * first LBA must not probe a boot sector at a wrapped offset. */
  if(!first || last < first || image_size < 512 ||
     first > (image_size - 512) / 512) {
    return 0;
  }
  if(memcmp(e, GPT_ESP_TYPE, 16) != 0 &&
     memcmp(e, GPT_MSBASIC_TYPE, 16) != 0) {
    return 0;
  }
  if(read_at(fd, first * 512, bs, 512) != 0) {
    return 0;
  }
  bps = rd16(bs + 11);
  spc = bs[13];
  rsv = rd16(bs + 14);
  nf  = bs[16];
  t16 = rd16(bs + 19);
  t32 = rd32(bs + 32);
  f16 = rd16(bs + 22);
  f32 = rd32(bs + 36);
  return bs[510] == 0x55 && bs[511] == 0xAA &&
         (bps == 512 || bps == 1024 || bps == 2048 || bps == 4096) &&
         spc && !(spc & (spc - 1)) && spc <= 128 && rsv > 0 && nf >= 1 &&
         nf <= 4 && ((t16 && f16) || (t32 && f32));
}

/* Zero FAT entries in a copied GPT entry array when removal was
 * requested.  Volume bytes stay on disk; only the table entry
 * goes away.  Returns the count removed. */
static int
gpt_remove_fat_entries(image_patchset_t *ps, int fd, unsigned char *entries,
                       const gpt_t *g) {
  int removed = 0;

  for(uint32_t i = 0; i < g->num; i++) {
    unsigned char *e    = entries + (size_t)i * g->esz;
    int            used = 0;

    for(int k = 0; k < 16; k++) {
      if(e[k]) {
        used = 1;
        break;
      }
    }
    if(used && gpt_entry_is_fat(fd, e, ps->image_size)) {
      patch_note(ps,
                 "removing FAT partition at LBA %llu from GPT (data "
                 "left in place; UEFI boot from this stick will "
                 "likely fail)",
                 (unsigned long long)rd64(e + 32));
      memset(e, 0, g->esz);
      removed++;
    }
  }
  return removed;
}

static int
gpt_grow_and_reserve(image_patchset_t *ps, int fd, const gpt_t *g,
                     uint64_t image_size, uint64_t device_size, int reserve,
                     uint64_t reserve_mb, int remove_fat, int uuid_mode,
                     const unsigned char *guid, rng_t *rng) {
  (void)guid;
  if(!g->valid || !g->backup_valid) {
    patch_note(ps, "GPT backup invalid/corrupt: not relocated");
    return -1;
  }
  if(image_size % 512 || device_size % 512 || device_size <= image_size) {
    return -1;
  }

  uint64_t image_sectors = image_size / 512;
  uint64_t device_last   = device_size / 512 - 1;
  uint64_t array_sectors = (g->entries_len + 511) / 512;

  if(device_last < array_sectors + 2) {
    return -1;
  }

  uint64_t new_b_entries = device_last - array_sectors;
  if(new_b_entries <= g->alt_lba + 1) {
    patch_note(ps, "drive only marginally larger: GPT left unchanged");
    return -1;
  }

  uint64_t last_usable = new_b_entries - 1;

  uint64_t max_end = image_sectors ? image_sectors - 1 : 0;
  for(uint32_t i = 0; i < g->num; i++) {
    const unsigned char *e = g->entries + (size_t)i * g->esz;
    int used = 0;
    for(int k = 0; k < 16; k++) {
      if(e[k]) {
        used = 1;
        break;
      }
    }
    if(!used) {
      continue;
    }
    uint64_t end = rd64(e + 40);

    /* A partition ending beyond the image is malformed; refusing to
     * relocate (caller falls back to in-place rewrite) also keeps
     * (max_end + 1) * 512 below from overflowing on a hostile end
     * LBA near 2^64. */
    if(end >= image_sectors) {
      patch_note(ps,
                 "GPT partition end LBA %llu beyond image: not relocated",
                 (unsigned long long)end);
      return -1;
    }
    if(end > max_end) {
      max_end = end;
    }
  }

  uint64_t start = align_up_1m((max_end + 1) * 512) / 512;
  if(start < image_sectors) {
    start = image_sectors;
  }
  if(start > last_usable) {
    patch_note(ps, "no room to relocate GPT onto the larger drive");
    return -1;
  }

  int free_slot = -1;
  for(uint32_t i = 0; i < g->num; i++) {
    const unsigned char *e = g->entries + (size_t)i * g->esz;
    int used = 0;
    for(int k = 0; k < 16; k++) {
      if(e[k]) {
        used = 1;
        break;
      }
    }
    if(!used) {
      free_slot = (int)i;
      break;
    }
  }

  unsigned char *entries = malloc(g->entries_len);
  unsigned char *hdr     = malloc(512);
  unsigned char *bhdr    = malloc(512);
  unsigned char *bents   = malloc(g->entries_len);
  if(!entries || !hdr || !bhdr || !bents) {
    free(entries);
    free(hdr);
    free(bhdr);
    free(bents);
    return -1;
  }

  memcpy(entries, g->entries, g->entries_len);
  memcpy(hdr, g->hdr, 512);

  if(remove_fat) {
    (void)gpt_remove_fat_entries(ps, fd, entries, g);
  }

  if(reserve && free_slot >= 0 && start <= last_usable) {
    unsigned char *e = entries + (size_t)free_slot * g->esz;
    memset(e, 0, g->esz);
    memcpy(e, GPT_MSR_TYPE, 16);
    unsigned char u[16];
    if(uuid_mode == IMAGE_UUID_CUSTOM) {
      guid_derive(guid, 1000, u);
    } else {
      rng_bytes(rng, u, 16);
    }
    memcpy(e + 16, u, 16);
    wr64(e + 32, start);
    {
      uint64_t r_end = last_usable;

      if(reserve_mb > 0) {
        uint64_t req   = reserve_mb * 2048ULL; /* 512B sectors/MiB */
        uint64_t avail = last_usable - start + 1;

        if(req < avail) {
          r_end = start + req - 1;
        } else if(req > avail) {
          patch_note(ps, "reserve capped to available %llu MiB",
                     (unsigned long long)(avail / 2048));
        }
      }
      wr64(e + 40, r_end);
      ps->reserve_used  = 1;
      ps->reserve_start = start * 512;
      ps->reserve_bytes = (r_end - start + 1) * 512;
    }

    char txt[40];
    guid_to_text(u, txt, sizeof(txt));
    patch_note(ps, "hidden reserved partition at +%llu MiB (%llu bytes, GUID %s)",
               (unsigned long long)(start * 512 / 1048576),
               (unsigned long long)ps->reserve_bytes, txt);
  } else if(reserve) {
    patch_note(ps, "no free GPT slot for a hidden partition");
  }

  /* ID rewrite */
  if(uuid_mode != IMAGE_UUID_KEEP) {
    unsigned char dg[16];
    if(uuid_mode == IMAGE_UUID_CUSTOM) {
      memcpy(dg, guid, 16);
    } else {
      rng_bytes(rng, dg, 16);
    }
    memcpy(hdr + 56, dg, 16);

    uint32_t pidx = 0;

    for(uint32_t i = 0; i < g->num; i++) {
      const unsigned char *e = entries + (size_t)i * g->esz;
      int used = 0;
      for(int k = 0; k < 16; k++) {
        if(e[k]) {
          used = 1;
          break;
        }
      }
      if(used) {
        unsigned char u[16];
        if(uuid_mode == IMAGE_UUID_CUSTOM) {
          guid_derive(guid, pidx, u);
        } else {
          rng_bytes(rng, u, 16);
        }
        pidx++;
        memcpy(entries + (size_t)i * g->esz + 16, u, 16);
      }
    }
    ps->fs_patched = 1;
    char txt[40];
    guid_to_text(dg, txt, sizeof(txt));
    patch_note(ps, "GPT disk GUID -> %s", txt);
  }

  uint32_t ecrc = crc32_buf(entries, g->entries_len);

  wr64(hdr + 32, device_last);
  wr64(hdr + 48, last_usable);
  wr32(hdr + 88, ecrc);
  gpt_header_crc(hdr);

  memcpy(bhdr, hdr, 512);
  wr64(bhdr + 24, device_last);
  wr64(bhdr + 32, 1);
  wr64(bhdr + 72, new_b_entries);
  gpt_header_crc(bhdr);

  memcpy(bents, entries, g->entries_len);

  /* the in-image backup GPT moves to the end of the drive */
  patch_add(ps, g->alt_lba * 512, 512, 1);
  patch_add(ps, g->b_entries_lba * 512, (uint32_t)g->entries_len, 1);

  image_patch_t *p;

  p = patch_add(ps, g->entries_lba * 512, (uint32_t)g->entries_len, 0);
  if(p) memcpy(p->data, entries, g->entries_len);
  p = patch_add(ps, 512, 512, 0);
  if(p) memcpy(p->data, hdr, 512);
  p = patch_add(ps, new_b_entries * 512, (uint32_t)g->entries_len, 0);
  if(p) memcpy(p->data, bents, g->entries_len);
  p = patch_add(ps, device_last * 512, 512, 0);
  if(p) memcpy(p->data, bhdr, 512);

  /* protective MBR: entry 0 now covers the whole drive */
  {
    unsigned char pm[512];
    if(read_at(fd, 0, pm, 512) == 0 && pm[510] == 0x55 && pm[511] == 0xAA) {
      image_patch_t *pmbr = patch_add(ps, 0, 512, 0);
      if(pmbr) {
        memcpy(pmbr->data, pm, 512);
        unsigned char *e = pmbr->data + 446;
        if(e[4] == 0xEE) {
          uint64_t span = device_last > 0xFFFFFFFFull
                              ? 0xFFFFFFFFull
                              : device_last;
          wr32(e + 12, (uint32_t)span);
        }
      }
    }
  }

  ps->gpt_grown          = 1;
  ps->gpt_new_backup_lba = device_last * 512;
  patch_note(ps, "GPT relocated: backup header now at end of drive (LBA %llu)",
             (unsigned long long)device_last);

  free(entries);
  free(hdr);
  free(bhdr);
  free(bents);
  return 1;
}

/* Rewrite the GPT disk GUID and used partition GUIDs in place, keeping
 * the primary and backup headers/entries at their existing LBAs.  Used
 * when the backup cannot (or need not) be relocated to a larger drive:
 * an exact-fit target, or a larger target where growing failed.  Only
 * called with a valid backup, so both copies are rewritten together.
 *
 * Header field ordering, both sides: set the side-specific MyLBA (24),
 * AlternateLBA (32) and PartitionEntryLBA (72), and the fresh entries
 * CRC (88), before recomputing that header's CRC (16) last.  The backup
 * header inherits the rewritten disk GUID and entries CRC from the
 * primary, then flips My/Alternate/entries to its own location. */
static int
gpt_rewrite_ids_in_place(image_patchset_t *ps, int fd, const gpt_t *g,
                         int uuid_mode, const unsigned char *guid,
                         rng_t *rng, int remove_fat) {
  if(!g->valid || !g->backup_valid) {
    return -1;
  }
  if(uuid_mode == IMAGE_UUID_KEEP && !remove_fat) {
    return -1;
  }

  unsigned char *ents = malloc(g->entries_len);
  unsigned char *h    = malloc(512);
  unsigned char *bh   = malloc(512);
  unsigned char *be   = malloc(g->entries_len);

  if(!ents || !h || !bh || !be) {
    free(ents);
    free(h);
    free(bh);
    free(be);
    return -1;
  }

  memcpy(ents, g->entries, g->entries_len);
  memcpy(h, g->hdr, 512);

  int fat_removed = 0;

  if(remove_fat) {
    fat_removed = gpt_remove_fat_entries(ps, fd, ents, g);
  }

  unsigned char dg[16];

  memset(dg, 0, sizeof(dg));
  if(uuid_mode != IMAGE_UUID_KEEP) {
    if(uuid_mode == IMAGE_UUID_CUSTOM) {
      memcpy(dg, guid, 16);
    } else {
      rng_bytes(rng, dg, 16);
    }
    memcpy(h + 56, dg, 16);
  }

  uint32_t pidx = 0;

  for(uint32_t i = 0; i < g->num && uuid_mode != IMAGE_UUID_KEEP; i++) {
    const unsigned char *e = ents + (size_t)i * g->esz;
    int                  used = 0;
    for(int k = 0; k < 16; k++) {
      if(e[k]) {
        used = 1;
        break;
      }
    }
    if(used) {
      unsigned char u[16];
      if(uuid_mode == IMAGE_UUID_CUSTOM) {
        guid_derive(guid, pidx, u);
      } else {
        rng_bytes(rng, u, 16);
      }
      pidx++;
      memcpy(ents + (size_t)i * g->esz + 16, u, 16);
    }
  }

  uint32_t ecrc = crc32_buf(ents, g->entries_len);

  /* primary header: My=1, Alternate=backup, entries at their LBA */
  wr64(h + 24, 1);
  wr64(h + 32, g->alt_lba);
  wr64(h + 72, g->entries_lba);
  wr32(h + 88, ecrc);
  gpt_header_crc(h);

  /* backup header: My=backup, Alternate=1, entries at their LBA */
  memcpy(bh, h, 512);
  wr64(bh + 24, g->alt_lba);
  wr64(bh + 32, 1);
  wr64(bh + 72, g->b_entries_lba);
  gpt_header_crc(bh);
  memcpy(be, ents, g->entries_len);

  image_patch_t *p;
  p = patch_add(ps, g->entries_lba * 512, (uint32_t)g->entries_len, 0);
  if(p) memcpy(p->data, ents, g->entries_len);
  p = patch_add(ps, 512, 512, 0);
  if(p) memcpy(p->data, h, 512);
  p = patch_add(ps, g->b_entries_lba * 512, (uint32_t)g->entries_len, 0);
  if(p) memcpy(p->data, be, g->entries_len);
  p = patch_add(ps, g->alt_lba * 512, 512, 0);
  if(p) memcpy(p->data, bh, 512);

  ps->fs_patched = 1;
  if(uuid_mode != IMAGE_UUID_KEEP) {
    char txt[40];

    guid_to_text(dg, txt, sizeof(txt));
    patch_note(ps, "GPT disk GUID -> %s (in place, drive not larger)", txt);
  } else if(fat_removed > 0) {
    patch_note(ps, "GPT disk GUID kept; %d FAT partition(s) removed "
                   "(in place)",
               fat_removed);
  }

  free(ents);
  free(h);
  free(bh);
  free(be);
  return 1;
}

/* ------------------------------------------------------------------ */
/* source format recognition (read-only)                               */
/* ------------------------------------------------------------------ */

#define PROBE_HEAD 512

static void
probe_err(char *err, size_t errlen, const char *fmt, ...) {
  va_list ap;

  if(!err || !errlen) {
    return;
  }
  va_start(ap, fmt);
  vsnprintf(err, errlen, fmt, ap);
  va_end(ap);
}

static int
read_prefix(int fd, void *buf, size_t len, size_t *got) {
  unsigned char *p = buf;
  size_t         total = 0;

  if(lseek(fd, 0, SEEK_SET) < 0) {
    return -1;
  }
  while(total < len) {
    ssize_t n = read(fd, p + total, len - total);
    if(n < 0 && errno == EINTR) {
      continue;
    }
    if(n < 0) {
      return -1;
    }
    if(n == 0) {
      break;
    }
    total += (size_t)n;
  }
  *got = total;
  return 0;
}

static int
has_magic(const unsigned char *h, size_t n, size_t off, const void *magic,
          size_t mlen) {
  return n >= off + mlen && !memcmp(h + off, magic, mlen);
}

/* Return a short format name for a known compressed/archive prefix, or
 * NULL.  This is deliberately based on bytes, not the file name. */
static const char *
probe_compressed_prefix(const unsigned char *h, size_t n) {
  static const unsigned char xz[6]   = {0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00};
  static const unsigned char gz[2]   = {0x1F, 0x8B};
  static const unsigned char lzw[2]  = {0x1F, 0x9D};
  static const unsigned char zstd[4] = {0x28, 0xB5, 0x2F, 0xFD};
  static const unsigned char lz4[4]  = {0x04, 0x22, 0x4D, 0x18};
  static const unsigned char lzma[3] = {0x5D, 0x00, 0x00};
  static const unsigned char sevenz[6] = {0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C};
  static const unsigned char zip1[4] = {'P', 'K', 0x03, 0x04};
  static const unsigned char zip2[4] = {'P', 'K', 0x05, 0x06};
  static const unsigned char zip3[4] = {'P', 'K', 0x07, 0x08};
  static const unsigned char rar[5]  = {'R', 'a', 'r', '!', 0x1A};
  static const unsigned char cab[4]  = {'M', 'S', 'C', 'F'};
  static const unsigned char ar[8]   = {'!', '<', 'a', 'r', 'c', 'h', '>', '\n'};
  static const unsigned char lzop[9] = {0x89, 'L', 'Z', 'O', 0x00,
                                        0x0D, 0x0A, 0x1A, 0x0A};

  if(has_magic(h, n, 0, xz, sizeof(xz))) {
    return "xz";
  }
  if(has_magic(h, n, 0, sevenz, sizeof(sevenz))) {
    return "7z";
  }
  if(has_magic(h, n, 0, zstd, sizeof(zstd))) {
    return "zstd";
  }
  if(has_magic(h, n, 0, lz4, sizeof(lz4))) {
    return "lz4";
  }
  if(n >= 4 && h[0] >= 0x50 && h[0] <= 0x5F && h[1] == 0x2A && h[2] == 0x4D &&
     h[3] == 0x18) {
    return "lz4";
  }
  if(has_magic(h, n, 0, lzma, sizeof(lzma))) {
    return "lzma";
  }
  if(has_magic(h, n, 0, lzop, sizeof(lzop))) {
    return "lzop";
  }
  if(has_magic(h, n, 0, gz, sizeof(gz))) {
    return "gzip";
  }
  if(has_magic(h, n, 0, lzw, sizeof(lzw))) {
    return "compress";
  }
  if(n >= 4 && h[0] == 'B' && h[1] == 'z' && h[2] == 'h' && h[3] >= '1' &&
     h[3] <= '9') {
    return "bzip2";
  }
  if(has_magic(h, n, 0, zip1, sizeof(zip1)) ||
     has_magic(h, n, 0, zip2, sizeof(zip2)) ||
     has_magic(h, n, 0, zip3, sizeof(zip3))) {
    return "zip";
  }
  if(has_magic(h, n, 0, rar, sizeof(rar))) {
    return "rar";
  }
  if(has_magic(h, n, 0, cab, sizeof(cab))) {
    return "cab";
  }
  if(has_magic(h, n, 0, ar, sizeof(ar))) {
    return "ar/deb";
  }
  if(has_magic(h, n, 0, "070701", 6) || has_magic(h, n, 0, "070702", 6) ||
     has_magic(h, n, 0, "070707", 6)) {
    return "cpio";
  }
  if(has_magic(h, n, 257, "ustar", 5)) {
    return "tar";
  }
  return NULL;
}

static void
format_append(char *buf, size_t cap, const char *name) {
  size_t n = strlen(buf);

  if(n && n + 1 < cap) {
    buf[n++] = '+';
    buf[n]   = '\0';
  }
  if(n < cap - 1) {
    snprintf(buf + n, cap - n, "%s", name);
  }
}

static const char *
probe_fs_name(int kind) {
  if(kind & IMAGE_FS_FAT) {
    return "fat";
  }
  if(kind & IMAGE_FS_EXFAT) {
    return "exfat";
  }
  if(kind & IMAGE_FS_NTFS) {
    return "ntfs";
  }
  if(kind & IMAGE_FS_EXT) {
    return "ext";
  }
  if(kind & IMAGE_FS_ISO) {
    return "iso9660";
  }
  return "filesystem";
}

static int
probe_fat_boot(const unsigned char *bs, uint64_t size) {
  uint32_t bps, spc, rsv, nf, t16, t32, f16, f32;
  uint64_t total, fatsz;

  if(bs[0] != 0xEB && bs[0] != 0xE9) {
    return 0;
  }
  if(bs[510] != 0x55 || bs[511] != 0xAA) {
    return 0;
  }

  bps = rd16(bs + 11);
  spc = bs[13];
  rsv = rd16(bs + 14);
  nf  = bs[16];
  t16 = rd16(bs + 19);
  f16 = rd16(bs + 22);
  t32 = rd32(bs + 32);
  f32 = rd32(bs + 36);

  if(bps != 512 && bps != 1024 && bps != 2048 && bps != 4096) {
    return 0;
  }
  if(!is_pow2(spc) || spc > 128 || !rsv || nf < 1 || nf > 4) {
    return 0;
  }

  total = t16 ? t16 : t32;
  fatsz = f16 ? f16 : f32;
  if(!total || !fatsz) {
    return 0;
  }
  if(total > size / bps) {
    return 0;
  }
  if((uint64_t)rsv + (uint64_t)nf * fatsz > total) {
    return 0;
  }
  return 1;
}

static int
probe_exfat_boot(const unsigned char *bs, uint64_t size) {
  uint32_t shift, nf, fat_off, fat_len;
  uint64_t vol;

  if(memcmp(bs + 3, "EXFAT   ", 8) != 0 ||
     bs[510] != 0x55 || bs[511] != 0xAA) {
    return 0;
  }

  shift   = bs[108];
  nf      = bs[110];
  vol     = rd64(bs + 72);
  fat_off = rd32(bs + 80);
  fat_len = rd32(bs + 84);

  if(shift < 9 || shift > 12 || nf != 1 || !vol) {
    return 0;
  }
  if(vol > (size >> shift)) {
    return 0;
  }
  if(!fat_off || !fat_len || (uint64_t)fat_off + fat_len > vol) {
    return 0;
  }
  return 1;
}

static int
probe_ntfs_boot(const unsigned char *bs, uint64_t size) {
  uint32_t bps, spc;
  uint64_t total;

  if(memcmp(bs + 3, "NTFS    ", 8) != 0 ||
     bs[510] != 0x55 || bs[511] != 0xAA) {
    return 0;
  }

  bps   = rd16(bs + 11);
  spc   = bs[13];
  total = rd64(bs + 40);

  if(bps != 512 && bps != 1024 && bps != 2048 && bps != 4096) {
    return 0;
  }
  if(!is_pow2(spc) || spc > 128 || !total) {
    return 0;
  }
  if(total > size / bps) {
    return 0;
  }
  return 1;
}

static int
probe_ext_boot(int fd, uint64_t size) {
  unsigned char sb[1024];
  uint32_t      log;
  uint64_t      blocks, shift;

  if(size < 2048 || read_at(fd, 1024, sb, sizeof(sb)) != 0) {
    return 0;
  }
  if(sb[0x38] != 0xEF || sb[0x39] != 0x53) {
    return 0;
  }

  log = rd32(sb + 0x18);
  if(log > 6) {
    return 0;
  }
  blocks = rd32(sb + 0x04) | ((uint64_t)rd32(sb + 0x84) << 32);
  shift  = 10 + log;
  if(!blocks || blocks > (size >> shift)) {
    return 0;
  }
  return 1;
}

static int
probe_superfloppy(int fd, const unsigned char *bs, uint64_t size) {
  if(probe_fat_boot(bs, size)) {
    return IMAGE_FS_FAT;
  }
  if(probe_exfat_boot(bs, size)) {
    return IMAGE_FS_EXFAT;
  }
  if(probe_ntfs_boot(bs, size)) {
    return IMAGE_FS_NTFS;
  }
  if(probe_ext_boot(fd, size)) {
    return IMAGE_FS_EXT;
  }
  return IMAGE_FS_NONE;
}

static int
probe_iso9660(int fd, uint64_t size, unsigned *boot_evidence) {
  unsigned char pvd[2048];
  uint32_t      vol_le, vol_be, lbs_le, lbs_be;

  if(size < 17 * 2048ull || read_at(fd, 16 * 2048ull, pvd, sizeof(pvd)) != 0) {
    return 0;
  }
  if(pvd[0] != 1 || memcmp(pvd + 1, "CD001", 5) != 0 || pvd[6] != 1) {
    return 0;
  }

  vol_le = rd32(pvd + 80);
  vol_be = rd32(pvd + 84);
  lbs_le = rd32(pvd + 128);
  lbs_be = rd32(pvd + 132);

  if(!vol_le || vol_le != vol_be || vol_le < 17) {
    return 0;
  }
  if(lbs_le != 2048 || lbs_be != 2048) {
    return 0;
  }
  if((uint64_t)vol_le * 2048 > size) {
    return 0;
  }

  /* El Torito is a hint, never a boot pass. */
  if(size >= 18 * 2048ull) {
    unsigned char br[2048];

    if(read_at(fd, 17 * 2048ull, br, sizeof(br)) == 0 && br[0] == 0 &&
       memcmp(br + 1, "CD001", 5) == 0 && br[6] == 1 &&
       memcmp(br + 7, "EL TORITO SPECIFICATION", 23) == 0) {
      uint32_t cat = rd32(br + 71);

      if(cat && (uint64_t)cat * 2048 + 2048 <= size) {
        unsigned char c[2048];

        if(read_at(fd, (uint64_t)cat * 2048, c, sizeof(c)) == 0) {
          uint32_t sum = 0;

          for(int i = 0; i < 16; i++) {
            sum += rd16(c + i * 2);
          }
          if(c[0] == 1 && c[30] == 0x55 && c[31] == 0xAA &&
             (sum & 0xFFFFu) == 0) {
            *boot_evidence |= IMAGE_BOOT_ISO_ELTORITO;
          }
        }
      }
    }
  }
  return 1;
}

static int
probe_mbr_table(const unsigned char *h, uint64_t size, uint32_t *parts,
                unsigned *boot_evidence) {
  uint64_t sectors = (size + 511) / 512;
  uint32_t used    = 0;

  if(h[510] != 0x55 || h[511] != 0xAA) {
    return 0;
  }

  for(int i = 0; i < 4; i++) {
    const unsigned char *e = h + 446 + i * 16;
    unsigned char        type = e[4];
    uint32_t             start, len;

    if(!type) {
      continue;
    }
    if(type == 0xEE) {
      /* Protective MBR for GPT, handled with the GPT probe. */
      continue;
    }
    if(e[0] != 0 && e[0] != 0x80) {
      return 0;
    }

    start = rd32(e + 8);
    len   = rd32(e + 12);
    if(!len || start == 0 || (uint64_t)start + len > sectors) {
      return 0;
    }
    used++;
    if(e[0] == 0x80) {
      *boot_evidence |= IMAGE_BOOT_MBR_ACTIVE;
    }
  }

  if(!used) {
    return 0;
  }
  *parts = used;
  return 1;
}

static int
probe_protective_mbr(const unsigned char *h) {
  const unsigned char *e = h + 446;

  if(h[510] != 0x55 || h[511] != 0xAA || e[4] != 0xEE) {
    return 0;
  }
  return rd32(e + 8) == 1 && rd32(e + 12) > 0;
}

static int
probe_gpt(int fd, uint64_t size, const unsigned char *head, uint32_t *parts,
          unsigned *boot_evidence) {
  gpt_t    g;
  uint32_t used = 0;
  int      ok   = 0;

  gpt_read(fd, size, &g);
  if(g.valid && probe_protective_mbr(head)) {
    for(uint32_t i = 0; i < g.num; i++) {
      const unsigned char *e = g.entries + (size_t)i * g.esz;
      int                  nz = 0;

      for(int k = 0; k < 16; k++) {
        if(e[k]) {
          nz = 1;
          break;
        }
      }
      if(!nz) {
        continue;
      }
      used++;
      if(!memcmp(e, GPT_ESP_TYPE, 16)) {
        *boot_evidence |= IMAGE_BOOT_GPT_ESP;
      }
    }
    if(used) {
      ok    = 1;
      *parts = used;
    }
  }
  gpt_free(&g);
  return ok;
}

int
image_probe_fd(int fd, uint64_t image_size, image_probe_t *out, char *err,
               size_t errlen) {
  unsigned char head[PROBE_HEAD];
  size_t        want, got = 0;
  const char   *compressed;
  uint32_t      parts = 0;
  unsigned      boot  = 0;
  int           gpt, mbr, iso, fs;

  probe_err(err, errlen, "");
  if(!out) {
    probe_err(err, errlen, "missing probe result");
    return -1;
  }
  memset(out, 0, sizeof(*out));

  want = image_size < sizeof(head) ? (size_t)image_size : sizeof(head);
  memset(head, 0, sizeof(head));
  if(read_prefix(fd, head, want, &got) != 0 || got != want) {
    probe_err(err, errlen, "cannot read the start of the source");
    return -1;
  }

  compressed = probe_compressed_prefix(head, got);
  if(compressed) {
    out->compressed     = 1;
    out->boot_validated = 0;
    snprintf(out->compression, sizeof(out->compression), "%s", compressed);
    snprintf(out->format, sizeof(out->format), "compressed");
    snprintf(out->detail, sizeof(out->detail),
             "known %s-compressed/archive data at offset 0; not a raw disk image",
             compressed);
    return 0;
  }

  iso = probe_iso9660(fd, image_size, &boot);
  fs  = (got >= 512) ? probe_superfloppy(fd, head, image_size) : IMAGE_FS_NONE;
  mbr = (got >= 512) &&
        probe_mbr_table(head, image_size, &parts, &boot);
  gpt = (got >= 512) && probe_gpt(fd, image_size, head, &parts, &boot);

  if(gpt) {
    out->structures |= IMAGE_STRUCT_GPT;
  }
  if(mbr) {
    out->structures |= IMAGE_STRUCT_MBR;
  }
  if(iso) {
    out->structures |= IMAGE_STRUCT_ISO9660;
  }
  if(fs != IMAGE_FS_NONE) {
    out->structures |= IMAGE_STRUCT_FS;
  }

  out->boot_evidence  = boot;
  out->partitions     = (gpt || mbr) ? parts : 0;
  out->fs_kind        = fs;
  out->boot_validated = 0;

  if(gpt) {
    format_append(out->format, sizeof(out->format), "gpt");
  }
  if(mbr) {
    format_append(out->format, sizeof(out->format), "mbr");
  }
  if(iso) {
    format_append(out->format, sizeof(out->format), "iso9660");
  }
  if(fs != IMAGE_FS_NONE) {
    format_append(out->format, sizeof(out->format), probe_fs_name(fs));
  }

  if(!out->structures) {
    snprintf(out->format, sizeof(out->format), "unrecognized");
    snprintf(out->detail, sizeof(out->detail),
             "no recognized GPT/MBR partition table, ISO9660 volume, or "
             "filesystem boot sector");
  } else {
    snprintf(out->detail, sizeof(out->detail),
             "recognized %s structure (%u partition(s)); structure only, "
             "bootability is not validated",
             out->format, (unsigned)out->partitions);
  }
  return 0;
}

int
image_require_recovery_fd(int fd, uint64_t image_size, image_probe_t *out,
                          char *err, size_t errlen) {
  image_probe_t local;
  image_probe_t *p = out ? out : &local;
  int            rc;

  rc = image_probe_fd(fd, image_size, p, err, errlen);
  if(rc != 0) {
    return IMAGE_RECOVERY_IO;
  }
  if(p->compressed) {
    probe_err(err, errlen,
              "source is a %s-compressed/archive file, not a raw disk image; "
              "rejecting it for PC recovery",
              p->compression[0] ? p->compression : "known");
    return IMAGE_RECOVERY_COMPRESSED;
  }
  if(!p->structures) {
    probe_err(err, errlen,
              "source has no recognized disk or ISO9660 structure; rejecting "
              "it for PC recovery");
    return IMAGE_RECOVERY_UNRECOGNIZED;
  }
  probe_err(err, errlen, "");
  return IMAGE_RECOVERY_OK;
}

int
image_validate_pc_recovery_source(int fd, uint64_t image_size, char *err,
                                  size_t errlen) {
  return image_require_recovery_fd(fd, image_size, NULL, err, errlen) ==
                 IMAGE_RECOVERY_OK
             ? 0
             : -1;
}

/* ------------------------------------------------------------------ */
/* main entry                                                          */
/* ------------------------------------------------------------------ */

int
image_build_patches(int fd, uint64_t image_size, uint64_t device_size,
                    unsigned device_sector, const image_opts_t *opts,
                    image_patchset_t *ps, char *err, size_t errlen) {
  (void)device_sector;

  memset(ps, 0, sizeof(*ps));
  ps->image_size = image_size;

  rng_t r;
  uint64_t seed = now_ms() ^ ((uint64_t)getpid() << 32) ^ image_size;
  rng_seed(&r, seed, (uint64_t)(uintptr_t)fd);

  unsigned char mbr[512];
  int           have_mbr = 0;

  if(image_size >= 512 && read_at(fd, 0, mbr, 512) == 0) {
    have_mbr = (mbr[510] == 0x55 && mbr[511] == 0xAA);
  }

  patch_note(ps, "image: %llu bytes (%llu sectors)",
             (unsigned long long)image_size,
             (unsigned long long)((image_size + 511) / 512));

  gpt_t g;
  gpt_read(fd, image_size, &g);

  int is_gpt = g.valid;

  if(is_gpt) {
    ps->table_type = 2;
    gpt_note_parts(ps, &g);
    patch_note(ps, "GPT partition table, %u partition(s)", ps->n_parts);

    int want_uuid    = (opts->uuid_mode != IMAGE_UUID_KEEP);
    int want_changes = want_uuid || opts->fill_random ||
                       opts->reserve_hidden || opts->remove_fat;

    if(want_changes) {
      int handled = 0;
      if(device_size > image_size) {
        handled = gpt_grow_and_reserve(ps, fd, &g, image_size, device_size,
                                       opts->reserve_hidden,
                                       opts->reserve_mb, opts->remove_fat,
                                       opts->uuid_mode, opts->guid,
                                       &r) >= 0;
      }
      /* Relocation needs a larger target; ID rewriting does not.  On an
       * exact fit (or when growing failed) rewrite the GUIDs in place
       * instead of skipping them altogether. */
      if(!handled && (want_uuid || opts->remove_fat)) {
        if(g.backup_valid) {
          gpt_rewrite_ids_in_place(ps, fd, &g, opts->uuid_mode, opts->guid,
                                   &r, opts->remove_fat);
        } else {
          patch_note(ps, "GPT backup invalid/corrupt: GUIDs and FAT "
                         "removal left unchanged");
        }
      }
      if(!handled && opts->reserve_hidden) {
        patch_note(ps,
                   device_size <= image_size
                       ? "hidden reserve skipped: drive is not larger "
                         "than the image"
                       : "hidden reserve skipped: GPT could not be "
                         "relocated");
      }
    }
  } else if(have_mbr) {
    ps->table_type = 1;
    int      used      = 0;
    uint64_t max_end   = image_size / 512 ? image_size / 512 - 1 : 0;
    int      free_slot = -1;
    unsigned char mbr2[512];

    memcpy(mbr2, mbr, 512);

    for(int i = 0; i < 4; i++) {
      const unsigned char *e = mbr2 + 446 + i * 16;
      if(e[4]) {
        used++;
        uint64_t end = (uint64_t)rd32(e + 8) + rd32(e + 12) - 1;
        if(rd32(e + 12) && end > max_end) {
          max_end = end;
        }
      } else if(free_slot < 0) {
        free_slot = i;
      }
    }
    ps->n_parts = used;
    patch_note(ps, "MBR partition table, %u partition(s)", used);

    int  mbr_changed = 0;

    if(device_size > image_size && opts->reserve_hidden && free_slot >= 0) {
      uint64_t start = align_up_1m((max_end + 1) * 512) / 512;
      uint64_t dlast = device_size / 512 - 1;
      if(start < image_size / 512) {
        start = image_size / 512;
      }
      if(start <= dlast && (dlast - start + 1) <= 0xFFFFFFFFull) {
        unsigned char *e = mbr2 + 446 + free_slot * 16;
        memset(e, 0, 16);
        e[4] = 0x27; /* hidden partition type, not mountable */
        wr32(e + 8, (uint32_t)start);
        {
          uint64_t cnt = dlast - start + 1;

          if(opts->reserve_mb > 0 && cnt > opts->reserve_mb * 2048ULL) {
            cnt = opts->reserve_mb * 2048ULL;
          }
          wr32(e + 12, (uint32_t)cnt);
        }

        ps->reserve_used  = 1;
        ps->reserve_start = start * 512;
        ps->reserve_bytes = (uint64_t)rd32(e + 12) * 512;
        patch_note(ps, "hidden reserved partition at +%llu MiB (%llu bytes)",
                   (unsigned long long)(start * 512 / 1048576),
                   (unsigned long long)ps->reserve_bytes);
        mbr_changed = 1;
      }
    } else if(opts->reserve_hidden) {
      patch_note(ps,
                 device_size <= image_size
                     ? "hidden reserve skipped: drive is not larger "
                       "than the image"
                     : "hidden reserve skipped: no free MBR slot");
    }

    if(opts->remove_fat) {
      patch_note(ps, "FAT partition removal applies to GPT images "
                     "only (MBR layout left unchanged)");
    }

    if(opts->uuid_mode != IMAGE_UUID_KEEP) {
      unsigned char sig[4];
      if(opts->uuid_mode == IMAGE_UUID_CUSTOM) {
        sig[0] = opts->guid[0];
        sig[1] = opts->guid[1];
        sig[2] = opts->guid[2];
        sig[3] = opts->guid[3];
      } else {
        rng_bytes(&r, sig, 4);
      }
      memcpy(mbr2 + 440, sig, 4);
      char txt[16];
      snprintf(txt, sizeof(txt), "%02x%02x%02x%02x", sig[0], sig[1], sig[2],
               sig[3]);
      patch_note(ps, "MBR disk signature -> 0x%s", txt);
      ps->fs_patched = 1;
      mbr_changed    = 1;
    }

    if(mbr_changed) {
      image_patch_t *p = patch_add(ps, 0, 512, 0);
      if(p) {
        memcpy(p->data, mbr2, 512);
      }
    }
  } else {
    ps->table_type = 0;
    patch_note(ps, "no partition table (superfloppy / pure ISO)");
  }

  /* filesystem serial/UUID rewrites (and GRUB cmdline edits,
   * which are independent of UUID patching) */
  if(opts->uuid_mode != IMAGE_UUID_KEEP || grub_edits_requested(opts)) {
    if(is_gpt) {
      uint32_t fs_idx = 0;

      for(uint32_t i = 0; i < g.num; i++) {
        const unsigned char *e = g.entries + (size_t)i * g.esz;
        int used = 0;
        for(int k = 0; k < 16; k++) {
          if(e[k]) {
            used = 1;
            break;
          }
        }
        if(!used) {
          continue;
        }
        uint64_t s = rd64(e + 32), n = rd64(e + 40);

        /* Both LBAs must lie inside the image (checked by division)
         * before s * 512 / (n - s + 1) * 512: an offset pair near
         * 2^55 wraps both products back to in-image values and would
         * patch a filesystem at the wrapped offset. */
        if(n >= s && image_size >= 512 &&
           s <= (image_size - 512) / 512 && n <= (image_size - 512) / 512) {
          detect_and_patch_fs(ps, fd, s * 512, (n - s + 1) * 512,
                              opts->uuid_mode, opts->guid, fs_idx, &r,
                              opts);
          fs_idx++;
        }
      }
    } else if(ps->table_type == 1) {
      int parts = 0;
      for(int i = 0; i < 4; i++) {
        const unsigned char *e = mbr + 446 + i * 16;
        uint32_t st = rd32(e + 8), sz = rd32(e + 12);
        if(e[4] && sz) {
          parts++;
          detect_and_patch_fs(ps, fd, (uint64_t)st * 512, (uint64_t)sz * 512,
                              opts->uuid_mode, opts->guid,
                              (uint32_t)(parts - 1), &r,
                              opts);
        }
      }
      if(!parts) {
        /* superfloppy with a 0x55AA signature but no entries */
        detect_and_patch_fs(ps, fd, 0, image_size, opts->uuid_mode,
                            opts->guid, 0, &r, opts);
      }
    } else {
      detect_and_patch_fs(ps, fd, 0, image_size, opts->uuid_mode,
                          opts->guid, 0, &r, opts);
    }
  }

  /* ISO9660 marker (hybrid or pure) */
  if(image_size > 0x8008) {
    unsigned char pvd[8];
    if(read_at(fd, 0x8001, pvd, 8) == 0 && !memcmp(pvd, "CD001", 5)) {
      ps->fs_kind |= IMAGE_FS_ISO;
    }
  }

  if(grub_edits_requested(opts) && !ps->grub_edited &&
     !ps->grub_failed) {
    ps->grub_failed = 1;
    patch_note(ps,
               "no grub.cfg found in any FAT32 volume (UEFI ESP "
               "grub.cfg only; BIOS/ISO9660 grub.cfg is not edited)");
  }
  if(grub_edits_requested(opts) && ps->grub_failed) {
    if(errlen) {
      snprintf(err, errlen,
               "GRUB cmdline edit refused (see preview notes)");
    }
    gpt_free(&g);
    return -1;
  }

  gpt_free(&g);
  if(errlen) {
    err[0] = '\0';
  }
  return 0;
}
