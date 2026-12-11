/* PS5 Etcher - image analysis and ID/seal patch layer
 * Copyright (C) 2026
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include "image.h"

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
  if(g->entries_lba * 512 + g->entries_len > image_size) {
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

  if(g->alt_lba && g->alt_lba * 512 + 512 <= image_size) {
    if(read_at(fd, g->alt_lba * 512, g->bhdr, 512) == 0 &&
       !memcmp(g->bhdr, "EFI PART", 8) && rd64(g->bhdr + 24) == g->alt_lba) {
      g->b_entries_lba = rd64(g->bhdr + 72);
      if(g->b_entries_lba * 512 + g->entries_len <= image_size) {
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

/* Detect the filesystem that starts at part_off and, when patching is
 * enabled, rewrite its volume serial / UUID. Returns an IMAGE_FS_* bit. */
static int
detect_and_patch_fs(image_patchset_t *ps, int fd, uint64_t part_off,
                    uint64_t part_size, int uuid_mode,
                    const unsigned char *guid, uint32_t part_index,
                    rng_t *rng) {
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
static int
gpt_grow_and_reserve(image_patchset_t *ps, int fd, const gpt_t *g,
                     uint64_t image_size, uint64_t device_size, int reserve,
                     int uuid_mode, const unsigned char *guid, rng_t *rng) {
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
    wr64(e + 40, last_usable);

    ps->reserve_used  = 1;
    ps->reserve_start = start * 512;
    ps->reserve_bytes = (last_usable - start + 1) * 512;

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
gpt_rewrite_ids_in_place(image_patchset_t *ps, const gpt_t *g, int uuid_mode,
                         const unsigned char *guid, rng_t *rng) {
  if(!g->valid || !g->backup_valid || uuid_mode == IMAGE_UUID_KEEP) {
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

  unsigned char dg[16];
  if(uuid_mode == IMAGE_UUID_CUSTOM) {
    memcpy(dg, guid, 16);
  } else {
    rng_bytes(rng, dg, 16);
  }
  memcpy(h + 56, dg, 16);

  uint32_t pidx = 0;

  for(uint32_t i = 0; i < g->num; i++) {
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
  char txt[40];
  guid_to_text(dg, txt, sizeof(txt));
  patch_note(ps, "GPT disk GUID -> %s (in place, drive not larger)", txt);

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

static const unsigned char GPT_ESP_TYPE[16] = {
    0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11,
    0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B};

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
                       opts->reserve_hidden;

    if(want_changes) {
      int handled = 0;
      if(device_size > image_size) {
        handled = gpt_grow_and_reserve(ps, fd, &g, image_size, device_size,
                                       opts->reserve_hidden,
                                       opts->uuid_mode, opts->guid,
                                       &r) >= 0;
      }
      /* Relocation needs a larger target; ID rewriting does not.  On an
       * exact fit (or when growing failed) rewrite the GUIDs in place
       * instead of skipping them altogether. */
      if(!handled && want_uuid) {
        if(g.backup_valid) {
          gpt_rewrite_ids_in_place(ps, &g, opts->uuid_mode, opts->guid, &r);
        } else {
          patch_note(ps, "GPT backup invalid/corrupt: GUIDs left unchanged");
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
        wr32(e + 12, (uint32_t)(dlast - start + 1));

        ps->reserve_used  = 1;
        ps->reserve_start = start * 512;
        ps->reserve_bytes = (dlast - start + 1) * 512;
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

  /* filesystem serial/UUID rewrites */
  if(opts->uuid_mode != IMAGE_UUID_KEEP) {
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
        if(n >= s) {
          detect_and_patch_fs(ps, fd, s * 512, (n - s + 1) * 512,
                              opts->uuid_mode, opts->guid, fs_idx, &r);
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
                              (uint32_t)(parts - 1), &r);
        }
      }
      if(!parts) {
        /* superfloppy with a 0x55AA signature but no entries */
        detect_and_patch_fs(ps, fd, 0, image_size, opts->uuid_mode, opts->guid,
                            0, &r);
      }
    } else {
      detect_and_patch_fs(ps, fd, 0, image_size, opts->uuid_mode, opts->guid,
                          0, &r);
    }
  }

  /* ISO9660 marker (hybrid or pure) */
  if(image_size > 0x8008) {
    unsigned char pvd[8];
    if(read_at(fd, 0x8001, pvd, 8) == 0 && !memcmp(pvd, "CD001", 5)) {
      ps->fs_kind |= IMAGE_FS_ISO;
    }
  }

  gpt_free(&g);
  if(errlen) {
    err[0] = '\0';
  }
  return 0;
}
