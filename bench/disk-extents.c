// Real disk use of file contents on APFS: every physical extent once, however many files share it.
//   cc -O2 -o disk-extents bench/disk-extents.c
//   disk-extents <dir>... [--minus <dir>...]
// Prints JSON: files, directories, logical bytes, and unique physical bytes, leaving out extents
// that files under the --minus directories already hold (package caches, a shared repository).
// `du` cannot answer this: it counts a clone in full for each file. Contents only; inodes and
// directory records are not included.
#include <errno.h>
#include <fcntl.h>
#include <fts.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

typedef struct { long long at, len; } Extent;
typedef struct { Extent *v; size_t n, cap; } List;
static long long files, dirs, logical, failed;

static void add(List *l, long long at, long long len) {
  if (l->n == l->cap) { l->cap = l->cap ? l->cap * 2 : 1 << 16; l->v = realloc(l->v, l->cap * sizeof(Extent)); if (!l->v) abort(); }
  l->v[l->n++] = (Extent){at, len};
}
static void scan(char *dir, List *l, int count) {
  char *paths[] = {dir, NULL};
  FTS *f = fts_open(paths, FTS_PHYSICAL | FTS_XDEV | FTS_NOCHDIR, NULL);
  if (!f) { perror(dir); exit(1); }
  for (FTSENT *e; (e = fts_read(f));) {
    if (e->fts_info == FTS_D && count) dirs++;
    if (e->fts_info == FTS_DNR || e->fts_info == FTS_ERR || e->fts_info == FTS_NS) failed++;
    if (e->fts_info != FTS_F) continue;
    if (count) { files++; logical += e->fts_statp->st_size; }
    if (e->fts_statp->st_size == 0) continue;
    int fd = open(e->fts_accpath, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) { failed++; continue; }
    long long size = (e->fts_statp->st_size + 4095) & ~4095LL;
    for (long long at = 0; at < size;) {
      struct log2phys m = {.l2p_contigbytes = size - at, .l2p_devoffset = at};
      if (fcntl(fd, F_LOG2PHYS_EXT, &m) != 0) { if (errno == ERANGE) { at += 4096; continue; } failed++; break; }
      if (m.l2p_contigbytes <= 0) break;
      if (m.l2p_devoffset >= 0) add(l, m.l2p_devoffset, m.l2p_contigbytes);
      at += m.l2p_contigbytes;
    }
    close(fd);
  }
  fts_close(f);
}
static int cmp(const void *a, const void *b) {
  long long x = ((const Extent *)a)->at, y = ((const Extent *)b)->at;
  return x < y ? -1 : x > y;
}
static void merge(List *l) {
  if (!l->n) return;
  qsort(l->v, l->n, sizeof(Extent), cmp);
  size_t k = 0;
  for (size_t i = 1; i < l->n; i++) {
    long long end = l->v[k].at + l->v[k].len, e2 = l->v[i].at + l->v[i].len;
    if (l->v[i].at <= end) { if (e2 > end) l->v[k].len = e2 - l->v[k].at; } else l->v[++k] = l->v[i];
  }
  l->n = k + 1;
}
int main(int argc, char **argv) {
  List use = {0}, minus = {0};
  int m = 0;
  for (int i = 1; i < argc; i++) if (!strcmp(argv[i], "--minus")) m = 1; else scan(argv[i], m ? &minus : &use, !m);
  merge(&use); merge(&minus);
  long long total = 0, shared = 0;
  for (size_t i = 0, j = 0; i < use.n; i++) {
    long long a = use.v[i].at, b = a + use.v[i].len;
    total += b - a;
    while (j < minus.n && minus.v[j].at + minus.v[j].len <= a) j++;
    for (size_t k = j; k < minus.n && minus.v[k].at < b; k++) {
      long long lo = minus.v[k].at > a ? minus.v[k].at : a, hi = minus.v[k].at + minus.v[k].len;
      if (hi > b) hi = b;
      if (hi > lo) shared += hi - lo;
    }
  }
  printf("{\"files\":%lld,\"dirs\":%lld,\"logicalBytes\":%lld,\"uniqueBytes\":%lld,\"outsideCachesBytes\":%lld,\"unreadable\":%lld}\n", files, dirs, logical, total, total - shared, failed);
}
