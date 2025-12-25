#define _XOPEN_SOURCE 700
#include <errno.h>
#include <ftw.h>
#include <libgen.h>
#include <linux/limits.h>
#include <openssl/sha.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define REQUIRED_ARGS                                                          \
  REQUIRED_STRING_ARG(input_file, "dir", "Input directory path")               \
  REQUIRED_STRING_ARG(output_file, "dest", "Destination path")

#define OPTIONAL_ARGS                                                          \
  OPTIONAL_UINT_ARG(threads, 1, "--threads", "threads",                        \
                    "Number of threads to use")                                \
  OPTIONAL_STRING_ARG(keyfile, "", "--key", "key", "Encryption key file")

#define BOOLEAN_ARGS                                                           \
  BOOLEAN_ARG(help, "--help", "Show help")                                     \
  BOOLEAN_ARG(compress, "--compress", "Compress output")                       \
  BOOLEAN_ARG(encrypt, "--encrypt", "Encrypt output")                          \
  BOOLEAN_ARG(skip_unchanged, "--skip-unchanged", "Skip files with same hash")

#include "easyargs.h"

/* ===== Data structures ===== */
typedef struct {
  char src_path[PATH_MAX];
  char rel_path[PATH_MAX];
  off_t size;
} file_job_t;

/* Simple global queue (replace later with thread-safe queue) */
#define MAX_FILES 16384
static file_job_t job_queue[MAX_FILES];
static size_t job_count = 0;

/* ===== Globals for traversal/hashing context ===== */
static char g_src_root[PATH_MAX]; /* absolute source root for relativizing */

/* ===== Hash table storage ===== */
typedef struct {
  char rel_path[PATH_MAX];
  char hex_hash[65]; /* 64 hex chars + NUL */
} hash_entry_t;

static hash_entry_t hash_table[MAX_FILES];
static size_t hash_count = 0;

/* ===== Forward declarations ===== */
void enqueue_file(const char *src, const char *rel);
int file_callback(const char *path, const struct stat *st, int flag,
                  struct FTW *ftwbuf);
void *worker_thread(void *arg);
void run_backup(args_t *args);
void progress_bar(double percent);
int mkdir_p(const char *path);
int compute_file_hash(const char *path, unsigned char *hash_out);
void hash_to_hex(const unsigned char *hash, char *hex_out);
int load_old_hashes(const char *dest_root);
int save_hashes(const char *dest_root);

/* ===== Utilities ===== */

int mkdir_p(const char *path) {
  char tmp[PATH_MAX];
  if (!path || path[0] == '\0')
    return -1;
  snprintf(tmp, sizeof(tmp), "%s", path);
  size_t len = strlen(tmp);
  if (len == 0)
    return -1;
  if (tmp[len - 1] == '/')
    tmp[len - 1] = '\0';

  for (char *p = tmp + 1; *p; p++) {
    if (*p == '/') {
      *p = '\0';
      if (mkdir(tmp, 0755) && errno != EEXIST)
        return -1;
      *p = '/';
    }
  }
  if (mkdir(tmp, 0755) && errno != EEXIST)
    return -1;
  return 0;
}

/* Compute SHA-256 hash of file; hash_out must be at least 32 bytes */
int compute_file_hash(const char *path, unsigned char *hash_out) {
  FILE *f = fopen(path, "rb");
  if (!f)
    return -1;
  SHA256_CTX ctx;
  SHA256_Init(&ctx);
  unsigned char buf[8192];
  size_t n;
  while ((n = fread(buf, 1, sizeof(buf), f)) > 0)
    SHA256_Update(&ctx, buf, n);
  fclose(f);
  SHA256_Final(hash_out, &ctx);
  return 0;
}

void hash_to_hex(const unsigned char *hash, char *hex_out) {
  for (int i = 0; i < 32; i++)
    sprintf(hex_out + (i * 2), "%02x", hash[i]);
  hex_out[64] = '\0';
}

/* Load previous hashes from dest_root/.backup_hashes */
/* Format: "<rel_path> <hexhash>\n" per line */
int load_old_hashes(const char *dest_root) {
  char path[PATH_MAX];
  snprintf(path, sizeof(path), "%s/.backup_hashes", dest_root);
  FILE *f = fopen(path, "r");
  if (!f) {
    /* no previous hashes — that's fine */
    hash_count = 0;
    return 0;
  }

  hash_count = 0;
  while (hash_count < MAX_FILES) {
    if (fscanf(f, "%1023s %64s\n", hash_table[hash_count].rel_path,
               hash_table[hash_count].hex_hash) != 2)
      break;
    hash_count++;
  }
  fclose(f);
  return 0;
}

/* Save new hashes based on job_queue contents to dest_root */
int save_hashes(const char *dest_root) {
  char tmpf[PATH_MAX];
  char finalf[PATH_MAX];
  snprintf(tmpf, sizeof(tmpf), "%s/.backup_hashes.new", dest_root);
  snprintf(finalf, sizeof(finalf), "%s/.backup_hashes", dest_root);

  FILE *f = fopen(tmpf, "w");
  if (!f)
    return -1;

  for (size_t i = 0; i < job_count; i++) {
    unsigned char h[32];
    char hex[65];
    if (compute_file_hash(job_queue[i].src_path, h) == 0) {
      hash_to_hex(h, hex);
      fprintf(f, "%s %s\n", job_queue[i].rel_path, hex);
    }
  }
  fclose(f);
  /* atomically replace */
  if (rename(tmpf, finalf) != 0) {
    /* if rename fails, attempt unlink and rename again (best-effort) */
    remove(finalf);
    rename(tmpf, finalf);
  }
  return 0;
}

/* Find old hash for rel path, or NULL */
const char *find_old_hash(const char *rel) {
  for (size_t i = 0; i < hash_count; i++)
    if (strcmp(hash_table[i].rel_path, rel) == 0)
      return hash_table[i].hex_hash;
  return NULL;
}

/* ===== File queueing & traversal ===== */

void enqueue_file(const char *src, const char *rel) {
  if (job_count >= MAX_FILES)
    return;
  strncpy(job_queue[job_count].src_path, src, PATH_MAX - 1);
  job_queue[job_count].src_path[PATH_MAX - 1] = '\0';
  strncpy(job_queue[job_count].rel_path, rel, PATH_MAX - 1);
  job_queue[job_count].rel_path[PATH_MAX - 1] = '\0';
  struct stat st;
  if (stat(src, &st) == 0)
    job_queue[job_count].size = st.st_size;
  else
    job_queue[job_count].size = 0;
  job_count++;
}

/* nftw callback: get relative path and enqueue regular files */
int file_callback(const char *path, const struct stat *st, int flag,
                  struct FTW *ftwbuf) {
  (void)flag;
  (void)ftwbuf;
  if (!S_ISREG(st->st_mode))
    return 0;
  size_t root_len = strlen(g_src_root);
  const char *rel = path;
  if (root_len > 0 && strncmp(path, g_src_root, root_len) == 0) {
    rel = path + root_len;
    if (*rel == '/')
      rel++;
  }
  enqueue_file(path, rel);
  return 0;
}

/* ===== Worker thread =====
   Each worker computes hash, checks skip-unchanged, and copies file.
   Compression/encryption stages TODO later.
*/
void *worker_thread(void *arg) {
  args_t *args = (args_t *)arg;
  static size_t index = 0;
  static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;

  while (1) {
    pthread_mutex_lock(&lock);
    if (index >= job_count) {
      pthread_mutex_unlock(&lock);
      break;
    }
    size_t my_index = index++;
    pthread_mutex_unlock(&lock);

    file_job_t *job = &job_queue[my_index];

    /* compute source file hash */
    unsigned char h[32];
    char hex[65];
    if (compute_file_hash(job->src_path, h) != 0) {
      fprintf(stderr, "⚠️  Failed to hash %s\n", job->src_path);
      continue;
    }
    hash_to_hex(h, hex);

    /* check old hash */
    const char *old = find_old_hash(job->rel_path);
    if (args->skip_unchanged && old && strcmp(old, hex) == 0) {
      printf("⏩ Skipped unchanged: %s\n", job->rel_path);
      continue;
    }

    /* prepare destination path and ensure directory exists */
    char dest_full[PATH_MAX];
    snprintf(dest_full, sizeof(dest_full), "%s/%s", args->output_file,
             job->rel_path);

    char dest_dirbuf[PATH_MAX];
    strncpy(dest_dirbuf, dest_full, PATH_MAX - 1);
    dest_dirbuf[PATH_MAX - 1] = '\0';
    char *dir = dirname(dest_dirbuf); /* dirname may modify dest_dirbuf */
    if (mkdir_p(dir) != 0) {
      fprintf(stderr, "⚠️  Could not create dir %s: %s\n", dir, strerror(errno));
      continue;
    }

    FILE *in = fopen(job->src_path, "rb");
    if (!in) {
      fprintf(stderr, "⚠️  Could not open %s\n", job->src_path);
      continue;
    }

    FILE *out = fopen(dest_full, "wb");
    if (!out) {
      fprintf(stderr, "⚠️  Could not write %s\n", dest_full);
      fclose(in);
      continue;
    }

    char buf[8192];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), in)) > 0) {
      if (fwrite(buf, 1, n, out) != n) {
        fprintf(stderr, "⚠️  Write error for %s\n", dest_full);
        break;
      }
    }

    fclose(in);
    fclose(out);

    printf("✅ Copied %s → %s\n", job->rel_path, dest_full);
  }

  return NULL;
}

/* ===== Orchestration ===== */
void run_backup(args_t *args) {
  if (!args)
    return;

  printf("📦 Starting backup...\n");
  printf("Source: %s\n", args->input_file);
  printf("Destination: %s\n", args->output_file);
  printf("Threads: %u\n", args->threads);
  printf("Skip unchanged: %s\n", args->skip_unchanged ? "Yes" : "No");

  /* canonicalize source root so relative path math is consistent */
  if (!realpath(args->input_file, g_src_root)) {
    /* fallback to provided input if realpath fails */
    strncpy(g_src_root, args->input_file, PATH_MAX - 1);
    g_src_root[PATH_MAX - 1] = '\0';
  }

  /* load previous hashes if any */
  load_old_hashes(args->output_file);

  /* walk source tree and enqueue regular files */
  nftw(args->input_file, file_callback, 64, FTW_PHYS);

  /* spawn worker threads */
  unsigned tcount = args->threads > 0 ? args->threads : 1;
  pthread_t *threads = calloc(tcount, sizeof(pthread_t));
  for (unsigned i = 0; i < tcount; ++i)
    pthread_create(&threads[i], NULL, worker_thread, args);

  for (unsigned i = 0; i < tcount; ++i)
    pthread_join(threads[i], NULL);

  free(threads);

  /* save hashes for next run */
  save_hashes(args->output_file);

  printf("\n✅ Backup completed (%zu files processed / %zu queued)\n",
         job_count, job_count);
}

/* progress bar (not used yet) */
void progress_bar(double percent) {
  int width = 40;
  int pos = (int)(width * percent);
  printf("\r[");
  for (int i = 0; i < width; ++i)
    putchar(i < pos ? '=' : ' ');
  printf("] %.2f%%", percent * 100);
  fflush(stdout);
}

/* ===== main ===== */
int main(int argc, char *argv[]) {
  args_t args = make_default_args();
  if (!parse_args(argc, argv, &args) || args.help) {
    print_help(argv[0]);
    return 1;
  }

  /* Ensure destination exists (create top-level dir if needed) */
  if (mkdir_p(args.output_file) != 0 && errno != EEXIST) {
    fprintf(stderr, "❌ Could not create destination %s: %s\n",
            args.output_file, strerror(errno));
    return 1;
  }

  run_backup(&args);
  return 0;
}
