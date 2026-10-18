#define _GNU_SOURCE
#include "remote_symbols.h"

#include <dlfcn.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *getFileName(const char *path)
{
  const char *separator = strrchr(path, '/');
  return separator ? separator + 1 : path;
}

static uintptr_t findRemoteLibraryBase(pid_t pid, const char *libraryPath)
{
  char maps_path[64];
  char *line = NULL;
  size_t capacity = 0;
  uintptr_t exact_base = 0;
  uintptr_t filename_base = 0;
  int ambiguous = 0;
  int failed = 0;
  size_t line_number = 0;

  snprintf(maps_path, sizeof(maps_path), "/proc/%jd/maps", (intmax_t)pid);
  FILE *maps = fopen(maps_path, "r");
  if (maps == NULL)
  {
    perror(maps_path);
    return 0;
  }

  while (getline(&line, &capacity, maps) != -1)
  {
    uintmax_t start, end, offset, inode;
    unsigned int major, minor;
    char permissions[5];
    int path_position = 0;
    line_number++;

    if (sscanf(line, "%jx-%jx %4s %jx %x:%x %ju %n",
               &start, &end, permissions, &offset, &major, &minor,
               &inode, &path_position) != 7 || path_position == 0 ||
        start >= end || start > UINTPTR_MAX || end > UINTPTR_MAX ||
        strlen(permissions) != 4 ||
        (permissions[0] != 'r' && permissions[0] != '-') ||
        (permissions[1] != 'w' && permissions[1] != '-') ||
        (permissions[2] != 'x' && permissions[2] != '-') ||
        (permissions[3] != 'p' && permissions[3] != 's'))
    {
      fprintf(stderr, "Malformed maps entry in %s at line %zu\n", maps_path, line_number);
      failed = 1;
      break;
    }

    char *path = line + path_position;
    path[strcspn(path, "\n")] = '\0';
    /* Linux appends this marker to mappings of unlinked files. */
    size_t length = strlen(path);
    const char deleted[] = " (deleted)";
    if (length >= sizeof(deleted) - 1 &&
        strcmp(path + length - (sizeof(deleted) - 1), deleted) == 0)
      path[length - (sizeof(deleted) - 1)] = '\0';

    if (offset != 0 || path[0] != '/')
      continue;

    if (strcmp(path, libraryPath) == 0)
    {
      if (exact_base != 0 && exact_base != (uintptr_t)start)
      {
        fprintf(stderr, "Multiple mappings for library %s\n", libraryPath);
        failed = 1;
        break;
      }
      exact_base = (uintptr_t)start;
    }
    else if (strcmp(getFileName(path), getFileName(libraryPath)) == 0)
    {
      if (filename_base != 0 && filename_base != (uintptr_t)start)
        ambiguous = 1;
      filename_base = (uintptr_t)start;
    }
  }

  if (!feof(maps) && !failed)
  {
    fprintf(stderr, "Failed to read %s\n", maps_path);
    failed = 1;
  }
  free(line);
  if (fclose(maps) != 0)
  {
    perror("fclose maps");
    failed = 1;
  }
  if (failed)
    return 0;
  if (exact_base != 0)
    return exact_base;
  if (ambiguous)
  {
    fprintf(stderr, "Ambiguous library filename in %s: %s\n", maps_path, getFileName(libraryPath));
    return 0;
  }
  if (filename_base == 0)
    fprintf(stderr, "Library %s not found in %s\n", libraryPath, maps_path);
  return filename_base;
}

uintptr_t resolveRemoteDlopen(pid_t pid)
{
  if (pid <= 0)
  {
    fprintf(stderr, "Invalid target PID: %jd\n", (intmax_t)pid);
    return 0;
  }

  dlerror();
  void *local_dlopen = dlsym(RTLD_DEFAULT, "dlopen");
  const char *error = dlerror();
  if (error != NULL || local_dlopen == NULL)
  {
    fprintf(stderr, "Failed to resolve local dlopen: %s\n", error ? error : "NULL symbol address");
    return 0;
  }

  Dl_info info;
  if (dladdr(local_dlopen, &info) == 0 || info.dli_fname == NULL ||
      info.dli_fname[0] == '\0' || info.dli_fbase == NULL)
  {
    fprintf(stderr, "Failed to identify the library containing local dlopen\n");
    return 0;
  }

  uintptr_t local_address = (uintptr_t)local_dlopen;
  uintptr_t local_base = (uintptr_t)info.dli_fbase;
  if (local_address < local_base)
  {
    fprintf(stderr, "Local dlopen is below its library base\n");
    return 0;
  }

  /* Assumes the same library build in both processes. A future implementation
   * could parse the target's actual ELF dynamic symbol table instead.
   */
  uintptr_t symbol_offset = local_address - local_base;
  printf("[+] Local dlopen:        0x%" PRIxPTR "\n", local_address);
  printf("[+] Local library base:  0x%" PRIxPTR " (%s)\n", local_base, info.dli_fname);
  printf("[+] dlopen offset:       0x%" PRIxPTR "\n", symbol_offset);

  uintptr_t remote_base = findRemoteLibraryBase(pid, info.dli_fname);
  if (remote_base == 0)
    return 0;
  if (symbol_offset > UINTPTR_MAX - remote_base)
  {
    fprintf(stderr, "Remote dlopen address overflows uintptr_t\n");
    return 0;
  }

  uintptr_t remote_dlopen = remote_base + symbol_offset;
  printf("[+] Remote library base: 0x%" PRIxPTR "\n", remote_base);
  printf("[+] Remote dlopen:       0x%" PRIxPTR "\n", remote_dlopen);
  return remote_dlopen;
}
