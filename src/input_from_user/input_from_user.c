#include "input_from_user.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int parseDebugFlag(int argc, char **argv, int *debug)
{
  // Extract the optional -debug flag from anywhere in the argument list,
  // compacting the remaining arguments so positional parsing is unaffected.
  int write_index = 1;
  *debug = 0;
  for (int read_index = 1; read_index < argc; read_index++)
  {
    if (strcmp(argv[read_index], "-debug") == 0)
    {
      *debug = 1;
    }
    else
    {
      argv[write_index++] = argv[read_index];
    }
  }
  argv[write_index] = NULL;
  return write_index;
}

static int parseTestOutputFlag(int argc, char **argv, int *test_output)
{
  // Extract the optional --test-output flag from anywhere in the argument
  // list, compacting the rest. Done before mode parsing so the "--" option is
  // recognised rather than rejected as unknown.
  int write_index = 1;
  *test_output = 0;
  for (int read_index = 1; read_index < argc; read_index++)
  {
    if (strcmp(argv[read_index], "--test-output") == 0)
    {
      *test_output = 1;
    }
    else
    {
      argv[write_index++] = argv[read_index];
    }
  }
  argv[write_index] = NULL;
  return write_index;
}

static int parseInjectionMode(int *argc, char **argv, InjectionMode *mode)
{
  int mode_seen = 0;
  int write_index = 1;
  *mode = INJECTION_SHELLCODE;

  for (int i = 1; i < *argc; i++)
  {
    if (strcmp(argv[i], "--shellcode") == 0 ||
        strcmp(argv[i], "--shared-object") == 0)
    {
      if (mode_seen)
      {
        fprintf(stderr, "Specify only one injection mode.\n");
        return 1;
      }
      *mode = strcmp(argv[i], "--shellcode") == 0
                  ? INJECTION_SHELLCODE : INJECTION_SHARED_OBJECT;
      mode_seen = 1;
    }
    else if (strncmp(argv[i], "--", 2) == 0)
    {
      fprintf(stderr, "Unknown option: %s\n", argv[i]);
      return 1;
    }
    else
      argv[write_index++] = argv[i];
  }
  argv[write_index] = NULL;
  *argc = write_index;
  return 0;
}

static int validateArguments(int argc, char **argv)
{
  if (argc < 3 || argc > 4)
  {
    fprintf(stderr, "Usage: %s [--shellcode | --shared-object] <payload_path> <pid> [rip_offset] [-debug] [--test-output]\n", argv[0]);
    fprintf(stderr, "  --shellcode: Raw shellcode (default)\n");
    fprintf(stderr, "  --shared-object: Shared library\n");
    fprintf(stderr, "  rip_offset: Instruction pointer offset into the payload (default: 0, payload entry)\n");
    fprintf(stderr, "  -debug:        Enable verbose diagnostic output (register/memory dumps)\n");
    fprintf(stderr, "  --test-output: Emit machine-readable TEST:<STAGE>:<RESULT> lines\n");
    return 1;
  }
  return 0;
}

static void parseRipOffset(int argc, char **argv, long *rip_offset)
{
  *rip_offset = 0;
  if (argc == 4)
  {
    *rip_offset = strtol(argv[3], NULL, 0);
    printf("Using custom RIP offset: %ld (0x%lx)\n", *rip_offset, *rip_offset);
  }
  else
  {
    printf("Using default RIP offset: %ld (0x%lx)\n", *rip_offset, *rip_offset);
  }
}

static int parsePid(pid_t *pid, char **argv)
{
  errno = 0;
  char *pid_end;
  long parsed_pid;

  parsed_pid = strtol(argv[2], &pid_end, 10);
  if (errno != 0 || *argv[2] == '\0' || *pid_end != '\0' ||
      parsed_pid <= 0 || parsed_pid > INT_MAX)
  {
    fprintf(stderr, "Error: Invalid PID: %s\n", argv[2]);
    return 1;
  }
  *pid = (pid_t)parsed_pid;
  return 0;
}

int inputFromUser(int argc, char **argv, InjectorOptions *options)
{
  *options = (InjectorOptions){.mode = INJECTION_SHELLCODE, .rip_offset = 0};
  argc = parseDebugFlag(argc, argv, &options->debug);
  argc = parseTestOutputFlag(argc, argv, &options->test_output);
  if (parseInjectionMode(&argc, argv, &options->mode) != 0)
    return 1;
  if (validateArguments(argc, argv) != 0)
    return 1;
  if (options->mode == INJECTION_SHARED_OBJECT && argc == 4)
  {
    fprintf(stderr, "rip_offset is only supported for shellcode injection.\n");
    return 1;
  }

  if (options->mode == INJECTION_SHELLCODE)
    parseRipOffset(argc, argv, &options->rip_offset);
  options->path = argv[1];
  return parsePid(&options->pid, argv);
}
