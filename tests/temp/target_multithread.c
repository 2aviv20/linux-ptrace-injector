/*
 * Multithreaded target.
 *
 * Spawns N worker threads that spin on a shared stop flag while the main
 * thread blocks on stdin. Used to check that attaching to one thread of a
 * multithreaded process does not disturb the others, and that every thread is
 * still running (and later detached) after injection.
 *
 * Scenario: multithreaded attach. The harness injects while the workers are
 * live, then sends a line; main sets the stop flag, joins all workers, and
 * prints how many iterations each completed before and after the injection
 * window (non-zero after => workers kept running => cleanly detached).
 *
 * Usage: target_multithread [num_threads]   (default 3)
 */
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include "harness.h"

#define MAX_THREADS 16

static volatile int g_stop = 0;

/* Each worker counts iterations so the harness can confirm it kept making
 * progress across the attach/detach window. volatile keeps the loop honest. */
static volatile unsigned long g_iterations[MAX_THREADS];

static void *worker(void *arg)
{
  long idx = (long)arg;
  while (!g_stop)
  {
    g_iterations[idx]++;
    /* Brief yield so the counter advances without pinning a core. */
    struct timespec ts = {0, 1000000}; /* 1 ms */
    nanosleep(&ts, NULL);
  }
  return NULL;
}

int main(int argc, char **argv)
{
  int n = 3;
  if (argc > 1)
  {
    n = atoi(argv[1]);
    if (n < 1)
      n = 1;
    if (n > MAX_THREADS)
      n = MAX_THREADS;
  }

  pthread_t threads[MAX_THREADS];
  for (long i = 0; i < n; i++)
  {
    if (pthread_create(&threads[i], NULL, worker, (void *)i) != 0)
    {
      fprintf(stderr, "pthread_create failed\n");
      return 1;
    }
  }

  printf("THREADS:%d\n", n);
  announce_ready();

  char line[128];
  (void)!fgets(line, sizeof(line), stdin);

  g_stop = 1;
  for (int i = 0; i < n; i++)
    pthread_join(threads[i], NULL);

  for (int i = 0; i < n; i++)
    printf("ITER[%d]:%lu\n", i, g_iterations[i]);
  printf("DONE\n");
  fflush(stdout);
  return 0;
}
