// multithread_target.c

#define _GNU_SOURCE
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

static void *short_lived_worker(void *arg)
{
    long id = (long)arg;

    printf("[thread %ld] started\n", id);
    usleep(100 * 1000); // 100 ms
    printf("[thread %ld] exiting\n", id);

    return NULL;
}

static void *persistent_worker(void *arg)
{
    (void)arg;

    while (1)
    {
        usleep(500 * 1000);
    }

    return NULL;
}

int main(void)
{
    printf("PID: %d\n", getpid());
    fflush(stdout);

    pthread_t persistent;

    if (pthread_create(&persistent, NULL, persistent_worker, NULL) != 0)
    {
        perror("pthread_create");
        return 1;
    }

    long id = 0;

    while (1)
    {
        pthread_t thread;

        if (pthread_create(
                &thread,
                NULL,
                short_lived_worker,
                (void *)id) == 0)
        {
            pthread_detach(thread);
        }

        id++;

        /*
         * Keep creating threads while an injector may be enumerating
         * /proc/<pid>/task and attaching to existing TIDs.
         */
        usleep(150 * 1000);
    }

    return 0;
}