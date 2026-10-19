// fork_target.c

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/wait.h>

int main(void)
{
    printf("Parent PID: %d\n", getpid());
    fflush(stdout);

    while (1)
    {
        pid_t pid = fork();

        if (pid == -1)
        {
            perror("fork");
            return 1;
        }

        if (pid == 0)
        {
            printf("[child] PID=%d PPID=%d\n", getpid(), getppid());
            fflush(stdout);

            usleep(300 * 1000);
            _exit(0);
        }

        printf("[parent] created child %d\n", pid);

        /*
         * Reap any children that already exited,
         * but don't block.
         */
        while (waitpid(-1, NULL, WNOHANG) > 0)
        {
        }

        usleep(500 * 1000);
    }
}