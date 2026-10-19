// signals_target.c
//
// Installs handlers for SIGUSR1/SIGUSR2, prints its PID, then blocks in
// pause() forever. Used to check that an injector attaching to and detaching
// from the process does not disturb ordinary signal delivery: signals sent
// around the injection window must still reach the handler.

#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static volatile sig_atomic_t g_count = 0;

static void on_signal(int sig)
{
    (void)sig;
    g_count++;
    /* async-signal-safe: raw write, no stdio */
    const char msg[] = "GOT_SIGNAL\n";
    (void)!write(STDOUT_FILENO, msg, sizeof(msg) - 1);
}

int main(void)
{
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_RESTART;

    if (sigaction(SIGUSR1, &sa, NULL) != 0 ||
        sigaction(SIGUSR2, &sa, NULL) != 0)
    {
        perror("sigaction");
        return 1;
    }

    printf("PID: %d\n", (int)getpid());
    fflush(stdout);

    /* Stay alive so an injector can attach; pause() returns after each handled
     * signal, so loop to keep blocking. */
    while (1)
        pause();

    return 0;
}
