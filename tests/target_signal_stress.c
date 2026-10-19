// signal_stress_target.c
//
// Like target_signals, but puts the process under a steady stream of
// asynchronous signals: a POSIX interval timer raises SIGALRM every few
// milliseconds. Because the timer fires independently of what the main thread
// is doing, signals keep arriving even while an injector has hijacked RIP,
// stressing the injector's handling of unrelated signal-delivery stops during
// attach and execution.

#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t g_count = 0;

static void on_alarm(int sig)
{
    (void)sig;
    g_count++;
}

int main(void)
{
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_alarm;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_RESTART;
    if (sigaction(SIGALRM, &sa, NULL) != 0)
    {
        perror("sigaction");
        return 1;
    }

    /* Fire SIGALRM every 5 ms, asynchronously, for the life of the process. */
    timer_t timer;
    struct sigevent sev;
    memset(&sev, 0, sizeof(sev));
    sev.sigev_notify = SIGEV_SIGNAL;
    sev.sigev_signo = SIGALRM;
    if (timer_create(CLOCK_MONOTONIC, &sev, &timer) != 0)
    {
        perror("timer_create");
        return 1;
    }

    struct itimerspec its;
    its.it_value.tv_sec = 0;
    its.it_value.tv_nsec = 5 * 1000 * 1000;      /* first fire: 5 ms */
    its.it_interval.tv_sec = 0;
    its.it_interval.tv_nsec = 5 * 1000 * 1000;   /* then every 5 ms */
    if (timer_settime(timer, 0, &its, NULL) != 0)
    {
        perror("timer_settime");
        return 1;
    }

    printf("PID: %d\n", (int)getpid());
    fflush(stdout);

    /* Stay alive so an injector can attach; pause() returns on each signal. */
    while (1)
        pause();

    return 0;
}
