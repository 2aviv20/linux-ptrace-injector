// payload.c

#include <fcntl.h>
#include <unistd.h>
#include <stdio.h>

__attribute__((constructor))
static void on_load(void)
{
    char buf[256];

    int fd = open("./bin/flag.txt", O_RDONLY);
    if (fd == -1)
    {
        perror("open");
        return;
    }

    ssize_t n = read(fd, buf, sizeof(buf));

    if (n == -1)
    {
        perror("read");
        close(fd);
        return;
    }

    write(STDOUT_FILENO, buf, n);

    close(fd);
}