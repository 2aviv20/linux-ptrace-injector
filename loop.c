#include <stdio.h>
#include <unistd.h>

int main() {
  printf("Loop process PID: %d\n", getpid());
  fflush(stdout);
  
  for (int i = 0; i < 1000000; i++) {
    usleep(1000);
  }
  
  printf("Loop completed\n");
  return 0;
}
