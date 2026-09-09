#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

void win() {
  FILE *flag_file = fopen("/flag", "r");
  if (flag_file == NULL) {
    printf("Error: Cannot open /flag file\n");
    return;
  }

  char flag_buffer[256];
  if (fgets(flag_buffer, sizeof(flag_buffer), flag_file) != NULL) {
    printf("Flag: %s", flag_buffer);
  } else {
    printf("Error: Cannot read flag\n");
  }

  fclose(flag_file);
}

int main() {
  printf("Process PID: %ld\n", (long)getpid());

  char name[64];

  printf("Enter your name: ");
  fgets(name, sizeof(name), stdin);

  // Remove newline if present
  name[strcspn(name, "\n")] = 0;

  printf("Hello, %s!\n", name);

  return 0;
}
