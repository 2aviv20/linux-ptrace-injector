# ARM64 Linux development

This Debian container includes GCC, Make, GNU binutils, GDB, Python, musl-gcc,
NASM, and process inspection tools. The source directory is mounted at
`/workspace`; edits are immediately visible. Recompile after edits with `make`.
Rebuild the image only when changing its installed tools or Dockerfile.

## VS Code

1. Start Docker Desktop on the Mac.
2. Install the VS Code Dev Containers extension.
3. Open this project folder and run **Dev Containers: Reopen in Container**.
4. Open two terminals using the terminal panel's **+** button. Both run in the
   same container. Run the test target in one and the debugger/injector in the other.

The dev container explicitly builds and runs as `linux/arm64`. It grants
`SYS_PTRACE` and disables the container seccomp filter for local debugging.
These are runtime settings: a Dockerfile cannot grant them by itself.
Run both the injector and its controlled test targets inside this container.
No host PID namespace or privileged container is needed.

## Terminal alternative

Run from the project directory on the Mac:

```sh
docker build --platform linux/arm64 -t injector-arm64-dev .
docker run -d --name injector-arm64-dev --platform linux/arm64 \
  --cap-add=SYS_PTRACE --security-opt seccomp=unconfined \
  --mount "type=bind,source=$PWD,target=/workspace" \
  injector-arm64-dev
docker exec -it injector-arm64-dev bash
```

For another terminal, run `docker exec -it injector-arm64-dev bash` again.
Stop the container with `docker stop injector-arm64-dev`; resume it with
`docker start injector-arm64-dev`.

## Architecture port still required

The current injector and NASM payload are x86-64-specific. This environment
provides ARM64 tools but does not port that code. `make` will fail on the current
register code until ARM64 support is implemented. NASM is included for existing
assets; it does not assemble ARM64 instructions. Use the ARM64 GNU assembler or
GCC for new ARM64 assembly.

Check the environment with:

```sh
uname -m
gcc -dumpmachine
gdb --version
```

Expected architecture: `aarch64`. Avoid reusing binaries built for another
architecture; run `make clean` when switching environments (this removes `bin/`).
