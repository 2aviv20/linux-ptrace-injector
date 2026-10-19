# Automated tests and compatibility coverage
Please add automated unit tests for the injector's logic and Linux integration tests for complete injection flows, and run them in CI. Unit tests should cover input validation, payload loading, stop classification, and error/cleanup decisions. Integration tests should use controlled target programs and cover:

- 32-bit and 64-bit target processes on supported x86-64 and AArch64 host/target combinations.
- glibc and musl targets, with both dynamic and static linking where supported.
# Single-threaded and multithreaded targets, including threads created or exiting during attachment.
- Signal delivery during attachment and execution, unrelated stops, and interrupted waits.
- Targets running in containers, with documented namespace/security settings and expected behavior when tracing is denied.
- Successful completion, payload failure, target exit, and failures during allocation, writing, execution, and cleanup.

Check observable results, not only the injector's exit code: expected payload effects, preserved signal delivery, restored execution state, continued target operation, released local and remote resources, and detached threads where applicable. Coordinate test processes explicitly and use timeouts so concurrency tests are repeatable and hangs fail clearly. Document supported combinations and report skipped environments separately from passing tests.


# Architecture support (optional): 
Extend support to Linux on AArch64 and x86-64, including native 64-bit and 32-bit compatibility processes where supported by the platform. Identify and address the architecture- and bitness-specific assumptions.

# Documentation: 
Continue improving comments that explain the overall approach, non-obvious implementation choices, assumptions, and limitations.

# Memory-leak checks: 
Verify both the injector and target process across successful runs, error paths, and repeated injections. Use AddressSanitizer with LeakSanitizer for the injector, and verify that temporary target allocations and mappings are released. Document any resources intentionally retained and their lifetime.

# - done 
# Two execution modes shellcode/shared library: 
# Support both injection and execution of raw shellcode, as the current implementation does, and injection/loading of a shared library into the remote process.
