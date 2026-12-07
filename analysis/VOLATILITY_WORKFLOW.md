# Volatility 3 memory-analysis workflow

Use only a memory image collected from an authorized, isolated lab machine. This package contains no memory dump.

1. Record acquisition time, host, OS build and SHA-256 of the dump.
2. Identify OS information:
   `python vol.py -f memory.raw windows.info`
3. Process inventory:
   `python vol.py -f memory.raw windows.pslist`
   `python vol.py -f memory.raw windows.pstree`
4. Network artifacts:
   `python vol.py -f memory.raw windows.netscan`
5. Command lines and handles:
   `python vol.py -f memory.raw windows.cmdline`
   `python vol.py -f memory.raw windows.handles`
6. Review suspicious process paths, parent-child relationships, sockets and persistence context. Correlate timestamps with endpoint/network logs.
7. Export results, hash evidence, and document limitations.

Plugin names can vary with Volatility version and symbol availability. A process named `svchost.exe` is not inherently malicious; validate path, signature, parent, command line and behavior.
