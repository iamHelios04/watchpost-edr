# Linux kernel activity preflight

The module lifecycle tracepoints `module:module_load` and `module:module_free` were readable on Ubuntu Linux 6.8.0-151-generic. A checksum-verified no-op BPF tracepoint program attached and detached at both using the established restricted loader capabilities. It collected no event data. Attachability is the only native result so far.

Linux emits module_load before running module initialization. The module_free hook marks entry into teardown. These are lifecycle observations. Initialization and unloading outcomes require separate evidence. [Linux module implementation](https://github.com/torvalds/linux/blob/v6.8/kernel/module/main.c)

The development host enables signature verification, supports module unload, and reported sig_enforce=N and modules_disabled=0. These are read-only observations. The authorized BPF attachment scope is separate from permission to load or remove kernel modules. No approved module fixture or disposable module-test kernel was available in this run. A positive stimulus and cleanup witness are blocked pending an approved test target and fixture. Keep this gate open and preserve signing and boot policy. [Linux module signing](https://www.kernel.org/doc/html/v6.8/admin-guide/module-signing.html)
