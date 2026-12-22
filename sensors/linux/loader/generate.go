//go:build linux && amd64

package loader

//go:generate go tool bpf2go -cc clang-18 -strip llvm-strip-18 -target bpfel -tags linux,amd64 -type exec_counters exec ../ebpf/exec.bpf.c -- -O2 -g -Wall -Wextra -Werror -fdebug-prefix-map=..=. -I/usr/include/x86_64-linux-gnu

//go:generate go tool bpf2go -cc clang-18 -strip llvm-strip-18 -target bpfel -tags linux,amd64 life ../ebpf/lifecycle.bpf.c -- -O2 -g -Wall -Wextra -Werror -fdebug-prefix-map=..=. -I/usr/include/x86_64-linux-gnu
//go:generate go tool bpf2go -cc clang-18 -strip llvm-strip-18 -target bpfel -tags linux,amd64 files ../ebpf/file.bpf.c -- -O2 -g -Wall -Wextra -Werror -fdebug-prefix-map=..=. -I/usr/include/x86_64-linux-gnu
//go:generate go tool bpf2go -cc clang-18 -strip llvm-strip-18 -target bpfel -tags linux,amd64 network ../ebpf/network.bpf.c -- -O2 -g -Wall -Wextra -Werror -fdebug-prefix-map=..=. -I/usr/include/x86_64-linux-gnu
//go:generate go tool bpf2go -cc clang-18 -strip llvm-strip-18 -target bpfel -tags linux,amd64 credentials ../ebpf/credentials.bpf.c -- -O2 -g -Wall -Wextra -Werror -fdebug-prefix-map=..=. -I/usr/include/x86_64-linux-gnu

//go:generate go tool bpf2go -cc clang-18 -strip llvm-strip-18 -target bpfel -tags linux,amd64 memory ../ebpf/memory.bpf.c -- -O2 -g -Wall -Wextra -Werror -fdebug-prefix-map=..=. -I/usr/include/x86_64-linux-gnu

//go:generate go tool bpf2go -cc clang-18 -strip llvm-strip-18 -target bpfel -tags linux,amd64 activity ../ebpf/activity.bpf.c -- -O2 -g -Wall -Wextra -Werror -fdebug-prefix-map=..=. -I/usr/include/x86_64-linux-gnu
//go:generate go tool bpf2go -cc clang-18 -strip llvm-strip-18 -target bpfel -tags linux,amd64 syscalls ../ebpf/syscalls.bpf.c -- -O2 -g -Wall -Wextra -Werror -fdebug-prefix-map=..=. -I/usr/include/x86_64-linux-gnu
//go:generate go tool bpf2go -cc clang-18 -strip llvm-strip-18 -target bpfel -tags linux,amd64 objects ../ebpf/objects.bpf.c -- -O2 -g -Wall -Wextra -Werror -fdebug-prefix-map=..=. -I/usr/include/x86_64-linux-gnu
