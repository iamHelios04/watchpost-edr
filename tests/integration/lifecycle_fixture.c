#define _GNU_SOURCE
#include <linux/sched.h>
#include <sys/syscall.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static void *worker(void *argument)
{
	const struct timespec hold = {0, 80000000};
	(void)argument;
	printf("%ld\n", (long)gettid());
	fflush(stdout);
	nanosleep(&hold, NULL);
	return NULL;
}

static int child_view(void *argument)
{
	(void)argument;
	if (dprintf(STDOUT_FILENO, "%ld %ld\n", (long)getpid(), (long)getppid()) < 0)
		return 2;
	return 19;
}

static int clone_case(int flags)
{
	const size_t stack_size = 128 * 1024;
	char *stack = malloc(stack_size);
	int status;
	if (!stack)
		return 2;
	pid_t pid = clone(child_view, stack + stack_size, flags | SIGCHLD, NULL);
	if (pid < 0 || waitpid(pid, &status, 0) != pid || !WIFEXITED(status)) {
		free(stack);
		return 3;
	}
	free(stack);
	return printf("%ld %d\n", (long)pid, WEXITSTATUS(status)) < 0 ? 4 : 0;
}

static int clone3_case(void)
{
	const struct clone_args args = {.exit_signal = SIGCHLD};
	long pid = syscall(SYS_clone3, &args, sizeof(args));
	if (pid == 0)
		_exit(child_view(NULL));
	int status;
	if (pid < 0 || waitpid((pid_t)pid, &status, 0) != pid || !WIFEXITED(status))
		return 3;
	return printf("%ld %d\n", pid, WEXITSTATUS(status)) < 0 ? 4 : 0;
}

int main(int argc, char **argv)
{
	pthread_t thread;
	if (argc != 2)
		return 2;
	if (!strcmp(argv[1], "clone3"))
		return clone3_case();
	if (!strcmp(argv[1], "clone-vfork"))
		return clone_case(CLONE_VFORK);
	if (!strcmp(argv[1], "clone-files"))
		return clone_case(CLONE_FILES | CLONE_FS);
	if (!strcmp(argv[1], "clone"))
		return clone_case(0);
	if (!strcmp(argv[1], "clone-pidns"))
		return clone_case(CLONE_NEWPID);
	if (pthread_create(&thread, NULL, worker, NULL))
		return 2;
	if (!strcmp(argv[1], "leader-first"))
		pthread_exit(NULL);
	if (pthread_join(thread, NULL))
		return 3;
	return 0;
}
