#define _GNU_SOURCE
#include <pthread.h>
#include <stdio.h>
#include <string.h>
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

int main(int argc, char **argv)
{
	pthread_t thread;
	if (argc != 2 || pthread_create(&thread, NULL, worker, NULL))
		return 2;
	if (!strcmp(argv[1], "leader-first"))
		pthread_exit(NULL);
	if (pthread_join(thread, NULL))
		return 3;
	return 0;
}
