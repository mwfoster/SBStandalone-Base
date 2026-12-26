/* Host process-lifecycle fixture only. No decoder or firmware API. */
#include <unistd.h>

/**
 * @brief Sleeps forever so lifecycle tests have a stand-in process to manage.
 *
 * Each pause() returns only when a caught signal arrives; the process
 * otherwise runs until it is killed.
 *
 * @return Never returns.
 */
int main(void)
{
	for (;;)
		pause();
}
