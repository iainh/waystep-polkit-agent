/* Authenticates as sudo does, for scripts/agent-test.sh: pam_authenticate
 * on the "sudo" service read from $PAM_RUN_CONFDIR, for $PAM_RUN_USER,
 * and prints "pam N" with its result. Its own arguments are what
 * pam_waystep_sudo reads as sudo's command line, so the test starts it
 * with sudo's name and arguments. The conversation answers nothing, as
 * a terminal nobody types at would.
 * Needs Linux-PAM 1.4 or newer for pam_start_confdir. */
#include <security/pam_appl.h>
#include <stdio.h>
#include <stdlib.h>

static int converse(int n, const struct pam_message **msg, struct pam_response **resp, void *data)
{
	(void)n;
	(void)msg;
	(void)resp;
	(void)data;
	return PAM_CONV_ERR;
}

int main(void)
{
	const struct pam_conv conv = { converse, NULL };
	pam_handle_t *pamh = NULL;
	int rc = pam_start_confdir("sudo", getenv("PAM_RUN_USER"), &conv, getenv("PAM_RUN_CONFDIR"), &pamh);
	if (rc == PAM_SUCCESS)
		rc = pam_authenticate(pamh, PAM_SILENT);
	printf("pam %d\n", rc);
	pam_end(pamh, rc);
	return 0;
}
