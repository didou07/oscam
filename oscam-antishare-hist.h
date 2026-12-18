#ifndef OSCAM_ANTISHARE_HIST_H_
#define OSCAM_ANTISHARE_HIST_H_

#include <stdint.h>
#include <time.h>

/* Anti-Share event history: a ring buffer in memory only. It is empty after every restart. */

#define AH_USR_LEN     64
#define AH_IP_LEN      48
#define AH_ACTOR_LEN   24
#define AH_REASON_LEN  192
#define AH_RING        1000

enum
{
	AH_NONE = 0,
	AH_BAN,              /* temporary ban after confirmed concurrent SIDs */
	AH_BACK_OK,          /* account returned to normal */
	AH_UNBAN,            /* ban cleared by the operator */
	AH_WOULD_BAN,        /* log-only mode: a ban would have been applied */
	AH_TYPE_MAX
};

enum { AH_SEV_INFO = 0, AH_SEV_WARN = 1, AH_SEV_BAN = 2 };

typedef struct
{
	int64_t first, last;           /* unix time of the first/last occurrence */
	int     type, sev, count;
	int     ban_sec;               /* ban length for AH_BAN, else 0 */
	char    user[AH_USR_LEN];
	char    ip_from[AH_IP_LEN];
	char    ip_to[AH_IP_LEN];
	char    actor[AH_ACTOR_LEN];   /* "system" or the operator */
	char    reason[AH_REASON_LEN];
} ah_event;

void        ah_init(void);
void        ah_add(const ah_event *e);
/* Newest first. user: case-insensitive substring ("" = all); type 0 = all;
 * min_sev filters out lower severities. Returns rows written; *matched = total matches. */
int         ah_query(ah_event *out, int max, const char *user, int type, int min_sev, int *matched);
void        ah_clear(void);

#endif
