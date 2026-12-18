#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <pthread.h>
#include "oscam-antishare-hist.h"

static ah_event       *ring;
static int             head, used;          /* ring[head] is the next slot to write */
static pthread_mutex_t hlock = PTHREAD_MUTEX_INITIALIZER;

static void clean(char *dst, size_t sz, const char *src)
{
	size_t i = 0;
	if(!src) src = "";
	for(; *src && i + 1 < sz; src++) dst[i++] = (*src == '\t' || *src == '\n' || *src == '\r') ? ' ' : *src;
	dst[i] = 0;
}

void ah_init(void)
{
	pthread_mutex_lock(&hlock);
	if(!ring) ring = calloc(AH_RING, sizeof(*ring));
	head = used = 0;
	pthread_mutex_unlock(&hlock);
}

void ah_add(const ah_event *src)
{
	ah_event e;
	if(!src || !ring) return;
	e = *src;
	clean(e.user, sizeof(e.user), src->user);
	clean(e.ip_from, sizeof(e.ip_from), src->ip_from);
	clean(e.ip_to, sizeof(e.ip_to), src->ip_to);
	clean(e.actor, sizeof(e.actor), src->actor[0] ? src->actor : "system");
	clean(e.reason, sizeof(e.reason), src->reason);
	if(e.count < 1) e.count = 1;
	if(e.first <= 0) e.first = (int64_t)time(NULL);
	if(e.last < e.first) e.last = e.first;
	pthread_mutex_lock(&hlock);
	ring[head] = e;
	head = (head + 1) % AH_RING;
	if(used < AH_RING) used++;
	pthread_mutex_unlock(&hlock);
}

int ah_query(ah_event *out, int max, const char *user, int type, int min_sev, int *matched)
{
	int i, n = 0, m = 0;
	pthread_mutex_lock(&hlock);
	for(i = 0; i < used; i++)
	{
		const ah_event *e = &ring[(head - 1 - i + 2 * AH_RING) % AH_RING];   /* newest first */
		if(type > 0 && e->type != type) continue;
		if(e->sev < min_sev) continue;
		if(user && *user && !strcasestr(e->user, user)) continue;
		m++;
		if(out && n < max) out[n++] = *e;
	}
	pthread_mutex_unlock(&hlock);
	if(matched) *matched = m;
	return n;
}

void ah_clear(void)
{
	pthread_mutex_lock(&hlock);
	head = used = 0;
	pthread_mutex_unlock(&hlock);
}
