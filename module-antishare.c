#define MODULE_LOG_PREFIX "antishare"

#include "globals.h"

#ifdef CS_ANTICASC

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <math.h>
#include <time.h>
#ifndef _WIN32
#include <unistd.h>
#include <sys/stat.h>
#include <sys/wait.h>
#endif

#include "module-antishare.h"
#include "oscam-antishare-core.h"
#include "oscam-antishare-hist.h"
#include "oscam-client.h"
#include "oscam-config.h"
#include "oscam-failban.h"
#include "oscam-lock.h"
#include "oscam-llist.h"
#include "oscam-net.h"
#include "oscam-string.h"
#include "oscam-time.h"
#include "oscam-work.h"

extern CS_MUTEX_LOCK fakeuser_lock;
extern int32_t exit_oscam;

#ifdef WEBIF
#include "module-webif-lib.h"
#include "module-webif-tpl.h"
#endif

/* =============================================================================
 *  oscam.antishare  -  written in the same style as oscam.conf / oscam.user
 *
 *    [antishare]   focused protection settings (enabled, maxsids, ban)
 *    [account]     optional username exemption
 *
 * ECM cadence is learned automatically by the core. Legacy reader, channel,
 * and group sections are accepted but ignored so older files still load.
 *
 *  The active policy is confirmed concurrent-SID detection.
 *  Legacy country, relay, score, sensitivity and parallel-IP settings are ignored.
 * ============================================================================= */

#define AS_CFG_FILE    "oscam.antishare"
#define AS_OLD_STATE_FILE "oscam.antishare.state"   /* no longer used; deleted at start */
#define AS_TEXT_MAX    24000
enum { TGE_BAN = 1 };
#define AS_TG_TOKEN_LEN  64
#define AS_TG_CHAT_LEN   40

typedef struct
{
	as_conf c;                       /* what the engine uses                     */
	int     ban_minutes;
	char    tg_token[AS_TG_TOKEN_LEN];/* Telegram bot token (empty = notifications off) */
	char    tg_chat[AS_TG_CHAT_LEN];
	int     tg_events;                /* TGE_* bit mask */
	int     tg_interval;              /* minimum seconds between two Telegram messages (digest) */
	int     tg_qfrom, tg_qto;         /* quiet hours, -1 = off; only bans are sent during them */
} as_cfg;

static as_core        *g_core;
static as_cfg         *g_cfg;
static pthread_mutex_t g_lock;
static int             g_ready;


/* ----------------------------------------------------------------------------- helpers */

/* strict number parsing: "abc9" or "" is an error, never silently 0 */
static int parse_num(const char *s, double *out)
{
	char *end = NULL;
	double v;
	errno = 0;
	if(!s || !*s) { return 0; }
	v = strtod(s, &end);
	if(end == s || errno == ERANGE || !isfinite(v)) { return 0; }
	while(*end == ' ' || *end == '\t' || *end == '\r' || *end == '\n') { end++; }
	if(*end != 0) { return 0; }
	*out = v;
	return 1;
}

static void cfg_defaults(as_cfg *g)
{
	memset(g, 0, sizeof(*g));
	as_conf_defaults(&g->c);
	g->ban_minutes = 1;
	g->c.ban_base_sec = 60;
	g->tg_events = TGE_BAN;
	g->tg_interval = 60;
	g->tg_qfrom = g->tg_qto = -1;
}

static void warn_add(char *warn, size_t wsz, int ln, const char *msg, const char *what)
{
	size_t l = strlen(warn);
	if(l + 8 >= wsz) { return; }
	if(ln > 0 && what[0]) { snprintf(warn + l, wsz - l, "line %d: %s: %s\n", ln, msg, what); }
	else if(ln > 0)       { snprintf(warn + l, wsz - l, "line %d: %s\n", ln, msg); }
	else if(what[0])      { snprintf(warn + l, wsz - l, "%s: %s\n", msg, what); }
	else                  { snprintf(warn + l, wsz - l, "%s\n", msg); }
}

/* ----------------------------------------------------------------------------- parser */

enum { SEC_NONE, SEC_GLOBAL, SEC_READER, SEC_CHANNEL, SEC_ACCOUNT, SEC_GROUP };

typedef struct
{
	int kind, ln;
	char user[64];
	int ms, ex, off;
} blk;

static void blk_reset(blk *b, int kind, int ln)
{
	memset(b, 0, sizeof(*b));
	b->kind = kind; b->ln = ln; b->ms = -1;
}

static int blk_flush(as_cfg *g, blk *b, char *warn, size_t wsz, int show_lines)
{
	int lnr = show_lines ? b->ln : 0;
	if(b->kind != SEC_ACCOUNT) return 0; /* legacy reader/channel/group sections are ignored */
	if(!b->user[0]) { warn_add(warn, wsz, lnr, "[account] needs a user", ""); return 1; }
	if(g->c.nprof >= AS_MAX_PROFILES) { warn_add(warn, wsz, lnr, "too many [account] sections", ""); return 1; }
	as_profile *p = &g->c.prof[g->c.nprof++];
	memset(p, 0, sizeof(*p));
	p->streams = b->ms; p->exempt = b->ex; p->off = b->off;
	cs_strncpy(p->user, b->user, sizeof(p->user));
	return 0;
}

/* sets one option of an [account] block; returns 0 if the key is not one of them */
static int blk_option(blk *b, const char *key, const char *val, char *warn, size_t wsz, int lnr, int *errors)
{
	double v;
	if(!strcmp(key, "enabled"))            /* rule on/off: enabled = 0 keeps the rule but disables it */
	{
		if(!parse_num(val, &v) || (v != 0 && v != 1))
			{ warn_add(warn, wsz, lnr, "enabled must be 0 or 1", val); (*errors)++; }
		else b->off = !(int)v;
		return 1;
	}
	if(!strcmp(key, "countries")) return 1; /* removed legacy GeoIP option */
	if(!strcmp(key, "maxips") || !strcmp(key, "ips"))
	{
		/* Legacy per-account IP caps are accepted but no longer enforced.
		 * The source IP is not checked by Anti-Share. */
		if(!parse_num(val, &v) || v < 0 || v > 32)
		{ warn_add(warn, wsz, lnr, "maxips must be a number 0-32", val); (*errors)++; }
		return 1;
	}
	if(!strcmp(key, "maxsids") || !strcmp(key, "maxstreams") || !strcmp(key, "sids") || !strcmp(key, "exempt"))
	{
		int ok = parse_num(val, &v);
		int isex = !strcmp(key, "exempt");
		if(!ok || (isex ? (v != 0 && v != 1) : (v < 1 || v > 32)))
		{
			warn_add(warn, wsz, lnr, isex ? "exempt must be 0 or 1" : "maxsids must be a number 1-32 (use exempt=1 to skip the check)", val);
			(*errors)++;
			return 1;
		}
		if(isex) b->ex = (int)v;
		else b->ms = (int)v;
		return 1;
	}
	return 0;
}

#define NUMKEYS_MAX 32
typedef struct { const char *name, *alias; double lo, hi; } gkey;
static const gkey gkeys[] =
{
	{ "enabled",      NULL,               0,   1 },
	{ "maxsids",      "maxstreams",       1,   32 },
	{ "bantime",      "ban_minutes",      1,   100000 },
	{ "tg_interval",  NULL,               10,  3600 },
	{ "confirm",      "confirm_periods",  2,   10 },
	{ "alivefactor",  "alive_factor",     1.2, 4.0 },
	{ "minecmtime",   "min_period",       0.5, 60 },
	{ "maxecmtime",   "max_period",       2,   600 },
	{ "minsamples",   "min_samples",      3,   8 },
	{ "grace",        "alive_grace_ms",   0,   30000 },
	{ "margin",       "overlap_margin_ms",0,   30000 },
	{ NULL, NULL, 0, 0 }
};

static void apply_num(as_cfg *g, const char *name, double v)
{
	as_conf *c = &g->c;
	if(!strcmp(name, "enabled")) c->enabled = (int)v;
	else if(!strcmp(name, "maxsids")) c->def_streams = (int)v;
	else if(!strcmp(name, "bantime")) g->ban_minutes = (int)v;
	else if(!strcmp(name, "tg_interval")) g->tg_interval = (int)v;
	else if(!strcmp(name, "confirm")) c->confirm_periods = (int)v;
	else if(!strcmp(name, "alivefactor")) c->alive_factor = v;
	else if(!strcmp(name, "minecmtime")) c->min_period_ms = (int)(v * 1000);
	else if(!strcmp(name, "maxecmtime")) c->max_period_ms = (int)(v * 1000);
	else if(!strcmp(name, "minsamples")) c->min_samples = (int)v;
	else if(!strcmp(name, "grace")) c->alive_grace_ms = (int)v;
	else if(!strcmp(name, "margin")) c->overlap_margin_ms = (int)v;
}

/* Parses a whole settings text.  Returns the number of errors; bad lines are
 * skipped and described in warn[]. */
static int cfg_parse(const char *text, as_cfg *g, char *warn, size_t wsz, int show_lines)
{
	int errors = 0, ln = 0, sec = SEC_NONE;
	blk b;
	char *copy = strdup(text), *save = NULL, *line;
	cfg_defaults(g);
	warn[0] = 0;
	if(!copy) return 1;
	blk_reset(&b, SEC_NONE, 0);

	for(line = strtok_r(copy, "\n", &save); line; line = strtok_r(NULL, "\n", &save))
	{
		char buf[512];
		int lnr;
		ln++;
		lnr = show_lines ? ln : 0;
		if(strlen(line) >= sizeof(buf)) { warn_add(warn, wsz, lnr, "line too long (max 510 characters)", ""); errors++; continue; }
		cs_strncpy(buf, line, sizeof(buf));
		{ char *hash = strchr(buf, '#'); if(hash) *hash = 0; }
		trim(buf);
		if(!buf[0] || buf[0] == ';') continue;

		/* ---- [section] ---- */
		if(buf[0] == '[')
		{
			char *close = strchr(buf, ']');
			if(!close || close == buf + 1) { warn_add(warn, wsz, lnr, "bad section header", buf); errors++; continue; }
			*close = 0;
			errors += blk_flush(g, &b, warn, wsz, show_lines);
			if(!strcasecmp(buf + 1, "antishare") || !strcasecmp(buf + 1, "global")) sec = SEC_GLOBAL;
			else if(!strcasecmp(buf + 1, "reader"))  sec = SEC_READER;
			else if(!strcasecmp(buf + 1, "channel")) sec = SEC_CHANNEL;
			else if(!strcasecmp(buf + 1, "account")) sec = SEC_ACCOUNT;
			else if(!strcasecmp(buf + 1, "group"))   sec = SEC_GROUP;
			else { warn_add(warn, wsz, lnr, "unknown section (use antishare or account)", buf + 1); errors++; sec = SEC_NONE; }
			blk_reset(&b, sec, ln);
			continue;
		}

		char *eq = strchr(buf, '=');
		char *key, *val;
		if(!eq) { warn_add(warn, wsz, lnr, "expected key = value", buf); errors++; continue; }
		*eq = 0;
		key = buf; val = eq + 1;
		trim(key); trim(val);
		if(sec == SEC_GROUP || sec == SEC_READER || sec == SEC_CHANNEL) continue; /* obsolete Anti-Share overrides */

		/* Legacy Anti-Share group overrides are accepted but no longer applied. */
		if(sec == SEC_NONE && (!strcmp(key, "group") || !strcmp(key, "reader") || !strcmp(key, "channel"))) continue;

		/* ---- legacy one-line account form ---- */
		if(sec == SEC_NONE && !strcmp(key, "user"))
		{
			blk lb; char *sv = NULL, *tok, tmp[300];
			blk_reset(&lb, SEC_ACCOUNT, ln);
			cs_strncpy(tmp, val, sizeof(tmp));
			tok = strtok_r(tmp, " \t", &sv);
			if(!tok) { warn_add(warn, wsz, lnr, "missing value for", key); errors++; continue; }
			cs_strncpy(lb.user, tok, sizeof(lb.user));
			for(tok = strtok_r(NULL, " \t", &sv); tok; tok = strtok_r(NULL, " \t", &sv))
			{
				char *e2 = strchr(tok, '=');
				if(!e2) { warn_add(warn, wsz, lnr, "expected option=value", tok); errors++; break; }
				*e2++ = 0;
				if(!blk_option(&lb, tok, e2, warn, wsz, lnr, &errors)) { warn_add(warn, wsz, lnr, "unknown option", tok); errors++; break; }
			}
			errors += blk_flush(g, &lb, warn, wsz, show_lines);
			continue;
		}

		/* ---- keys inside [account] ---- */
		if(sec == SEC_ACCOUNT)
		{
			if(!strcmp(key, "user")) cs_strncpy(b.user, val, sizeof(b.user));
			else if(blk_option(&b, key, val, warn, wsz, lnr, &errors)) { }
			else { warn_add(warn, wsz, lnr, "unknown account setting", key); errors++; }
			continue;
		}

		/* ---- [antishare] / global keys ---- */
		if(!strcmp(key, "penalty") || !strcmp(key, "action"))
		{
			if(!strcasecmp(val, "log")) g->c.max_action = AS_ACT_LOG;
			else if(!strcasecmp(val, "ban") || !strcasecmp(val, "delay") || !strcasecmp(val, "fake")) g->c.max_action = AS_ACT_BAN;   /* delay/fake of old files = ban */
			else { warn_add(warn, wsz, lnr, "penalty must be log or ban", val); errors++; }
		}
		else if(!strcmp(key, "iplockmode") || !strcmp(key, "iplock_mode") || !strcmp(key, "iplock") || !strcmp(key, "ip_lock_minutes") ||
		        !strcmp(key, "historydays") || !strcmp(key, "history_days") || !strcmp(key, "flapcount") || !strcmp(key, "flap_count") || !strcmp(key, "flapwindow") || !strcmp(key, "flap_window") || !strcmp(key, "flapban"))
		{ /* IP lock and flapping were removed: ignored so older files still load. */ }
		else if(!strcmp(key, "tg_token") || !strcmp(key, "tg_chat"))
		{
			int istok = !strcmp(key, "tg_token");
			size_t i, n = strlen(val), max = istok ? AS_TG_TOKEN_LEN - 1 : AS_TG_CHAT_LEN - 1;
			int bad = n > max;
			for(i = 0; i < n && !bad; i++)
			{
				unsigned char c = (unsigned char)val[i];
				if(!(isalnum(c) || c == '_' || c == '-' || (istok && c == ':') || (!istok && c == '@'))) bad = 1;
			}
			if(bad) { warn_add(warn, wsz, lnr, istok ? "tg_token is invalid or too long" : "tg_chat is invalid or too long", istok ? "" : val); errors++; }
			else cs_strncpy(istok ? g->tg_token : g->tg_chat, val, istok ? AS_TG_TOKEN_LEN : AS_TG_CHAT_LEN);
		}
		else if(!strcmp(key, "tg_events")) { /* obsolete: Telegram sends bans only; old files are accepted */ }
		else if(!strcmp(key, "tg_quiet")) { /* obsolete: bans are always sent */ }
		else if(!strcmp(key, "relaycheck") || !strcmp(key, "relay_check") || !strcmp(key, "relaypenalty") || !strcmp(key, "relay_action") ||
		        !strcmp(key, "relayhours") || !strcmp(key, "relay_hours") || !strcmp(key, "relaychannels") || !strcmp(key, "relay_channels") ||
		        !strcmp(key, "sensitivity") || !strcmp(key, "speed") || !strcmp(key, "zaplimit") || !strcmp(key, "zap_limit") ||
		        !strcmp(key, "delaytime") || !strcmp(key, "delay_ms") || !strcmp(key, "forgettime") || !strcmp(key, "forgive_hours") ||
		        !strcmp(key, "warn_after") || !strcmp(key, "delay_after") || !strcmp(key, "fake_after") || !strcmp(key, "ban_after"))
		{ /* Removed score, relay and sensitivity options: ignored so older files still load. */ }
		else if(!strcmp(key, "countries") || !strcmp(key, "countrypenalty") ||
		        !strcmp(key, "country_mode") || !strcmp(key, "unknowncountry") ||
		        !strcmp(key, "exemptips") || !strcmp(key, "watchclean") || !strcmp(key, "watch_clean_minutes") || !strcmp(key, "maxbantime") || !strcmp(key, "ban_max_hours"))
		{ /* Removed GeoIP and exemptips options: ignored so older files still load. */ }
		else if(!strcmp(key, "readertime") || !strcmp(key, "ecmtime") || !strcmp(key, "maxips") || !strcmp(key, "ips"))
		{
			/* Legacy reader timing and IP caps are ignored; timing is automatic and
			 * the source IP is not checked. */
		}
		else
		{
			const gkey *k;
			for(k = gkeys; k->name; k++) if(!strcmp(key, k->name) || (k->alias && !strcmp(key, k->alias))) break;
			if(!k->name) { warn_add(warn, wsz, lnr, "unknown setting", key); errors++; }
			else
			{
				double v;
				if(!parse_num(val, &v) || v < k->lo || v > k->hi)
				{
					char msg[80];
					snprintf(msg, sizeof(msg), "%s must be a number %g-%g", k->name, k->lo, k->hi);
					warn_add(warn, wsz, lnr, msg, val); errors++;
				}
				else
				{
					apply_num(g, k->name, v);
				}
			}
		}
	}
	errors += blk_flush(g, &b, warn, wsz, show_lines);
	free(copy);
	if(g->c.min_period_ms >= g->c.max_period_ms)
		{ warn_add(warn, wsz, 0, "minecmtime must be less than maxecmtime", ""); errors++; }
	/* Timing is automatic. Keep a 10-second internal warm-up fallback only. */
	g->c.default_period_ms = 10000;
	/* The Anti-Share policy uses one authoritative signal: confirmed concurrent SIDs. */
	g->c.ban_base_sec = g->ban_minutes * 60;
	return errors;
}

/* ----------------------------------------------------------------------------- files */

static char *cfg_path(char *dst, size_t sz, const char *file)
{
	return get_config_filename(dst, sz, file);
}

static int read_text_file(const char *path, char *out, size_t sz)
{
	FILE *fp = fopen(path, "r");
	if(!fp) { return -1; }
	size_t n = fread(out, 1, sz - 1, fp);
	int too_large = (n == sz - 1 && fgetc(fp) != EOF);
	int failed = ferror(fp);
	out[n] = 0;
	fclose(fp);
	return failed ? -1 : too_large ? -2 : 0;
}

static int write_text_file(const char *path, const char *text)
{
	char tmp[320];
	FILE *fp;
	int rc = 0;
	if(snprintf(tmp, sizeof(tmp), "%s.tmp", path) >= (int)sizeof(tmp)) return -1;
	fp = fopen(tmp, "w");
	if(!fp) return -1;
#ifndef _WIN32
	fchmod(fileno(fp), 0600);   /* the Telegram token is stored in this file */
#endif
	if(fputs(text, fp) < 0 || fflush(fp) != 0) rc = -1;
#ifndef _WIN32
	if(rc == 0 && fsync(fileno(fp)) != 0) rc = -1;
#endif
	if(fclose(fp) != 0) rc = -1;
	if(rc == 0 && rename(tmp, path) != 0) rc = -1;
	if(rc != 0) remove(tmp);
	return rc;
}


/* ----------------------------------------------------------------------------- events, Telegram */


static const char *const type_label[AH_TYPE_MAX] = { "", "Ban", "Normal", "Unban", "Warning" };

typedef struct { int events, interval, qfrom, qto; char token[AS_TG_TOKEN_LEN], chat[AS_TG_CHAT_LEN]; } nconf_t;
static nconf_t         nconf;
static char            n_buf[3400], n_status[128];
static int             n_dropped, n_force;
static time_t          n_last_send;
static pthread_mutex_t n_lock = PTHREAD_MUTEX_INITIALIZER;

static void fmt_time(time_t t, int full, char *b, size_t sz)
{
	struct tm tmv;
	localtime_r(&t, &tmv);
	strftime(b, sz, full ? "%Y-%m-%d %H:%M:%S" : "%H:%M:%S", &tmv);
}

static void ev_add(int type, int sev, const char *user, const char *from, const char *to,
                   int ban_sec, const char *actor, const char *fmt, ...) __attribute__((format(printf, 8, 9)));
static void ev_add(int type, int sev, const char *user, const char *from, const char *to,
                   int ban_sec, const char *actor, const char *fmt, ...)
{
	ah_event e;
	va_list ap;
	memset(&e, 0, sizeof(e));
	e.type = type; e.sev = sev; e.count = 1; e.ban_sec = ban_sec;
	e.first = e.last = (int64_t)time(NULL);
	cs_strncpy(e.user, user ? user : "", sizeof(e.user));
	cs_strncpy(e.ip_from, from ? from : "", sizeof(e.ip_from));
	cs_strncpy(e.ip_to, to ? to : "", sizeof(e.ip_to));
	cs_strncpy(e.actor, actor ? actor : "system", sizeof(e.actor));
	va_start(ap, fmt);
	vsnprintf(e.reason, sizeof(e.reason), fmt, ap);
	va_end(ap);
	ah_add(&e);
}

/* ---- Telegram (through curl; the token never appears on a command line) ---- */

static void notify_conf_set(const as_cfg *g)
{
	pthread_mutex_lock(&n_lock);
	nconf.events = TGE_BAN; nconf.interval = g->tg_interval;
	nconf.qfrom = nconf.qto = -1;
	cs_strncpy(nconf.token, g->tg_token, sizeof(nconf.token));
	cs_strncpy(nconf.chat, g->tg_chat, sizeof(nconf.chat));
	pthread_mutex_unlock(&n_lock);
}

static int in_quiet_hours(const nconf_t *n)
{
	struct tm tmv;
	time_t t = time(NULL);
	int h;
	if(n->qfrom < 0 || n->qto < 0) return 0;
	localtime_r(&t, &tmv);
	h = tmv.tm_hour;
	return n->qfrom < n->qto ? (h >= n->qfrom && h < n->qto) : (h >= n->qfrom || h < n->qto);
}

static void notify_line(int evbit, int sev, int force, const char *fmt, ...) __attribute__((format(printf, 4, 5)));
static void notify_line(int evbit, int sev, int force, const char *fmt, ...)
{
	char line[300], hm[16];
	va_list ap;
	size_t l;
	pthread_mutex_lock(&n_lock);
	if(!force && (!(nconf.events & evbit) || !nconf.token[0] || !nconf.chat[0] ||
	              (sev < AH_SEV_BAN && in_quiet_hours(&nconf))))
		{ pthread_mutex_unlock(&n_lock); return; }
	fmt_time(time(NULL), 0, hm, sizeof(hm));
	l = (size_t)snprintf(line, sizeof(line), "%s ", hm);
	va_start(ap, fmt);
	vsnprintf(line + l, sizeof(line) - l, fmt, ap);
	va_end(ap);
	l = strlen(n_buf);
	if(l + strlen(line) + 2 < sizeof(n_buf)) { snprintf(n_buf + l, sizeof(n_buf) - l, "%s\n", line); }
	else n_dropped++;
	if(force) n_force = 1;
	pthread_mutex_unlock(&n_lock);
}

/* One ban as a small card for Telegram: one fact per line, with icons. */
static void notify_ban(const char *usr, const char *ip, int minutes, const char *reason)
{
	char block[420], hm[16];
	size_t l;
	pthread_mutex_lock(&n_lock);
	if(!(nconf.events & TGE_BAN) || !nconf.token[0] || !nconf.chat[0])
		{ pthread_mutex_unlock(&n_lock); return; }
	fmt_time(time(NULL), 0, hm, sizeof(hm));
	snprintf(block, sizeof(block),
	         "\xF0\x9F\x9A\xAB Ban\n"
	         "\xF0\x9F\x95\x92 Time: %s\n"
	         "\xF0\x9F\x91\xA4 User: %s\n"
	         "\xF0\x9F\x8C\x90 IP: %s\n"
	         "\xE2\x8F\xB1 Ban time: %d min\n"
	         "\xF0\x9F\x93\xBA Reason: %s\n\n",
	         hm, usr, ip, minutes, reason);
	l = strlen(n_buf);
	if(l + strlen(block) + 2 < sizeof(n_buf)) { snprintf(n_buf + l, sizeof(n_buf) - l, "%s", block); }
	else n_dropped++;
	pthread_mutex_unlock(&n_lock);
}

/* returns the HTTP status (200 = sent), 0 = curl could not run, -1 = internal error */
static int tg_send(const char *token, const char *chat, const char *text)
{
#ifdef _WIN32
	(void)token; (void)chat; (void)text;
	return -1;
#else
	int in_p[2], out_p[2], code = 0, status = 0;
	char cfgbuf[4600], resp[16] = "";
	size_t n = 0, i;
	pid_t pid;
	char *const argv[] = { "curl", "-q", "-K", "-", NULL };

	n += (size_t)snprintf(cfgbuf + n, sizeof(cfgbuf) - n,
	      "silent\nmax-time = 15\noutput = \"/dev/null\"\nwrite-out = \"%%{http_code}\"\n"
	      "url = \"https://api.telegram.org/bot%s/sendMessage\"\n"
	      "data-urlencode = \"chat_id=%s\"\ndata-urlencode = \"text=", token, chat);
	for(i = 0; text[i] && n + 8 < sizeof(cfgbuf); i++)
	{
		unsigned char c = (unsigned char)text[i];
		if(c == '\\' || c == '"') { cfgbuf[n++] = '\\'; cfgbuf[n++] = (char)c; }
		else if(c == '\n') { cfgbuf[n++] = '\\'; cfgbuf[n++] = 'n'; }
		else if(c >= 0x20 || c >= 0x80) cfgbuf[n++] = (char)c;
	}
	n += (size_t)snprintf(cfgbuf + n, sizeof(cfgbuf) - n, "\"\n");

	if(pipe(in_p) != 0) return -1;
	if(pipe(out_p) != 0) { close(in_p[0]); close(in_p[1]); return -1; }
	pid = fork();
	if(pid < 0) { close(in_p[0]); close(in_p[1]); close(out_p[0]); close(out_p[1]); return -1; }
	if(pid == 0)
	{
		int dn;
		dup2(in_p[0], 0); dup2(out_p[1], 1);
		dn = open("/dev/null", O_WRONLY);
		if(dn >= 0) dup2(dn, 2);
		for(i = 3; i < 256; i++) close((int)i);
		execvp("curl", argv);
		_exit(127);
	}
	close(in_p[0]); close(out_p[1]);
	if(write(in_p[1], cfgbuf, n) < 0) { /* curl died early; reported through the exit status */ }
	close(in_p[1]);
	{ ssize_t r = read(out_p[0], resp, sizeof(resp) - 1); if(r > 0) resp[r] = 0; }
	close(out_p[0]);
	if(waitpid(pid, &status, 0) < 0) status = 0;
	if(WIFEXITED(status) && WEXITSTATUS(status) == 127) return 0;
	code = atoi(resp);
	if(code == 0) return -3;   /* curl ran but got no HTTP answer: no connection */
	return code;
#endif
}

static void notify_pump(time_t now)
{
	char text[3600], token[AS_TG_TOKEN_LEN], chat[AS_TG_CHAT_LEN], hm[24];
	int code, dropped, forced;
	pthread_mutex_lock(&n_lock);
	if(!n_buf[0] || (!n_force && now - n_last_send < (nconf.interval > 0 ? nconf.interval : 60)) ||
	   !nconf.token[0] || !nconf.chat[0])
	{
		if(!nconf.token[0] || !nconf.chat[0]) { n_buf[0] = 0; n_dropped = 0; n_force = 0; }   /* disabled: nothing is held back */
		pthread_mutex_unlock(&n_lock);
		return;
	}
	dropped = n_dropped; forced = n_force;
	snprintf(text, sizeof(text), "%s\n\n%s", "\xF0\x9F\x9B\xA1 OSCam Anti-Share", n_buf);
	if(dropped) { size_t l = strlen(text); snprintf(text + l, sizeof(text) - l, "(+%d more, see History)\n", dropped); }
	cs_strncpy(token, nconf.token, sizeof(token));
	cs_strncpy(chat, nconf.chat, sizeof(chat));
	n_buf[0] = 0; n_dropped = 0; n_force = 0; n_last_send = now;
	pthread_mutex_unlock(&n_lock);

	code = tg_send(token, chat, text);
	fmt_time(now, 1, hm, sizeof(hm));
	pthread_mutex_lock(&n_lock);
	if(code == 200) snprintf(n_status, sizeof(n_status), "%s: sent%s", hm, forced ? " (test)" : "");
	else if(code == 0) snprintf(n_status, sizeof(n_status), "%s: failed, curl not found", hm);
	else if(code == -3) snprintf(n_status, sizeof(n_status), "%s: failed, cannot reach Telegram (check internet)", hm);
	else snprintf(n_status, sizeof(n_status), "%s: failed (HTTP %d), check token, chat id and internet", hm, code);
	pthread_mutex_unlock(&n_lock);
	if(code != 200) cs_log("antishare: Telegram not delivered (%s)", code == -3 ? "no connection" : code == 0 ? "curl not found" : code == 401 ? "bad bot token" : code == 400 ? "bad chat id" : "HTTP error");
}

/* ---- housekeeping thread: sends the Telegram digest ---- */

static void *as_housekeeping(void *UNUSED(arg))
{
	while(!exit_oscam)
	{
		time_t now;
		cs_sleepms(2000);
		now = time(NULL);
		cs_failban_purge();
		notify_pump(now);
	}
	return NULL;
}

/* ----------------------------------------------------------------------------- start-up */

static int64_t now_ms(void)
{
#ifdef CLOCK_MONOTONIC
	struct timespec ts;
	if(clock_gettime(CLOCK_MONOTONIC, &ts) == 0)
		return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
#endif
	struct timeb tp;
	cs_ftime(&tp);
	return (int64_t)tp.time * 1000 + tp.millitm;
}

static void core_ensure(void)   /* call with g_lock held */
{
	if(!g_core && g_cfg->c.enabled)
	{
		g_core = as_core_new();
		if(!g_core) { return; }
	}
}

static void log_summary(void)
{
	int i, exempt = 0;
	for(i = 0; i < g_cfg->c.nprof && i < AS_MAX_PROFILES; i++) if(g_cfg->c.prof[i].exempt) exempt++;
	cs_log("antishare %s: %s, max %d services, ban %d min, telegram %s, %d exempt",
	       g_cfg->c.enabled ? "on" : "off", g_cfg->c.max_action < AS_ACT_BAN ? "log only" : "ban mode", g_cfg->c.def_streams, g_cfg->ban_minutes,
	       (g_cfg->tg_token[0] && g_cfg->tg_chat[0]) ? "on" : "off", exempt);
}

void as_init(void)
{
	SAFE_MUTEX_INIT(&g_lock, NULL);
	g_cfg = calloc(1, sizeof(*g_cfg));
	if(!g_cfg) { return; }
	cfg_defaults(g_cfg);

	char path[256], warn[2048];
	char *text = malloc(AS_TEXT_MAX);
	if(text && read_text_file(cfg_path(path, sizeof(path), AS_CFG_FILE), text, AS_TEXT_MAX) == 0)
	{
		as_cfg *tmp = calloc(1, sizeof(*tmp));
		if(tmp)
		{
			int e = cfg_parse(text, tmp, warn, sizeof(warn), 1);
			*g_cfg = *tmp;
			free(tmp);
			if(e) { cs_log("antishare: %s has %d problem(s), those lines are ignored:\n%s", AS_CFG_FILE, e, warn); }
		}
	}
	free(text);
	{ char old[256]; remove(cfg_path(old, sizeof(old), AS_OLD_STATE_FILE)); }   /* results are not kept across restarts */
	g_ready = 1;
	SAFE_MUTEX_LOCK(&g_lock);
	core_ensure();
	SAFE_MUTEX_UNLOCK(&g_lock);
	ah_init();
	{ char old[256]; remove(cfg_path(old, sizeof(old), "oscam.antishare.history")); }   /* history is no longer kept on disk */
	notify_conf_set(g_cfg);
	start_thread("antishare housekeeping", (void *)as_housekeeping, NULL, NULL, 1, 1);
	log_summary();
}

/* ----------------------------------------------------------------------------- unban */

/* The operator removed a ban (failban page or API): drop the engine's record too,
 * otherwise the next ECM would ban the account again for the remaining time. */
void as_unban(const char *usr)
{
	if(!g_ready || !usr || !*usr) return;
	SAFE_MUTEX_LOCK(&g_lock);
	as_core_unban(g_core, usr);
	SAFE_MUTEX_UNLOCK(&g_lock);
	cs_log("antishare: UNBAN %s by admin", usr);
	ev_add(AH_UNBAN, AH_SEV_INFO, usr, "", "", 0, "admin", "unbanned by admin");
	notify_line(0, AH_SEV_INFO, 0, "UNBAN %s by admin", usr);
}

/* ----------------------------------------------------------------------------- the hook */

void as_chk(struct s_client *cl, ECM_REQUEST *er)
{
	uint8_t ip[16] = { 0 };
	uint8_t cw[16];
	char usr[AS_USR_LEN];
	as_result r;
	int enabled_now = 0;
	if(!g_ready || !cl || !er || cl->typ != 'c' || !cl->account || !cl->account->usr[0]) return;
	if(get_module(cl)->listenertype == LIS_DVBAPI) return;
#ifdef CS_CACHEEX
	if(cl->account->cacheex.mode) return;      /* a cache-exchange peer is not a viewer */
#endif
	/* called after ac_chk() and before E_FAKE is mapped to E_FOUND; only SUCCESSFUL answers count */
	if(er->rc != E_FOUND && er->rc != E_CACHE1 && er->rc != E_CACHE2 && er->rc != E_CACHEEX) return;
#ifdef IPV6SUPPORT
	memcpy(ip, &cl->ip, 16);
#else
	ip[10] = 0xFF; ip[11] = 0xFF;
	memcpy(ip + 12, &cl->ip, sizeof(cl->ip));
#endif
	memcpy(cw, er->cw, sizeof(cw));
	cs_strncpy(usr, cl->account->usr, sizeof(usr));
	SAFE_MUTEX_LOCK(&g_lock);
	enabled_now = g_cfg && g_cfg->c.enabled;
	if(enabled_now)
	{
		core_ensure();
		if(g_core)
		{
			r = as_core_ecm_ok(g_core, &g_cfg->c, usr,
			                   er->caid, er->prid, er->srvid, cw, ip, now_ms());
		}
		else enabled_now = 0;
	}
	SAFE_MUTEX_UNLOCK(&g_lock);
	if(!enabled_now) return;

	if(r.level_changed)
	{
		char ipstr[48];
		cs_strncpy(ipstr, cs_inet_ntoa(cl->ip), sizeof(ipstr));
		if(r.action == AS_ACT_NONE)
		{
			cs_log("antishare: %s is back to normal", usr);
			ev_add(AH_BACK_OK, AH_SEV_INFO, usr, "", ipstr, 0, "system", "back to normal");
		}
		else
		{
			if(r.action == AS_ACT_BAN)
			{
				ev_add(AH_BAN, AH_SEV_BAN, usr, "", ipstr, r.ban_sec, "system", "%s", r.reason);
				notify_ban(usr, ipstr, (r.ban_sec + 59) / 60, r.reason);
				cs_log("antishare: BAN %s from %s for %d min: %s", usr, ipstr, (r.ban_sec + 59) / 60, r.reason);
			}
			else
			{
				ev_add(AH_WOULD_BAN, AH_SEV_WARN, usr, "", ipstr, 0, "system", "log only: %s", r.reason);
				notify_line(0, AH_SEV_WARN, 0, "WARNING %s from %s: %s (log only)", usr, ipstr, r.reason);
				cs_log("antishare: WARNING %s from %s: %s (log only)", usr, ipstr, r.reason);
			}
		}
	}

	if(r.action == AS_ACT_BAN)
	{
		cs_add_user_ban(cl, usr, r.ban_sec);
		add_job(cl, ACTION_CLIENT_KILL, NULL, 0);
		er->rc = E_DISABLED;
	}
}

/* ============================================================================
 *  Web page (Config -> Anti-Share)
 * ============================================================================ */
#ifdef WEBIF

static const char *last_param(struct uriparams *p, const char *name)
{
	int i; const char *v = NULL;
	for(i = 0; i < p->paramcount; i++) { if(!strcmp(p->params[i], name)) { v = p->values[i]; } }
	return v;
}

/* form value without anything after a line break, so a field can never inject new lines */
static const char *one_line(struct uriparams *p, const char *name, char *buf, size_t sz)
{
	const char *v = last_param(p, name);
	size_t n;
	if(!v) { buf[0] = 0; return buf; }
	cs_strncpy(buf, v, sz);
	n = strcspn(buf, "\r\n");
	buf[n] = 0;
	trim(buf);
	return buf;
}

static void cat(char *dst, size_t sz, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
static void cat(char *dst, size_t sz, const char *fmt, ...)
{
	size_t l = strlen(dst);
	va_list ap;
	if(l + 2 >= sz) return;
	va_start(ap, fmt);
	vsnprintf(dst + l, sz - l, fmt, ap);
	va_end(ap);
}

static int valid_exception_username(const char *name)
{
	size_t i, n = name ? strlen(name) : 0;
	int literal = 0;
	if(n == 0 || n >= AS_USR_LEN) return 0;
	for(i = 0; i < n; i++)
	{
		unsigned char c = (unsigned char)name[i];
		if(c == '*' || c == '?') continue;   /* wildcard, matched by the engine */
		if(!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		     (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.' || c == '@')) return 0;
		literal++;
	}
	return literal > 0;                       /* "*" alone would exempt everyone */
}

/* The page edits one thing: the list of exempt users. The browser submits one "xn" field per row;
 * rows can be added and removed freely. */
static int collect_users(struct uriparams *p, char (*names)[AS_USR_LEN], int max)
{
	int i, n = 0;
	char buf[160];
	memset(names, 0, (size_t)max * AS_USR_LEN);
	for(i = 0; i < p->paramcount; i++)
	{
		if(!p->params[i] || strcmp(p->params[i], "xn")) continue;
		cs_strncpy(buf, p->values[i] ? p->values[i] : "", sizeof(buf));
		buf[strcspn(buf, "\r\n")] = 0;
		trim(buf);
		if(n < max) cs_strncpy(names[n], buf, AS_USR_LEN);
		n++;
	}
	return n < max ? n : max;
}

static int validate_users(char (*names)[AS_USR_LEN], int n, char *warn, size_t wsz)
{
	int i, errors = 0;
	for(i = 0; i < n; i++)
		if(names[i][0] && !valid_exception_username(names[i]))
		{
			warn_add(warn, wsz, 0, "invalid user name (allowed: letters, digits, _ - . @ * ?)", names[i]);
			errors++;
		}
	return errors;
}

static void form_to_text(struct uriparams *params, char (*names)[AS_USR_LEN], int n, const as_cfg *cur, char *out, size_t sz)
{
	char a[512];
	const char *v;
	int i, j;
	out[0] = 0;
	cat(out, sz, "# oscam.antishare - Anti-Share settings\n[antishare]\n");
	cat(out, sz, "enabled       = %d\n", (v = last_param(params, "as_enabled")) && !strcmp(v, "1") ? 1 : 0);
	cat(out, sz, "penalty       = %s\n", (v = last_param(params, "as_penalty")) && !strcmp(v, "log") ? "log" : "ban");
	cat(out, sz, "maxsids       = %s\n", one_line(params, "as_maxstreams", a, sizeof(a))[0] ? a : "1");
	cat(out, sz, "bantime       = %s\n", one_line(params, "as_bantime", a, sizeof(a))[0] ? a : "1");
	cat(out, sz, "confirm       = %s\n", one_line(params, "as_confirm", a, sizeof(a))[0] ? a : "2");
	cat(out, sz, "grace         = %s\n", one_line(params, "as_grace",   a, sizeof(a))[0] ? a : "2000");
	cat(out, sz, "margin        = %s\n", one_line(params, "as_margin",  a, sizeof(a))[0] ? a : "4000");
	{
		const char *tok = one_line(params, "as_tg_token", a, sizeof(a));
		cat(out, sz, "tg_token      = %s\n", (!tok[0] || strchr(tok, '*')) ? (cur ? cur->tg_token : "") : tok);   /* blank or masked = keep the stored token */
	}
	cat(out, sz, "tg_chat       = %s\n", one_line(params, "as_tg_chat", a, sizeof(a)));
	cat(out, sz, "tg_interval   = %s\n", one_line(params, "as_tg_interval", a, sizeof(a))[0] ? a : "60");

	for(i = 0; i < n; i++)
	{
		if(!names[i][0] || !valid_exception_username(names[i])) continue;
		for(j = 0; j < i; j++) if(!strcmp(names[j], names[i])) break;
		if(j < i) continue;                               /* duplicate row */
		cat(out, sz, "\n[account]\nuser = %s\nexempt = 1\n", names[i]);
	}

	/* Rules written by hand in the file (own maxsids for a user, or a switched-off rule) are not
	 * shown on the page; keep them when the page saves. */
	if(cur)
		for(i = 0; i < cur->c.nprof && i < AS_MAX_PROFILES; i++)
		{
			const as_profile *p = &cur->c.prof[i];
			if(!p->user[0] || (p->exempt && !p->off) || (!p->exempt && p->streams < 0)) continue;
			for(j = 0; j < n; j++) if(!strcmp(names[j], p->user)) break;
			if(j < n) continue;                           /* the page's list wins */
			cat(out, sz, "\n[account]\nuser = %s\n", p->user);
			if(p->exempt) cat(out, sz, "exempt = 1\n"); else cat(out, sz, "maxsids = %d\n", p->streams);
			if(p->off) cat(out, sz, "enabled = 0\n");
		}
}

static const char *state_html(int ban_left, char *buf, size_t sz)
{
	if(ban_left > 0) { snprintf(buf, sz, "<B>Banned</B>, %d min left", (ban_left + 59) / 60); return buf; }
	return "OK";
}

static void user_html(struct templatevars *vars, const char *user)
{
	tpl_printf(vars, TPLAPPEND, "AS_EXEDIT",
	           "<TR><TD><input name=\"xn\" maxlength=\"63\" value=\"%s\"></TD>"
	           "<TD style=\"width:1%%\"><input type=\"button\" value=\"Remove\" onclick=\"asDel(this)\"></TD></TR>\n",
	           xml_encode(vars, user));
}

/* After a failed save the page shows what the user typed, not defaults or zeros. */
static void show_field(struct templatevars *vars, struct uriparams *params, int failed,
                       const char *var, const char *field, int value)
{
	char a[64];
	if(failed && last_param(params, field))
	{
		one_line(params, field, a, sizeof(a));
		tpl_addVar(vars, TPLADD, var, xml_encode(vars, a));
	}
	else tpl_printf(vars, TPLADD, var, "%d", value);
}

static char *as_hist_page(struct templatevars *vars, struct uriparams *params);
static char *as_settings_page(struct templatevars *vars, struct uriparams *params);
static char *as_users_page(struct templatevars *vars);

/* The three pages share one plain link bar, like the OSCam log menu: Users | History | Settings. */
static void tabs_html(struct templatevars *vars, int active)
{
	static const char *const name[3] = { "Users", "History", "Settings" };
	static const char *const link[3] = { "config.html?part=antishare", "config.html?part=antishare&amp;tab=history", "config.html?part=antishare&amp;tab=settings" };
	int i;
	if(active != 2)   /* only the Settings page has something to save */
		tpl_addVar(vars, TPLADD, "AS_TABS", "<style type=\"text/css\">form[action=\"config.html\"] > input[type=\"submit\"], td.configcolsave, tr.configfirstrow { display: none !important; }</style>");
	tpl_addVar(vars, TPLAPPEND, "AS_TABS", "<DIV CLASS=\"logmenu\">");
	for(i = 0; i < 3; i++)
	{
		if(i) tpl_addVar(vars, TPLAPPEND, "AS_TABS", "&nbsp;&nbsp;|&nbsp;&nbsp;");
		if(i == active) tpl_printf(vars, TPLAPPEND, "AS_TABS", "<B>%s</B>", name[i]);
		else tpl_printf(vars, TPLAPPEND, "AS_TABS", "<A HREF=\"%s\">%s</A>", link[i], name[i]);
	}
	tpl_addVar(vars, TPLAPPEND, "AS_TABS", "</DIV><BR>");
}

char *as_webif_page(struct templatevars *vars, struct uriparams *params)
{
	if(streq(getParam(params, "tab"), "history")) return as_hist_page(vars, params);
	if(streq(getParam(params, "tab"), "settings") || streq(getParam(params, "action"), "execute")) return as_settings_page(vars, params);
	return as_users_page(vars);
}

static char *as_settings_page(struct templatevars *vars, struct uriparams *params)
{
	char warn[2048] = "";
	tabs_html(vars, 2);
	as_cfg *disp = calloc(1, sizeof(*disp));
	as_cfg *cur = calloc(1, sizeof(*cur));
	char (*names)[AS_USR_LEN] = calloc(AS_MAX_PROFILES, AS_USR_LEN);
	int i, failed = 0, nnames = 0;
	if(!disp || !cur || !names || !g_cfg) { free(disp); free(cur); free(names); return tpl_getTpl(vars, "CONFIGANTISHARE"); }
	SAFE_MUTEX_LOCK(&g_lock);
	*cur = *g_cfg;
	SAFE_MUTEX_UNLOCK(&g_lock);

	if(streq(getParam(params, "action"), "execute"))
	{
		if(cfg.http_readonly) { tpl_addMsg(vars, "WebIf is in readonly mode. No changes are possible!"); }
		else
		{
			char *text = malloc(AS_TEXT_MAX);
			if(!text) { tpl_addMsg(vars, "Not saved: out of memory"); }
			else
			{
				int e;
				text[0] = 0;
				nnames = collect_users(params, names, AS_MAX_PROFILES);
				e = validate_users(names, nnames, warn, sizeof(warn));
				if(!e)
				{
					form_to_text(params, names, nnames, cur, text, AS_TEXT_MAX);
					e = cfg_parse(text, disp, warn, sizeof(warn), 0);
				}
				if(e) { tpl_addMsg(vars, "Not saved. Fix the problems below."); failed = 1; }
				else
				{
					char path[256];
					if(write_text_file(cfg_path(path, sizeof(path), AS_CFG_FILE), text) != 0)
						{ tpl_addMsg(vars, "Not saved: cannot write oscam.antishare"); failed = 1; }
					else
					{
						SAFE_MUTEX_LOCK(&g_lock);
						*g_cfg = *disp;
						core_ensure();
						SAFE_MUTEX_UNLOCK(&g_lock);
						notify_conf_set(disp);
						log_summary();
						if(last_param(params, "as_tgtest"))
						{
							if(disp->tg_token[0] && disp->tg_chat[0])
							{
								notify_line(0, AH_SEV_INFO, 1, "\xE2\x9C\x85 Test message: Telegram works.");
								tpl_addMsg(vars, "Saved. Test message sent, see the result under Telegram.");
							}
							else tpl_addMsg(vars, "Saved. Enter bot token and chat ID to test Telegram.");
						}
						else tpl_addMsg(vars, "Saved. Active now.");
					}
				}
				free(text);
			}
		}
	}
	if(!failed)
	{
		SAFE_MUTEX_LOCK(&g_lock);
		*disp = *g_cfg;
		SAFE_MUTEX_UNLOCK(&g_lock);
	}

	{
		const char *en = last_param(params, "as_enabled"), *pen = last_param(params, "as_penalty");
		int on  = failed ? (en && !strcmp(en, "1")) : disp->c.enabled;
		int log = failed ? (pen && !strcmp(pen, "log")) : disp->c.max_action < AS_ACT_BAN;
		if(on) tpl_addVar(vars, TPLADD, "AS_ENABLED_CHK", "checked");
		tpl_addVar(vars, TPLADD, log ? "AS_PEN_LOG" : "AS_PEN_BAN", "selected");
	}
	show_field(vars, params, failed, "AS_MAXSTREAMS", "as_maxstreams", disp->c.def_streams);
	show_field(vars, params, failed, "AS_BANTIME",    "as_bantime",    disp->ban_minutes);
	show_field(vars, params, failed, "AS_CONFIRM",    "as_confirm",    disp->c.confirm_periods);
	show_field(vars, params, failed, "AS_GRACE",      "as_grace",      disp->c.alive_grace_ms);
	show_field(vars, params, failed, "AS_MARGIN",     "as_margin",     disp->c.overlap_margin_ms);
	show_field(vars, params, failed, "AS_TG_INTERVAL","as_tg_interval",disp->tg_interval);
	{
		char a[96], mask[AS_TG_TOKEN_LEN + 8];
		size_t tl = strlen(disp->tg_token);
		/* the token is never sent back to the browser in full */
		if(failed && last_param(params, "as_tg_token")) { one_line(params, "as_tg_token", a, sizeof(a)); tpl_addVar(vars, TPLADD, "AS_TG_TOKEN", xml_encode(vars, a)); }
		else { snprintf(mask, sizeof(mask), "%s%s", tl ? "****" : "", tl > 4 ? disp->tg_token + tl - 4 : ""); tpl_addVar(vars, TPLADD, "AS_TG_TOKEN", xml_encode(vars, mask)); }
		if(failed && last_param(params, "as_tg_chat")) { one_line(params, "as_tg_chat", a, sizeof(a)); tpl_addVar(vars, TPLADD, "AS_TG_CHAT", xml_encode(vars, a)); }
		else tpl_addVar(vars, TPLADD, "AS_TG_CHAT", xml_encode(vars, disp->tg_chat));
		pthread_mutex_lock(&n_lock);
		tpl_addVar(vars, TPLADD, "AS_TG_STATUS", xml_encode(vars, n_status[0] ? n_status : "nothing sent yet"));
		pthread_mutex_unlock(&n_lock);
	}
	if(warn[0])
		tpl_printf(vars, TPLADD, "AS_WARN", "<TR><TD COLSPAN=\"2\" style=\"color:#c00;white-space:pre-wrap\"><b>Problems:</b>\n%s</TD></TR>", xml_encode(vars, warn));

	/* Exempt users: one row each; rows are added and removed in the browser. */
	if(failed)
		for(i = 0; i < nnames; i++) { if(names[i][0]) user_html(vars, names[i]); }
	else
		for(i = 0; i < disp->c.nprof; i++)
		{
			const as_profile *p = &disp->c.prof[i];
			if(p->user[0] && p->exempt && !p->off) user_html(vars, p->user);
		}

	free(disp);
	free(cur);
	free(names);
	return tpl_getTpl(vars, "CONFIGANTISHARE");
}

/* ---- Users tab (first page): who is online now and who is banned ---- */
static char *as_users_page(struct templatevars *vars)
{
	as_acct_row *rows = malloc(sizeof(*rows) * 300);
	int i, na = 0;
	int64_t t = now_ms();
	tabs_html(vars, 0);
	if(rows)
	{
		SAFE_MUTEX_LOCK(&g_lock);
		if(g_core && g_cfg) na = as_core_snapshot_accounts(g_core, &g_cfg->c, t, rows, 300);
		SAFE_MUTEX_UNLOCK(&g_lock);
	}
	for(i = 0; i < na; i++)
	{
		char sb[160];
		tpl_printf(vars, TPLAPPEND, "AS_ACCTROWS", "<TR><TD>%s</TD><TD>%d</TD><TD>%s</TD></TR>\n",
		           xml_encode(vars, rows[i].usr), rows[i].streams, state_html(rows[i].ban_left_sec, sb, sizeof(sb)));
	}
	if(!na) tpl_addVar(vars, TPLADD, "AS_ACCTROWS", "<TR><TD COLSPAN=\"3\">No users</TD></TR>");
	free(rows);
	return tpl_getTpl(vars, "CONFIGANTISHAREUSERS");
}

/* ---- History tab ---- */

static char *as_hist_page(struct templatevars *vars, struct uriparams *params)
{
	char ubuf[AS_USR_LEN], tm[24];
	int i, n;
	ah_event *rows;

	one_line(params, "huser", ubuf, sizeof(ubuf));
	tabs_html(vars, 1);
	if(last_param(params, "hclear"))
	{
		if(cfg.http_readonly) tpl_addMsg(vars, "WebIf is in readonly mode. No changes are possible!");
		else ah_clear();
	}

	rows = malloc(sizeof(*rows) * AH_RING);
	n = rows ? ah_query(rows, AH_RING, ubuf, 0, 0, NULL) : 0;
	for(i = 0; i < n; i++)
	{
		const ah_event *e = &rows[i];
		char rs[1400];
		fmt_time((time_t)e->last, 1, tm, sizeof(tm));
		if(e->ban_sec > 0) snprintf(rs, sizeof(rs), "%s, %d min", xml_encode(vars, e->reason), (e->ban_sec + 59) / 60);
		else snprintf(rs, sizeof(rs), "%s", xml_encode(vars, e->reason));
		tpl_printf(vars, TPLAPPEND, "AS_HISTROWS", "<TR><TD>%s</TD><TD>%s</TD><TD>%s</TD><TD>%s</TD><TD style=\"white-space:normal\">%s</TD></TR>\n",
		           tm, xml_encode(vars, e->user), type_label[e->type], xml_encode(vars, e->ip_to), rs);
	}
	if(!n) tpl_addVar(vars, TPLADD, "AS_HISTROWS", "<TR><TD COLSPAN=\"5\">No events</TD></TR>");
	free(rows);
	tpl_addVar(vars, TPLADD, "AS_HUSER", xml_encode(vars, ubuf));
	return tpl_getTpl(vars, "CONFIGANTISHAREHISTORY");
}
#endif /* WEBIF */

#endif /* CS_ANTICASC */
