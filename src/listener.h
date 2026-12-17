/* The polkit listener: a PolkitAgentListener subclass, which GObject
 * needs in C, that hands each authentication request to the agent
 * (agent.zig) and lets it answer later. */
#ifndef WS_LISTENER_H
#define WS_LISTENER_H

#ifndef POLKIT_AGENT_I_KNOW_API_IS_SUBJECT_TO_CHANGE
#define POLKIT_AGENT_I_KNOW_API_IS_SUBJECT_TO_CHANGE
#endif
#include <polkitagent/polkitagent.h>

/* A request: polkitd's BeginAuthentication. The strings and the list
 * last only for the call; `task` is the agent's to answer with
 * ws_task_finish. `cancellable` fires on polkitd's CancelAuthentication. */
typedef void (*WsBeginFn)(void *ctx, GTask *task, const gchar *action_id,
                          const gchar *message, const gchar *icon_name,
                          const gchar *cookie, GList *identities,
                          GCancellable *cancellable);

PolkitAgentListener *ws_listener_new(WsBeginFn begin, void *ctx);

/* Answers a request and drops `task`: done, or dismissed by the user
 * (or cancelled by polkitd). polkitd learns whether the password was
 * right from its helper, not from this answer. */
void ws_task_finish(GTask *task, gboolean dismissed);

#endif
