/* See listener.h. */
#include "listener.h"

typedef struct {
	PolkitAgentListener parent;
	WsBeginFn begin;
	void *ctx;
} WsListener;

typedef struct {
	PolkitAgentListenerClass parent_class;
} WsListenerClass;

G_DEFINE_TYPE(WsListener, ws_listener, POLKIT_AGENT_TYPE_LISTENER)

static void initiate(PolkitAgentListener *listener, const gchar *action_id,
                     const gchar *message, const gchar *icon_name,
                     PolkitDetails *details, const gchar *cookie,
                     GList *identities, GCancellable *cancellable,
                     GAsyncReadyCallback callback, gpointer user_data)
{
	WsListener *l = (WsListener *)listener;
	(void)details;
	/* No cancellable for the task itself: the agent answers a cancelled
	 * request once its helper has gone, as "dismissed". */
	GTask *task = g_task_new(listener, NULL, callback, user_data);
	l->begin(l->ctx, task, action_id, message, icon_name, cookie, identities, cancellable);
}

static gboolean initiate_finish(PolkitAgentListener *listener, GAsyncResult *res, GError **error)
{
	(void)listener;
	return g_task_propagate_boolean(G_TASK(res), error);
}

static void ws_listener_class_init(WsListenerClass *klass)
{
	PolkitAgentListenerClass *lc = POLKIT_AGENT_LISTENER_CLASS(klass);
	lc->initiate_authentication = initiate;
	lc->initiate_authentication_finish = initiate_finish;
}

static void ws_listener_init(WsListener *l)
{
	(void)l;
}

PolkitAgentListener *ws_listener_new(WsBeginFn begin, void *ctx)
{
	WsListener *l = g_object_new(ws_listener_get_type(), NULL);
	l->begin = begin;
	l->ctx = ctx;
	return POLKIT_AGENT_LISTENER(l);
}

void ws_task_finish(GTask *task, gboolean dismissed)
{
	if (dismissed)
		g_task_return_new_error(task, POLKIT_ERROR, POLKIT_ERROR_CANCELLED,
		                        "Authentication dialog was dismissed by the user");
	else
		g_task_return_boolean(task, TRUE);
	g_object_unref(task);
}
