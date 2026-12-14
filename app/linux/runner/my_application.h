#ifndef FLUTTER_MY_APPLICATION_H_
#define FLUTTER_MY_APPLICATION_H_

#include <gtk/gtk.h>

G_DECLARE_FINAL_TYPE(MyApplication,
                     my_application,
                     MY,
                     APPLICATION,
                     GtkApplication)

/**
 * my_application_new:
 *
 * Creates a new Flutter-based application.
 *
 * Returns: a new #MyApplication.
 */
MyApplication* my_application_new();

/**
 * my_application_set_initial_deep_link:
 *
 * Stores a scrubbed `porta://` launch URI so Flutter can consume it over the
 * desktop tray channel without leaving the token in process `argv`.
 */
void my_application_set_initial_deep_link(MyApplication* self,
                                          const gchar* uri);

#endif  // FLUTTER_MY_APPLICATION_H_
