#include "my_application.h"

#include <flutter_linux/flutter_linux.h>
#include <gio/gio.h>

#include <cstring>

#include "flutter/generated_plugin_registrant.h"

static constexpr char kSniIntrospectionXml[] =
    "<node>"
    "  <interface name='org.kde.StatusNotifierItem'>"
    "    <property name='Category' type='s' access='read'/>"
    "    <property name='Id' type='s' access='read'/>"
    "    <property name='Title' type='s' access='read'/>"
    "    <property name='Status' type='s' access='read'/>"
    "    <property name='IconName' type='s' access='read'/>"
    "    <property name='ItemIsMenu' type='b' access='read'/>"
    "    <method name='Activate'>"
    "      <arg name='x' type='i' direction='in'/>"
    "      <arg name='y' type='i' direction='in'/>"
    "    </method>"
    "    <method name='SecondaryActivate'>"
    "      <arg name='x' type='i' direction='in'/>"
    "      <arg name='y' type='i' direction='in'/>"
    "    </method>"
    "    <method name='ContextMenu'>"
    "      <arg name='x' type='i' direction='in'/>"
    "      <arg name='y' type='i' direction='in'/>"
    "    </method>"
    "    <signal name='NewTitle'/>"
    "    <signal name='NewIcon'/>"
    "    <signal name='NewStatus'>"
    "      <arg name='status' type='s'/>"
    "    </signal>"
    "  </interface>"
    "</node>";

struct TrayProfileEntry {
  gchar* id;
  gchar* name;
  gboolean active;
  gboolean selected;
};

static void tray_profile_entry_free(gpointer data) {
  auto* entry = static_cast<TrayProfileEntry*>(data);
  if (entry != nullptr) {
    g_free(entry->id);
    g_free(entry->name);
    g_free(entry);
  }
}

struct _MyApplication {
  GtkApplication parent_instance;
  char** dart_entrypoint_arguments;
  GtkWindow* main_window;
  FlMethodChannel* tray_channel;
  GDBusConnection* dbus;
  GCancellable* dbus_cancellable;
  guint sni_registration_id;
  guint sni_watcher_id;
  gchar* tray_title;
  gchar* tray_exit;
  gboolean tray_connected;
  gboolean tray_running;
  gboolean tray_has_multi_gateway;
  GPtrArray* tray_profiles;
  GtkWidget* tray_menu;
  gchar* initial_deep_link;
};

G_DEFINE_TYPE(MyApplication, my_application, GTK_TYPE_APPLICATION)

static void tray_menu_show_cb(GtkMenuItem* /*item*/, gpointer user_data) {
  MyApplication* self = MY_APPLICATION(user_data);
  if (self->main_window != nullptr) {
    gtk_widget_show(GTK_WIDGET(self->main_window));
    gtk_window_present(self->main_window);
  }
}

static void tray_menu_toggle_cb(GtkMenuItem* /*item*/, gpointer user_data) {
  MyApplication* self = MY_APPLICATION(user_data);
  if (self->tray_channel != nullptr) {
    fl_method_channel_invoke_method(self->tray_channel, "toggleConnection",
                                    nullptr, nullptr, nullptr, nullptr);
  }
}

static void tray_menu_fastest_cb(GtkMenuItem* /*item*/, gpointer user_data) {
  MyApplication* self = MY_APPLICATION(user_data);
  if (self->tray_channel != nullptr) {
    fl_method_channel_invoke_method(self->tray_channel, "fastestExit", nullptr,
                                    nullptr, nullptr, nullptr);
  }
}

static void tray_menu_select_profile_cb(GtkMenuItem* item, gpointer user_data) {
  MyApplication* self = MY_APPLICATION(user_data);
  const gchar* id =
      static_cast<const gchar*>(g_object_get_data(G_OBJECT(item), "profile-id"));
  if (self->tray_channel != nullptr && id != nullptr && *id != '\0') {
    g_autoptr(FlValue) arg = fl_value_new_string(id);
    fl_method_channel_invoke_method(self->tray_channel, "selectProfile", arg,
                                    nullptr, nullptr, nullptr);
  }
}

static void tray_menu_quit_cb(GtkMenuItem* /*item*/, gpointer user_data) {
  MyApplication* self = MY_APPLICATION(user_data);
  if (self->main_window != nullptr) {
    gtk_window_close(self->main_window);
  } else {
    g_application_quit(G_APPLICATION(self));
  }
}

static void show_sni_context_menu(MyApplication* self, gint x, gint y) {
  if (self->tray_menu != nullptr) {
    gtk_widget_destroy(self->tray_menu);
    self->tray_menu = nullptr;
  }
  GtkWidget* menu = gtk_menu_new();
  if (self->tray_title != nullptr && *self->tray_title != '\0') {
    GtkWidget* header = gtk_menu_item_new_with_label(self->tray_title);
    gtk_widget_set_sensitive(header, FALSE);
    gtk_menu_shell_append(GTK_MENU_SHELL(menu), header);
    if (self->tray_connected && self->tray_exit != nullptr &&
        *self->tray_exit != '\0') {
      g_autofree gchar* exit_label =
          g_strdup_printf("Exit: %s", self->tray_exit);
      GtkWidget* exit_item = gtk_menu_item_new_with_label(exit_label);
      gtk_widget_set_sensitive(exit_item, FALSE);
      gtk_menu_shell_append(GTK_MENU_SHELL(menu), exit_item);
    }
    gtk_menu_shell_append(GTK_MENU_SHELL(menu), gtk_separator_menu_item_new());
  }

  GtkWidget* toggle_item = gtk_menu_item_new_with_label(
      self->tray_running ? "Disconnect" : "Connect");
  g_signal_connect(toggle_item, "activate", G_CALLBACK(tray_menu_toggle_cb),
                   self);
  gtk_menu_shell_append(GTK_MENU_SHELL(menu), toggle_item);

  if (self->tray_has_multi_gateway) {
    GtkWidget* fastest_item =
        gtk_menu_item_new_with_label("Switch to Fastest Exit");
    g_signal_connect(fastest_item, "activate", G_CALLBACK(tray_menu_fastest_cb),
                     self);
    gtk_menu_shell_append(GTK_MENU_SHELL(menu), fastest_item);
  }

  if (self->tray_profiles != nullptr && self->tray_profiles->len > 0) {
    gtk_menu_shell_append(GTK_MENU_SHELL(menu), gtk_separator_menu_item_new());
    for (guint i = 0; i < self->tray_profiles->len; i++) {
      auto* entry =
          static_cast<TrayProfileEntry*>(g_ptr_array_index(self->tray_profiles, i));
      g_autofree gchar* label = g_strdup_printf(
          "%s%s", entry->active ? "● " : (entry->selected ? "✓ " : "   "),
          entry->name ? entry->name : "");
      GtkWidget* pitem = gtk_menu_item_new_with_label(label);
      g_object_set_data_full(G_OBJECT(pitem), "profile-id", g_strdup(entry->id),
                             g_free);
      g_signal_connect(pitem, "activate",
                       G_CALLBACK(tray_menu_select_profile_cb), self);
      gtk_menu_shell_append(GTK_MENU_SHELL(menu), pitem);
    }
  }

  gtk_menu_shell_append(GTK_MENU_SHELL(menu), gtk_separator_menu_item_new());

  GtkWidget* show_item = gtk_menu_item_new_with_label("Show Porta");
  g_signal_connect(show_item, "activate", G_CALLBACK(tray_menu_show_cb), self);
  gtk_menu_shell_append(GTK_MENU_SHELL(menu), show_item);

  GtkWidget* quit_item = gtk_menu_item_new_with_label("Quit Porta");
  g_signal_connect(quit_item, "activate", G_CALLBACK(tray_menu_quit_cb), self);
  gtk_menu_shell_append(GTK_MENU_SHELL(menu), quit_item);

  gtk_widget_show_all(menu);
  self->tray_menu = menu;

  // D-Bus ContextMenu callbacks have no active GDK trigger event, so pass an
  // explicit GdkWindow and (x, y) rectangle to gtk_menu_popup_at_rect.
  GdkWindow* anchor = gdk_get_default_root_window();
  if (anchor == nullptr && self->main_window != nullptr) {
    anchor = gtk_widget_get_window(GTK_WIDGET(self->main_window));
  }
  if (anchor != nullptr) {
    GdkRectangle rect = {x, y, 1, 1};
    gtk_menu_popup_at_rect(GTK_MENU(menu), anchor, &rect,
                           GDK_GRAVITY_NORTH_WEST, GDK_GRAVITY_NORTH_WEST,
                           nullptr);
  }
}

static void sni_handle_method_call(GDBusConnection* /*connection*/,
                                   const gchar* /*sender*/,
                                   const gchar* /*object_path*/,
                                   const gchar* /*interface_name*/,
                                   const gchar* method_name,
                                   GVariant* parameters,
                                   GDBusMethodInvocation* invocation,
                                   gpointer user_data) {
  MyApplication* self = MY_APPLICATION(user_data);
  if (g_strcmp0(method_name, "Activate") == 0) {
    if (self->main_window != nullptr) {
      gtk_widget_show(GTK_WIDGET(self->main_window));
      gtk_window_present(self->main_window);
    }
    g_dbus_method_invocation_return_value(invocation, nullptr);
  } else if (g_strcmp0(method_name, "SecondaryActivate") == 0) {
    if (self->tray_channel != nullptr) {
      fl_method_channel_invoke_method(self->tray_channel, "toggleConnection",
                                      nullptr, nullptr, nullptr, nullptr);
    }
    g_dbus_method_invocation_return_value(invocation, nullptr);
  } else if (g_strcmp0(method_name, "ContextMenu") == 0) {
    gint x = 0;
    gint y = 0;
    if (parameters != nullptr &&
        g_variant_is_of_type(parameters, G_VARIANT_TYPE("(ii)"))) {
      g_variant_get(parameters, "(ii)", &x, &y);
    }
    show_sni_context_menu(self, x, y);
    g_dbus_method_invocation_return_value(invocation, nullptr);
  } else {
    g_dbus_method_invocation_return_error(
        invocation, G_DBUS_ERROR, G_DBUS_ERROR_UNKNOWN_METHOD,
        "Unknown method %s", method_name);
  }
}

static GVariant* sni_handle_get_property(GDBusConnection* /*connection*/,
                                         const gchar* /*sender*/,
                                         const gchar* /*object_path*/,
                                         const gchar* /*interface_name*/,
                                         const gchar* property_name,
                                         GError** /*error*/,
                                         gpointer user_data) {
  MyApplication* self = MY_APPLICATION(user_data);
  if (g_strcmp0(property_name, "Category") == 0) {
    return g_variant_new_string("ApplicationStatus");
  }
  if (g_strcmp0(property_name, "Id") == 0) {
    return g_variant_new_string("dev.porta.Porta");
  }
  if (g_strcmp0(property_name, "Title") == 0) {
    return g_variant_new_string(self->tray_title ? self->tray_title : "Porta");
  }
  if (g_strcmp0(property_name, "Status") == 0) {
    return g_variant_new_string("Active");
  }
  if (g_strcmp0(property_name, "IconName") == 0) {
    return g_variant_new_string(self->tray_connected ? "security-high"
                                                     : "security-low");
  }
  if (g_strcmp0(property_name, "ItemIsMenu") == 0) {
    return g_variant_new_boolean(FALSE);
  }
  return nullptr;
}

static const GDBusInterfaceVTable kSniVTable = {
    sni_handle_method_call,
    sni_handle_get_property,
    nullptr,
    {nullptr},
};

static void sni_watcher_appeared_cb(GDBusConnection* connection,
                                    const gchar* /*name*/,
                                    const gchar* /*name_owner*/,
                                    gpointer user_data) {
  MyApplication* self = MY_APPLICATION(user_data);
  if (self->sni_registration_id == 0) {
    return;
  }
  g_dbus_connection_call(
      connection, "org.kde.StatusNotifierWatcher", "/StatusNotifierWatcher",
      "org.kde.StatusNotifierWatcher", "RegisterStatusNotifierItem",
      g_variant_new("(s)", "/StatusNotifierItem"), nullptr,
      G_DBUS_CALL_FLAGS_NONE, -1, self->dbus_cancellable, nullptr, nullptr);
}

static void register_sni_on_bus(GObject* /*source*/, GAsyncResult* res,
                                gpointer user_data) {
  g_autoptr(GError) error = nullptr;
  GDBusConnection* bus = g_bus_get_finish(res, &error);
  if (bus == nullptr) {
    return;
  }
  if (g_error_matches(error, G_IO_ERROR, G_IO_ERROR_CANCELLED)) {
    g_object_unref(bus);
    return;
  }
  MyApplication* self = MY_APPLICATION(user_data);
  if (self->dbus_cancellable != nullptr &&
      g_cancellable_is_cancelled(self->dbus_cancellable)) {
    g_object_unref(bus);
    return;
  }
  self->dbus = bus;
  g_autoptr(GDBusNodeInfo) node_info =
      g_dbus_node_info_new_for_xml(kSniIntrospectionXml, &error);
  if (node_info == nullptr) {
    return;
  }
  self->sni_registration_id = g_dbus_connection_register_object(
      self->dbus, "/StatusNotifierItem", node_info->interfaces[0], &kSniVTable,
      self, nullptr, &error);
  if (self->sni_registration_id == 0) {
    return;
  }
  self->sni_watcher_id = g_bus_watch_name_on_connection(
      self->dbus, "org.kde.StatusNotifierWatcher",
      G_BUS_NAME_WATCHER_FLAGS_NONE, sni_watcher_appeared_cb, nullptr, self,
      nullptr);
}

static void tray_method_call_cb(FlMethodChannel* /*channel*/,
                                FlMethodCall* method_call,
                                gpointer user_data) {
  MyApplication* self = MY_APPLICATION(user_data);
  const gchar* name = fl_method_call_get_name(method_call);
  if (g_strcmp0(name, "consumeInitialLink") == 0) {
    g_autoptr(FlValue) response = nullptr;
    if (self->initial_deep_link != nullptr) {
      response = fl_value_new_string(self->initial_deep_link);
      std::memset(self->initial_deep_link, 0,
                  std::strlen(self->initial_deep_link));
      g_clear_pointer(&self->initial_deep_link, g_free);
    }
    fl_method_call_respond_success(method_call, response, nullptr);
    return;
  }
  if (g_strcmp0(name, "notify") == 0) {
    FlValue* args = fl_method_call_get_args(method_call);
    const gchar* title = "Porta";
    const gchar* body = "";
    if (args != nullptr && fl_value_get_type(args) == FL_VALUE_TYPE_MAP) {
      FlValue* t = fl_value_lookup_string(args, "title");
      if (t != nullptr && fl_value_get_type(t) == FL_VALUE_TYPE_STRING) {
        title = fl_value_get_string(t);
      }
      FlValue* b = fl_value_lookup_string(args, "body");
      if (b != nullptr && fl_value_get_type(b) == FL_VALUE_TYPE_STRING) {
        body = fl_value_get_string(b);
      }
    }
    if (self->dbus != nullptr) {
      GVariantBuilder actions_builder;
      g_variant_builder_init(&actions_builder, G_VARIANT_TYPE("as"));
      GVariantBuilder hints_builder;
      g_variant_builder_init(&hints_builder, G_VARIANT_TYPE("a{sv}"));
      g_dbus_connection_call(
          self->dbus, "org.freedesktop.Notifications",
          "/org/freedesktop/Notifications", "org.freedesktop.Notifications",
          "Notify",
          g_variant_new("(susssasa{sv}i)", "Porta", (guint32)0, "security-high",
                        title, body, &actions_builder, &hints_builder,
                        (gint32)5000),
          nullptr, G_DBUS_CALL_FLAGS_NONE, -1, self->dbus_cancellable, nullptr,
          nullptr);
    }
    fl_method_call_respond_success(method_call, nullptr, nullptr);
    return;
  }
  if (g_strcmp0(name, "updateTray") == 0) {
    FlValue* args = fl_method_call_get_args(method_call);
    const gchar* status = "Disconnected";
    const gchar* profile = "";
    const gchar* exit_summary = "";
    gboolean connected = FALSE;
    gboolean running = FALSE;
    gboolean has_multi = FALSE;
    GPtrArray* next_profiles = g_ptr_array_new_with_free_func(tray_profile_entry_free);
    if (args != nullptr && fl_value_get_type(args) == FL_VALUE_TYPE_MAP) {
      FlValue* s = fl_value_lookup_string(args, "status");
      if (s != nullptr && fl_value_get_type(s) == FL_VALUE_TYPE_STRING) {
        status = fl_value_get_string(s);
      }
      FlValue* p = fl_value_lookup_string(args, "profile");
      if (p != nullptr && fl_value_get_type(p) == FL_VALUE_TYPE_STRING) {
        profile = fl_value_get_string(p);
      }
      FlValue* ex = fl_value_lookup_string(args, "exit");
      if (ex != nullptr && fl_value_get_type(ex) == FL_VALUE_TYPE_STRING) {
        exit_summary = fl_value_get_string(ex);
      }
      FlValue* c = fl_value_lookup_string(args, "connected");
      if (c != nullptr && fl_value_get_type(c) == FL_VALUE_TYPE_BOOL) {
        connected = fl_value_get_bool(c);
      }
      FlValue* r = fl_value_lookup_string(args, "running");
      if (r != nullptr && fl_value_get_type(r) == FL_VALUE_TYPE_BOOL) {
        running = fl_value_get_bool(r);
      }
      FlValue* hm = fl_value_lookup_string(args, "hasMultiGateway");
      if (hm != nullptr && fl_value_get_type(hm) == FL_VALUE_TYPE_BOOL) {
        has_multi = fl_value_get_bool(hm);
      }
      FlValue* list = fl_value_lookup_string(args, "profiles");
      if (list != nullptr && fl_value_get_type(list) == FL_VALUE_TYPE_LIST) {
        const size_t n = fl_value_get_length(list);
        for (size_t i = 0; i < n && i < 16; i++) {
          FlValue* item = fl_value_get_list_value(list, i);
          if (item == nullptr || fl_value_get_type(item) != FL_VALUE_TYPE_MAP) {
            continue;
          }
          FlValue* id_v = fl_value_lookup_string(item, "id");
          FlValue* name_v = fl_value_lookup_string(item, "name");
          if (id_v == nullptr || fl_value_get_type(id_v) != FL_VALUE_TYPE_STRING ||
              name_v == nullptr || fl_value_get_type(name_v) != FL_VALUE_TYPE_STRING) {
            continue;
          }
          auto* entry = g_new0(TrayProfileEntry, 1);
          entry->id = g_strdup(fl_value_get_string(id_v));
          entry->name = g_strdup(fl_value_get_string(name_v));
          FlValue* act_v = fl_value_lookup_string(item, "active");
          entry->active = (act_v != nullptr && fl_value_get_type(act_v) == FL_VALUE_TYPE_BOOL)
                              ? fl_value_get_bool(act_v)
                              : FALSE;
          FlValue* sel_v = fl_value_lookup_string(item, "selected");
          entry->selected = (sel_v != nullptr && fl_value_get_type(sel_v) == FL_VALUE_TYPE_BOOL)
                                ? fl_value_get_bool(sel_v)
                                : FALSE;
          g_ptr_array_add(next_profiles, entry);
        }
      }
    }
    g_free(self->tray_title);
    if (profile != nullptr && std::strlen(profile) > 0) {
      self->tray_title = g_strdup_printf("Porta — %s (%s)", status, profile);
    } else {
      self->tray_title = g_strdup_printf("Porta — %s", status);
    }
    g_free(self->tray_exit);
    self->tray_exit = (exit_summary != nullptr && *exit_summary != '\0')
                          ? g_strdup(exit_summary)
                          : nullptr;
    self->tray_connected = connected;
    self->tray_running = running || connected;
    self->tray_has_multi_gateway = has_multi;
    if (self->tray_profiles != nullptr) {
      g_ptr_array_unref(self->tray_profiles);
    }
    self->tray_profiles = next_profiles;
    if (self->dbus != nullptr && self->sni_registration_id != 0) {
      g_dbus_connection_emit_signal(
          self->dbus, nullptr, "/StatusNotifierItem",
          "org.kde.StatusNotifierItem", "NewTitle", nullptr, nullptr);
      g_dbus_connection_emit_signal(
          self->dbus, nullptr, "/StatusNotifierItem",
          "org.kde.StatusNotifierItem", "NewIcon", nullptr, nullptr);
    }
    fl_method_call_respond_success(method_call, nullptr, nullptr);
    return;
  }
  fl_method_call_respond_not_implemented(method_call, nullptr);
}

// Called when first Flutter frame received.
static void first_frame_cb(MyApplication* self, FlView* view) {
  gtk_widget_show(gtk_widget_get_toplevel(GTK_WIDGET(view)));
}

// Implements GApplication::activate.
static void my_application_activate(GApplication* application) {
  MyApplication* self = MY_APPLICATION(application);

  GtkWindow* window =
      GTK_WINDOW(gtk_application_window_new(GTK_APPLICATION(application)));
  self->main_window = window;
  gtk_window_set_default_size(window, 500, 780);

  gtk_window_set_title(window, "Porta");

  g_autoptr(FlDartProject) project = fl_dart_project_new();
  fl_dart_project_set_dart_entrypoint_arguments(
      project, self->dart_entrypoint_arguments);

  FlView* view = fl_view_new(project);
  GdkRGBA background_color;
  gdk_rgba_parse(&background_color, "#0B1120");
  fl_view_set_background_color(view, &background_color);
  gtk_widget_show(GTK_WIDGET(view));
  gtk_container_add(GTK_CONTAINER(window), GTK_WIDGET(view));

  // Show the window when Flutter renders.
  // Requires the view to be realized so we can start rendering.
  g_signal_connect_swapped(view, "first-frame", G_CALLBACK(first_frame_cb),
                           self);
  gtk_widget_realize(GTK_WIDGET(view));

  fl_register_plugins(FL_PLUGIN_REGISTRY(view));

  g_autoptr(FlStandardMethodCodec) codec = fl_standard_method_codec_new();
  self->tray_channel = fl_method_channel_new(
      fl_engine_get_binary_messenger(fl_view_get_engine(view)),
      "dev.porta/desktop_tray", FL_METHOD_CODEC(codec));
  fl_method_channel_set_method_call_handler(
      self->tray_channel, tray_method_call_cb, self, nullptr);
  self->dbus_cancellable = g_cancellable_new();
  g_bus_get(G_BUS_TYPE_SESSION, self->dbus_cancellable, register_sni_on_bus,
            self);

  gtk_widget_grab_focus(GTK_WIDGET(view));
}

// Implements GApplication::local_command_line.
static gboolean my_application_local_command_line(GApplication* application,
                                                  gchar*** arguments,
                                                  int* exit_status) {
  MyApplication* self = MY_APPLICATION(application);
  // Strip out the first argument as it is the binary name.
  self->dart_entrypoint_arguments = g_strdupv(*arguments + 1);

  g_autoptr(GError) error = nullptr;
  if (!g_application_register(application, nullptr, &error)) {
    g_warning("Failed to register: %s", error->message);
    *exit_status = 1;
    return TRUE;
  }

  g_application_activate(application);
  *exit_status = 0;

  return TRUE;
}

// Implements GApplication::startup.
static void my_application_startup(GApplication* application) {
  G_APPLICATION_CLASS(my_application_parent_class)->startup(application);
}

// Implements GApplication::shutdown.
static void my_application_shutdown(GApplication* application) {
  MyApplication* self = MY_APPLICATION(application);
  if (self->dbus_cancellable != nullptr) {
    g_cancellable_cancel(self->dbus_cancellable);
    g_clear_object(&self->dbus_cancellable);
  }
  if (self->sni_watcher_id != 0) {
    g_bus_unwatch_name(self->sni_watcher_id);
    self->sni_watcher_id = 0;
  }
  if (self->dbus != nullptr && self->sni_registration_id != 0) {
    g_dbus_connection_unregister_object(self->dbus, self->sni_registration_id);
    self->sni_registration_id = 0;
  }
  if (self->tray_menu != nullptr) {
    gtk_widget_destroy(self->tray_menu);
    self->tray_menu = nullptr;
  }
  g_clear_object(&self->dbus);
  g_clear_object(&self->tray_channel);
  self->main_window = nullptr;
  G_APPLICATION_CLASS(my_application_parent_class)->shutdown(application);
}

// Implements GObject::dispose.
static void my_application_dispose(GObject* object) {
  MyApplication* self = MY_APPLICATION(object);
  g_clear_pointer(&self->dart_entrypoint_arguments, g_strfreev);
  g_clear_pointer(&self->tray_title, g_free);
  g_clear_pointer(&self->tray_exit, g_free);
  g_clear_pointer(&self->tray_profiles, g_ptr_array_unref);
  if (self->initial_deep_link != nullptr) {
    std::memset(self->initial_deep_link, 0,
                std::strlen(self->initial_deep_link));
    g_clear_pointer(&self->initial_deep_link, g_free);
  }
  G_OBJECT_CLASS(my_application_parent_class)->dispose(object);
}

static void my_application_class_init(MyApplicationClass* klass) {
  G_APPLICATION_CLASS(klass)->activate = my_application_activate;
  G_APPLICATION_CLASS(klass)->local_command_line =
      my_application_local_command_line;
  G_APPLICATION_CLASS(klass)->startup = my_application_startup;
  G_APPLICATION_CLASS(klass)->shutdown = my_application_shutdown;
  G_OBJECT_CLASS(klass)->dispose = my_application_dispose;
}

static void my_application_init(MyApplication* self) {}

void my_application_set_initial_deep_link(MyApplication* self,
                                          const gchar* uri) {
  if (self->initial_deep_link != nullptr) {
    std::memset(self->initial_deep_link, 0,
                std::strlen(self->initial_deep_link));
    g_clear_pointer(&self->initial_deep_link, g_free);
  }
  if (uri != nullptr && *uri != '\0') {
    self->initial_deep_link = g_strdup(uri);
  }
}

MyApplication* my_application_new() {
  // Set the program name to the application ID, which helps various systems
  // like GTK and desktop environments map this running application to its
  // corresponding .desktop file. This ensures better integration by allowing
  // the application to be recognized beyond its binary name.
  g_set_prgname(APPLICATION_ID);

  return MY_APPLICATION(g_object_new(my_application_get_type(),
                                     "application-id", APPLICATION_ID, "flags",
                                     G_APPLICATION_NON_UNIQUE, nullptr));
}
