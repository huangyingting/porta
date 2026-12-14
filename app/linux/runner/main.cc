#include "my_application.h"

#include <cstring>

int main(int argc, char** argv) {
  g_autoptr(MyApplication) app = my_application_new();
  // Extract and scrub any `porta://` deep link from process argv before GLib
  // starts so embedded tokens do not linger in `/proc/<pid>/cmdline`.
  int kept = 1;
  bool captured = false;
  for (int i = 1; i < argc; ++i) {
    if (argv[i] != nullptr &&
        g_ascii_strncasecmp(argv[i], "porta://", 8) == 0) {
      if (!captured) {
        my_application_set_initial_deep_link(app, argv[i]);
        captured = true;
      }
      std::memset(argv[i], 0, std::strlen(argv[i]));
      continue;
    }
    argv[kept++] = argv[i];
  }
  argc = kept;
  argv[argc] = nullptr;
  return g_application_run(G_APPLICATION(app), argc, argv);
}
