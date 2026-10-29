/* MXUTI GTK3 control centre.
 * Calls the tested CLI. Contains no build, sign, package or trust
 * logic of its own — every action shells out to ./build/mxuti. */

#include <gtk/gtk.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include "mxuti/scanner.h"

static GtkWidget *output_view = NULL;
static char mxuti_path[8192];

static void apply_class(GtkWidget *w, const char *cls);

static void append_output(const char *text) {
    if (!output_view || !text || !*text) return;
    GtkTextBuffer *buf = gtk_text_view_get_buffer(GTK_TEXT_VIEW(output_view));
    GtkTextIter end;
    gtk_text_buffer_get_end_iter(buf, &end);
    gtk_text_buffer_insert(buf, &end, text, -1);
    gtk_text_view_scroll_to_iter(GTK_TEXT_VIEW(output_view), &end, 0.0, FALSE, 0, 0);
}

static void run_mxuti_argv(const char **argv) {
    GString *cmd = g_string_new(mxuti_path);
    for (int i = 0; argv[i]; i++) {
        g_string_append_c(cmd, ' ');
        char *q = g_shell_quote(argv[i]);
        g_string_append(cmd, q);
        g_free(q);
    }

    GString *log = g_string_new("$ mxuti");
    for (int i = 0; argv[i]; i++) {
        g_string_append_c(log, ' ');
        g_string_append(log, argv[i]);
    }
    g_string_append(log, "\n");
    append_output(log->str);
    g_string_free(log, TRUE);

    char *out = NULL, *err_out = NULL;
    GError *err = NULL;
    int status = 0;
    gboolean ok = g_spawn_command_line_sync(cmd->str, &out, &err_out, &status, &err);
    g_string_free(cmd, TRUE);

    if (out)     { append_output(out);     g_free(out); }
    if (err_out) { append_output(err_out); g_free(err_out); }

    if (!ok) {
        append_output("spawn failed: ");
        append_output(err ? err->message : "unknown");
        append_output("\n\n");
        if (err) g_error_free(err);
        return;
    }

    char s[64];
    snprintf(s, sizeof(s), "[exit %d]\n\n", WEXITSTATUS(status));
    append_output(s);
}

static void init_mxuti_path(const char *argv0) {
    const char *env = getenv("MXUTI_BIN");
    if (env && *env) { snprintf(mxuti_path, sizeof(mxuti_path), "%s", env); return; }

    if (argv0 && strchr(argv0, '/')) {
        char dir[8000];
        snprintf(dir, sizeof(dir), "%s", argv0);
        char *slash = strrchr(dir, '/');
        if (slash) {
            *slash = 0;
            snprintf(mxuti_path, sizeof(mxuti_path), "%s/mxuti", dir);
            if (g_file_test(mxuti_path, G_FILE_TEST_IS_EXECUTABLE)) return;
        }
    }
    if (g_file_test("./build/mxuti", G_FILE_TEST_IS_EXECUTABLE)) {
        snprintf(mxuti_path, sizeof(mxuti_path), "./build/mxuti");
        return;
    }
    snprintf(mxuti_path, sizeof(mxuti_path), "mxuti");
}

static void on_browse(GtkButton *btn, gpointer d) {
    (void)d;
    GtkWidget *entry = g_object_get_data(G_OBJECT(btn), "entry");
    int is_folder = GPOINTER_TO_INT(g_object_get_data(G_OBJECT(btn), "folder"));
    GtkWidget *top = gtk_widget_get_toplevel(GTK_WIDGET(btn));
    GtkWidget *dialog = gtk_file_chooser_dialog_new(
        is_folder ? "Select folder" : "Select file",
        GTK_WINDOW(top),
        is_folder ? GTK_FILE_CHOOSER_ACTION_SELECT_FOLDER : GTK_FILE_CHOOSER_ACTION_OPEN,
        "_Cancel", GTK_RESPONSE_CANCEL,
        "_Open",   GTK_RESPONSE_ACCEPT,
        NULL);
    if (gtk_dialog_run(GTK_DIALOG(dialog)) == GTK_RESPONSE_ACCEPT) {
        char *path = gtk_file_chooser_get_filename(GTK_FILE_CHOOSER(dialog));
        if (path) { gtk_entry_set_text(GTK_ENTRY(entry), path); g_free(path); }
    }
    gtk_widget_destroy(dialog);
}

static GtkWidget *row_entry(GtkWidget *grid, int row,
                            const char *label, int is_folder,
                            const char *placeholder) {
    GtkWidget *lbl = gtk_label_new(label);
    gtk_label_set_xalign(GTK_LABEL(lbl), 0.0);
    gtk_grid_attach(GTK_GRID(grid), lbl, 0, row, 3, 1);

    GtkWidget *entry = gtk_entry_new();
    if (placeholder) gtk_entry_set_placeholder_text(GTK_ENTRY(entry), placeholder);
    gtk_widget_set_hexpand(entry, TRUE);
    gtk_grid_attach(GTK_GRID(grid), entry, 0, row + 1, 2, 1);

    GtkWidget *browse = gtk_button_new_with_label("Browse...");
    gtk_grid_attach(GTK_GRID(grid), browse, 2, row + 1, 1, 1);

    g_object_set_data(G_OBJECT(browse), "entry",  entry);
    g_object_set_data(G_OBJECT(browse), "folder", GINT_TO_POINTER(is_folder));
    g_signal_connect(browse, "clicked", G_CALLBACK(on_browse), NULL);
    return entry;
}

/* ---- Overview tab ---- */
typedef struct {
    GtkWidget *keygen_entry;
} OverviewCtx;

static void on_keygen(GtkButton *b, gpointer d) {
    (void)b; (void)d;
    OverviewCtx *ctx = d;
    const char *prefix = gtk_entry_get_text(GTK_ENTRY(ctx->keygen_entry));
    if (!*prefix) { append_output("error: key prefix required\n"); return; }
    const char *argv[] = { "keygen", prefix, NULL };
    run_mxuti_argv(argv);
}

static void on_version(GtkButton *b, gpointer d) {
    (void)b; (void)d;
    const char *argv[] = { "version", NULL };
    run_mxuti_argv(argv);
}

static GtkWidget *build_overview_tab(void) {
    GtkWidget *grid = gtk_grid_new();
    gtk_grid_set_row_spacing(GTK_GRID(grid), 8);
    gtk_grid_set_column_spacing(GTK_GRID(grid), 8);
    gtk_widget_set_margin_start(grid, 12);
    gtk_widget_set_margin_end(grid, 12);
    gtk_widget_set_margin_top(grid, 12);
    gtk_widget_set_margin_bottom(grid, 12);

    GtkWidget *title = gtk_label_new(NULL);
    gtk_label_set_markup(GTK_LABEL(title),
        "<span size='large' weight='bold'>MXUTI</span>\n"
        "MayuuniX Universal Trust Infrastructure");
    gtk_label_set_xalign(GTK_LABEL(title), 0.0);
    gtk_grid_attach(GTK_GRID(grid), title, 0, 0, 3, 1);

    GtkWidget *vbtn = gtk_button_new_with_label("Show version");
    gtk_grid_attach(GTK_GRID(grid), vbtn, 0, 1, 1, 1);
    g_signal_connect(vbtn, "clicked", G_CALLBACK(on_version), NULL);

    OverviewCtx *ctx = g_new0(OverviewCtx, 1);

    GtkWidget *sep = gtk_separator_new(GTK_ORIENTATION_HORIZONTAL);
    gtk_grid_attach(GTK_GRID(grid), sep, 0, 2, 3, 1);

    ctx->keygen_entry = row_entry(grid, 3, "Generate Ed25519 keypair (prefix)", 0, "keys/demo");

    GtkWidget *kg = gtk_button_new_with_label("Generate key");
    apply_class(kg, "primary");
    gtk_grid_attach(GTK_GRID(grid), kg, 0, 5, 1, 1);
    g_signal_connect(kg, "clicked", G_CALLBACK(on_keygen), ctx);

    return grid;
}

/* ---- Library Factory tab ---- */
typedef struct {
    GtkWidget *spec_entry;
    GtkWidget *outdir_entry;
    GtkWidget *key_entry;
    GtkWidget *build_check;
} LibCtx;

static void on_generate_lib(GtkButton *b, gpointer d) {
    (void)b;
    LibCtx *ctx = d;
    const char *spec = gtk_entry_get_text(GTK_ENTRY(ctx->spec_entry));
    const char *out  = gtk_entry_get_text(GTK_ENTRY(ctx->outdir_entry));
    const char *key  = gtk_entry_get_text(GTK_ENTRY(ctx->key_entry));
    if (!*spec || !*out) { append_output("error: spec and outdir required\n"); return; }
    int build = gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(ctx->build_check));

    const char *argv[10] = {0};
    int n = 0;
    argv[n++] = "generate"; argv[n++] = "library"; argv[n++] = spec; argv[n++] = out;
    if (build) { argv[n++] = "--build"; }
    if (*key)  { argv[n++] = "--sign"; argv[n++] = key; }
    run_mxuti_argv(argv);
}

static GtkWidget *build_library_tab(void) {
    GtkWidget *grid = gtk_grid_new();
    gtk_grid_set_row_spacing(GTK_GRID(grid), 8);
    gtk_grid_set_column_spacing(GTK_GRID(grid), 8);
    gtk_widget_set_margin_start(grid, 12);
    gtk_widget_set_margin_end(grid, 12);
    gtk_widget_set_margin_top(grid, 12);
    gtk_widget_set_margin_bottom(grid, 12);

    LibCtx *ctx = g_new0(LibCtx, 1);

    ctx->spec_entry   = row_entry(grid, 0, "Library spec (JSON)", 0, "spec.json");
    ctx->outdir_entry = row_entry(grid, 2, "Output directory",   1, "out/");
    ctx->key_entry    = row_entry(grid, 4, "Signing key (optional)", 0, "keys/demo.key");

    ctx->build_check = gtk_check_button_new_with_label("Build and run tests");
    gtk_grid_attach(GTK_GRID(grid), ctx->build_check, 0, 6, 3, 1);

    GtkWidget *go = gtk_button_new_with_label("Generate library");
    apply_class(go, "primary");
    gtk_grid_attach(GTK_GRID(grid), go, 0, 7, 1, 1);
    g_signal_connect(go, "clicked", G_CALLBACK(on_generate_lib), ctx);

    return grid;
}

/* ---- Sign / Verify tab ---- */
typedef struct {
    GtkWidget *manifest_entry;
    GtkWidget *key_entry;
    GtkWidget *policy_entry;
} SignCtx;

static void on_sign(GtkButton *b, gpointer d) {
    (void)b;
    SignCtx *ctx = d;
    const char *m = gtk_entry_get_text(GTK_ENTRY(ctx->manifest_entry));
    const char *k = gtk_entry_get_text(GTK_ENTRY(ctx->key_entry));
    if (!*m || !*k) { append_output("error: manifest and key required\n"); return; }
    const char *argv[] = { "manifest", "sign", m, k, NULL };
    run_mxuti_argv(argv);
}

static void on_verify(GtkButton *b, gpointer d) {
    (void)b;
    SignCtx *ctx = d;
    const char *m = gtk_entry_get_text(GTK_ENTRY(ctx->manifest_entry));
    const char *k = gtk_entry_get_text(GTK_ENTRY(ctx->key_entry));
    const char *p = gtk_entry_get_text(GTK_ENTRY(ctx->policy_entry));
    if (!*m || !*k) { append_output("error: manifest and key required\n"); return; }
    const char *argv[10] = {0};
    int n = 0;
    argv[n++] = "manifest"; argv[n++] = "verify"; argv[n++] = m; argv[n++] = k;
    if (*p) { argv[n++] = "--policy"; argv[n++] = p; }
    run_mxuti_argv(argv);
}

static GtkWidget *build_sign_tab(void) {
    GtkWidget *grid = gtk_grid_new();
    gtk_grid_set_row_spacing(GTK_GRID(grid), 8);
    gtk_grid_set_column_spacing(GTK_GRID(grid), 8);
    gtk_widget_set_margin_start(grid, 12);
    gtk_widget_set_margin_end(grid, 12);
    gtk_widget_set_margin_top(grid, 12);
    gtk_widget_set_margin_bottom(grid, 12);

    SignCtx *ctx = g_new0(SignCtx, 1);

    ctx->manifest_entry = row_entry(grid, 0, "Manifest",     0, "manifest.json");
    ctx->key_entry      = row_entry(grid, 2, "Key (private for sign, public for verify)", 0, "keys/demo.key");
    ctx->policy_entry   = row_entry(grid, 4, "Trust policy (optional)", 0, "policy.json");

    GtkWidget *sign = gtk_button_new_with_label("Sign");
    apply_class(sign, "action");
    gtk_grid_attach(GTK_GRID(grid), sign, 0, 6, 1, 1);
    g_signal_connect(sign, "clicked", G_CALLBACK(on_sign), ctx);

    GtkWidget *verify = gtk_button_new_with_label("Verify");
    apply_class(verify, "action");
    gtk_grid_attach(GTK_GRID(grid), verify, 1, 6, 1, 1);
    g_signal_connect(verify, "clicked", G_CALLBACK(on_verify), ctx);

    return grid;
}

/* ---- Package tab ---- */
typedef struct {
    GtkWidget *manifest_entry;
    GtkWidget *outdir_entry;
    GtkWidget *install_check;
} PkgCtx;

static void on_package(GtkButton *b, gpointer d) {
    (void)b;
    PkgCtx *ctx = d;
    const char *m = gtk_entry_get_text(GTK_ENTRY(ctx->manifest_entry));
    const char *o = gtk_entry_get_text(GTK_ENTRY(ctx->outdir_entry));
    if (!*m) { append_output("error: manifest required\n"); return; }
    int inst = gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(ctx->install_check));

    const char *argv[10] = {0};
    int n = 0;
    argv[n++] = "generate"; argv[n++] = "package"; argv[n++] = "deb"; argv[n++] = m;
    if (*o) { argv[n++] = "--outdir"; argv[n++] = o; }
    if (inst) { argv[n++] = "--install"; }
    run_mxuti_argv(argv);
}

static GtkWidget *build_package_tab(void) {
    GtkWidget *grid = gtk_grid_new();
    gtk_grid_set_row_spacing(GTK_GRID(grid), 8);
    gtk_grid_set_column_spacing(GTK_GRID(grid), 8);
    gtk_widget_set_margin_start(grid, 12);
    gtk_widget_set_margin_end(grid, 12);
    gtk_widget_set_margin_top(grid, 12);
    gtk_widget_set_margin_bottom(grid, 12);

    PkgCtx *ctx = g_new0(PkgCtx, 1);

    ctx->manifest_entry = row_entry(grid, 0, "Manifest",         0, "out/mxuti-manifest.json");
    ctx->outdir_entry   = row_entry(grid, 2, "Output directory (optional)", 1, "");

    ctx->install_check = gtk_check_button_new_with_label(
        "Install with dpkg -i (requires root)");
    gtk_grid_attach(GTK_GRID(grid), ctx->install_check, 0, 4, 3, 1);

    GtkWidget *go = gtk_button_new_with_label("Build .deb packages");
    apply_class(go, "primary");
    gtk_grid_attach(GTK_GRID(grid), go, 0, 5, 1, 1);
    g_signal_connect(go, "clicked", G_CALLBACK(on_package), ctx);

    return grid;
}


/* ---- Scan tab ---- */
static GtkWidget *scan_path_entry = NULL;
static GtkWidget *scan_tree = NULL;

static void on_scan_run(GtkButton *b, gpointer d) {
    (void)b; (void)d;
    const char *path = gtk_entry_get_text(GTK_ENTRY(scan_path_entry));
    if (!*path) { append_output("error: scan path required\n"); return; }

    mxuti_scan_result r;
    char err[512];
    if (mxuti_scan(path, &r, err, sizeof(err)) != 0) {
        append_output("scan failed: ");
        append_output(err);
        append_output("\n");
        return;
    }

    GtkListStore *store = GTK_LIST_STORE(gtk_tree_view_get_model(GTK_TREE_VIEW(scan_tree)));
    gtk_list_store_clear(store);

    char log[512];
    snprintf(log, sizeof(log), "scan: %d item(s) found under %s\n", r.n_items, path);
    append_output(log);

    for (int i = 0; i < r.n_items; i++) {
        const mxuti_scan_item *it = &r.items[i];
        const char *signed_s;
        if (it->sig_status == 1) signed_s = "valid";
        else if (it->sig_status == 2) signed_s = "invalid";
        else if (it->has_signature) signed_s = "present";
        else signed_s = "-";

        GtkTreeIter iter;
        gtk_list_store_append(store, &iter);
        gtk_list_store_set(store, &iter,
            0, it->kind,
            1, it->name[0] ? it->name : it->path,
            2, it->version[0] ? it->version : "-",
            3, signed_s,
            4, it->has_identity ? "yes" : "-",
            5, it->has_trust_policy ? "yes" : "-",
            6, it->has_robot_text ? "yes" : "-",
            7, it->license[0] ? it->license : "-",
            8, it->file_sha256[0] ? it->file_sha256 : "-",
            -1);
    }
}

static GtkWidget *build_scan_tab(void) {
    GtkWidget *vbox = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    gtk_widget_set_margin_start(vbox, 12);
    gtk_widget_set_margin_end(vbox, 12);
    gtk_widget_set_margin_top(vbox, 12);
    gtk_widget_set_margin_bottom(vbox, 12);

    GtkWidget *hbox = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_box_pack_start(GTK_BOX(vbox), hbox, FALSE, FALSE, 0);

    GtkWidget *lbl = gtk_label_new("Scan path:");
    gtk_box_pack_start(GTK_BOX(hbox), lbl, FALSE, FALSE, 0);

    scan_path_entry = gtk_entry_new();
    gtk_entry_set_placeholder_text(GTK_ENTRY(scan_path_entry), "directory, .deb or .json");
    gtk_widget_set_hexpand(scan_path_entry, TRUE);
    gtk_box_pack_start(GTK_BOX(hbox), scan_path_entry, TRUE, TRUE, 0);

    GtkWidget *browse = gtk_button_new_with_label("Browse...");
    gtk_box_pack_start(GTK_BOX(hbox), browse, FALSE, FALSE, 0);
    g_object_set_data(G_OBJECT(browse), "entry", scan_path_entry);
    g_object_set_data(G_OBJECT(browse), "folder", GINT_TO_POINTER(1));
    g_signal_connect(browse, "clicked", G_CALLBACK(on_browse), NULL);

    GtkWidget *scan_btn = gtk_button_new_with_label("Scan");
    apply_class(scan_btn, "action");
    gtk_box_pack_start(GTK_BOX(hbox), scan_btn, FALSE, FALSE, 0);
    g_signal_connect(scan_btn, "clicked", G_CALLBACK(on_scan_run), NULL);

    GtkListStore *store = gtk_list_store_new(9,
        G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING,
        G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING,
        G_TYPE_STRING, G_TYPE_STRING);

    scan_tree = gtk_tree_view_new_with_model(GTK_TREE_MODEL(store));
    g_object_unref(store);

    const char *cols[] = {"Kind","Name","Version","Signed","ID","Trust","Robot","License","Digest"};
    for (int i = 0; i < 9; i++) {
        GtkCellRenderer *r = gtk_cell_renderer_text_new();
        GtkTreeViewColumn *c = gtk_tree_view_column_new_with_attributes(
            cols[i], r, "text", i, NULL);
        gtk_tree_view_column_set_resizable(c, TRUE);
        gtk_tree_view_append_column(GTK_TREE_VIEW(scan_tree), c);
    }

    GtkWidget *scroll = gtk_scrolled_window_new(NULL, NULL);
    gtk_widget_set_size_request(scroll, -1, 260);
    gtk_container_add(GTK_CONTAINER(scroll), scan_tree);
    gtk_box_pack_start(GTK_BOX(vbox), scroll, TRUE, TRUE, 0);

    return vbox;
}

/* ---- Extract Lib tab ---- */
static GtkWidget *xl_src_entry  = NULL;
static GtkWidget *xl_out_entry  = NULL;
static GtkWidget *xl_name_entry = NULL;

static void on_extract_run(GtkButton *b, gpointer d) {
    (void)b; (void)d;
    const char *src = gtk_entry_get_text(GTK_ENTRY(xl_src_entry));
    const char *out = gtk_entry_get_text(GTK_ENTRY(xl_out_entry));
    const char *nm  = gtk_entry_get_text(GTK_ENTRY(xl_name_entry));
    if (!*src || !*out) {
        append_output("error: source and output directory required\n");
        return;
    }
    const char *argv[8] = {0};
    int n = 0;
    argv[n++] = "libextract";
    argv[n++] = src;
    argv[n++] = out;
    if (*nm) { argv[n++] = "--name"; argv[n++] = nm; }
    run_mxuti_argv(argv);
}

static GtkWidget *build_extract_tab(void) {
    GtkWidget *grid = gtk_grid_new();
    gtk_grid_set_row_spacing(GTK_GRID(grid), 8);
    gtk_grid_set_column_spacing(GTK_GRID(grid), 8);
    gtk_widget_set_margin_start(grid, 12);
    gtk_widget_set_margin_end(grid, 12);
    gtk_widget_set_margin_top(grid, 12);
    gtk_widget_set_margin_bottom(grid, 12);

    GtkWidget *blurb = gtk_label_new(NULL);
    gtk_label_set_markup(GTK_LABEL(blurb),
        "<b>Extract a universal library from source</b>\n"
        "Reads .h and .c files, exports only public function declarations,\n"
        "compiles with -O3 -flto, strips dead code with --gc-sections,\n"
        "writes a mx:artifact manifest so the scanner and trust layer find it.");
    gtk_label_set_xalign(GTK_LABEL(blurb), 0.0);
    gtk_label_set_line_wrap(GTK_LABEL(blurb), TRUE);
    gtk_grid_attach(GTK_GRID(grid), blurb, 0, 0, 3, 1);

    xl_src_entry  = row_entry(grid, 1, "Source directory (.h and .c files)", 1,
                              "/path/to/app/src");
    xl_out_entry  = row_entry(grid, 3, "Output directory", 1,
                              "/path/to/library-out");
    xl_name_entry = row_entry(grid, 5, "Library name (optional)", 0,
                              "derived from dir");

    GtkWidget *go = gtk_button_new_with_label("Extract library");
    apply_class(go, "safe");
    gtk_grid_attach(GTK_GRID(grid), go, 0, 7, 1, 1);
    g_signal_connect(go, "clicked", G_CALLBACK(on_extract_run), NULL);

    return grid;
}

/* ---- Theming ---- */
static void setup_css(void) {
    GtkCssProvider *prov = gtk_css_provider_new();
    gtk_css_provider_load_from_data(prov,
        "button.primary {"
        " background-image: none;"
        " background-color: #2e7d32;"
        " color: #ffffff;"
        " border-color: #1b5e20;"
        " text-shadow: none;"
        "}"
        "button.primary:hover { background-color: #388e3c; }"
        "button.action {"
        " background-image: none;"
        " background-color: #1565c0;"
        " color: #ffffff;"
        " border-color: #0d47a1;"
        " text-shadow: none;"
        "}"
        "button.action:hover { background-color: #1976d2; }"
        "button.danger {"
        " background-image: none;"
        " background-color: #c62828;"
        " color: #ffffff;"
        " border-color: #b71c1c;"
        " text-shadow: none;"
        "}"
        "button.danger:hover { background-color: #d32f2f; }"
        "button.safe {"
        " background-image: none;"
        " background-color: #6a1b9a;"
        " color: #ffffff;"
        " border-color: #4a148c;"
        " text-shadow: none;"
        "}"
        "button.safe:hover { background-color: #7b1fa2; }",
        -1, NULL);
    gtk_style_context_add_provider_for_screen(
        gdk_screen_get_default(),
        GTK_STYLE_PROVIDER(prov),
        GTK_STYLE_PROVIDER_PRIORITY_APPLICATION);
}

static void apply_class(GtkWidget *w, const char *cls) {
    GtkStyleContext *ctx = gtk_widget_get_style_context(w);
    gtk_style_context_add_class(ctx, cls);
}

static void on_theme_changed(GtkComboBox *cb, gpointer d) {
    (void)d;
    int idx = gtk_combo_box_get_active(cb);
    GtkSettings *settings = gtk_settings_get_default();
    switch (idx) {
        case 0: g_object_set(settings, "gtk-theme-name", "Adwaita", NULL); break;
        case 1: g_object_set(settings, "gtk-theme-name", "Adwaita-dark", NULL); break;
        case 2: g_object_set(settings, "gtk-theme-name", "HighContrast", NULL); break;
        default: break;
    }
}

/* ---- About tab ---- */
static void on_about_refresh(GtkButton *b, gpointer d) {
    (void)d;
    GtkWidget *lbl = g_object_get_data(G_OBJECT(b), "info_label");
    if (!lbl) return;

    GString *cmd = g_string_new(mxuti_path);
    g_string_append(cmd, " about");
    char *out = NULL, *err = NULL;
    GError *e = NULL;
    int status = 0;
    gboolean ok = g_spawn_command_line_sync(cmd->str, &out, &err, &status, &e);
    g_string_free(cmd, TRUE);

    if (!ok) {
        gtk_label_set_text(GTK_LABEL(lbl), "failed to run mxuti about");
        if (e) g_error_free(e);
        g_free(out); g_free(err);
        return;
    }

    GString *text = g_string_new("");
    if (out) g_string_append(text, out);
    if (err && *err) { g_string_append(text, "\n"); g_string_append(text, err); }
    gchar *escaped = g_markup_escape_text(text->str, -1);
    gtk_label_set_markup(GTK_LABEL(lbl), escaped);
    g_free(escaped);
    g_string_free(text, TRUE);
    g_free(out); g_free(err);
}

static GtkWidget *build_about_tab(void) {
    GtkWidget *vbox = gtk_box_new(GTK_ORIENTATION_VERTICAL, 10);
    gtk_widget_set_margin_start(vbox, 16);
    gtk_widget_set_margin_end(vbox, 16);
    gtk_widget_set_margin_top(vbox, 16);
    gtk_widget_set_margin_bottom(vbox, 16);

    GtkWidget *title = gtk_label_new(NULL);
    gtk_label_set_markup(GTK_LABEL(title),
        "<span size='xx-large' weight='bold'>MXUTI</span>\n"
        "<span size='large'>MayuuniX Universal Trust Infrastructure</span>");
    gtk_label_set_xalign(GTK_LABEL(title), 0.0);
    gtk_box_pack_start(GTK_BOX(vbox), title, FALSE, FALSE, 0);

    GtkWidget *sep = gtk_separator_new(GTK_ORIENTATION_HORIZONTAL);
    gtk_box_pack_start(GTK_BOX(vbox), sep, FALSE, FALSE, 4);

    GtkWidget *desc = gtk_label_new(NULL);
    gtk_label_set_markup(GTK_LABEL(desc),
        "<b>What MXUTI does</b>\n"
        "Manufactures reusable C libraries from specifications, discovers compatible\n"
        "applications, signs artifacts with Ed25519, packages Debian runtime and dev\n"
        "distributions, scans source trees, and extracts optimized universal libraries.\n\n"
        "<b>What MXUTI does NOT do</b>\n"
        "It does not fabricate behavior. A wrapper cannot add internal functionality\n"
        "an existing binary never invokes. A signature proves authorship, not safety.\n"
        "Speed and compatibility claims are backed by actual test results, not marketing.\n\n"
        "<b>Engine components</b>\n"
        "  SHA-256 hashing (FIPS 180-4)       RFC 8785 JSON canonicalization\n"
        "  Ed25519 detached signatures        Default-deny trust policies\n"
        "  Library generator (.a + .so)       Debian runtime + dev packages\n"
        "  Application scanner                Source-to-library extractor");
    gtk_label_set_xalign(GTK_LABEL(desc), 0.0);
    gtk_box_pack_start(GTK_BOX(vbox), desc, FALSE, FALSE, 0);

    GtkWidget *sep2 = gtk_separator_new(GTK_ORIENTATION_HORIZONTAL);
    gtk_box_pack_start(GTK_BOX(vbox), sep2, FALSE, FALSE, 4);

    GtkWidget *info_lbl = gtk_label_new(NULL);
    gtk_label_set_xalign(GTK_LABEL(info_lbl), 0.0);
    gtk_label_set_selectable(GTK_LABEL(info_lbl), TRUE);
    gtk_label_set_markup(GTK_LABEL(info_lbl),
        "<i>Press \"Compute checksums\" to read the live binary hash and build info.</i>");

    GtkWidget *info_scroll = gtk_scrolled_window_new(NULL, NULL);
    gtk_widget_set_size_request(info_scroll, -1, 160);
    gtk_container_add(GTK_CONTAINER(info_scroll), info_lbl);
    gtk_box_pack_start(GTK_BOX(vbox), info_scroll, TRUE, TRUE, 0);

    GtkWidget *refresh = gtk_button_new_with_label("Compute checksums");
    apply_class(refresh, "action");
    g_object_set_data(G_OBJECT(refresh), "info_label", info_lbl);
    g_signal_connect(refresh, "clicked", G_CALLBACK(on_about_refresh), NULL);
    gtk_box_pack_start(GTK_BOX(vbox), refresh, FALSE, FALSE, 0);

    return vbox;
}

static gboolean on_delete(GtkWidget *w, GdkEvent *e, gpointer d) {
    (void)w; (void)e; (void)d;
    gtk_main_quit();
    return FALSE;
}

int main(int argc, char **argv) {
    g_printerr("mxuti-gui: calling gtk_init\n");
    gtk_init(&argc, &argv);
    setup_css();
    g_printerr("mxuti-gui: GTK %d.%d.%d, display=%s, backend=%s\n",
               gtk_major_version, gtk_minor_version, gtk_micro_version,
               gdk_display_get_name(gdk_display_get_default()),
               g_getenv("GDK_BACKEND") ? g_getenv("GDK_BACKEND") : "(unset)");
    init_mxuti_path(argv[0]);
    g_printerr("mxuti-gui: mxuti_path=%s\n", mxuti_path);

    GtkWidget *win = gtk_window_new(GTK_WINDOW_TOPLEVEL);
    gtk_window_set_title(GTK_WINDOW(win), "MXUTI — MayuuniX Universal Trust Infrastructure");
    gtk_window_set_default_size(GTK_WINDOW(win), 1000, 700);
    g_signal_connect(win, "destroy", G_CALLBACK(on_delete), NULL);

    GtkWidget *vbox = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    gtk_container_add(GTK_CONTAINER(win), vbox);

    GtkWidget *topbar = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_widget_set_margin_start(topbar, 8);
    gtk_widget_set_margin_end(topbar, 8);
    gtk_widget_set_margin_top(topbar, 4);
    gtk_widget_set_margin_bottom(topbar, 4);
    GtkWidget *tlbl = gtk_label_new("Theme:");
    gtk_box_pack_start(GTK_BOX(topbar), tlbl, FALSE, FALSE, 0);
    GtkWidget *combo = gtk_combo_box_text_new();
    gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(combo), "Adwaita (light)");
    gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(combo), "Adwaita (dark)");
    gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(combo), "High Contrast");
    gtk_combo_box_set_active(GTK_COMBO_BOX(combo), 0);
    g_signal_connect(combo, "changed", G_CALLBACK(on_theme_changed), NULL);
    gtk_box_pack_start(GTK_BOX(topbar), combo, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(vbox), topbar, FALSE, FALSE, 0);

    GtkWidget *notebook = gtk_notebook_new();
    gtk_box_pack_start(GTK_BOX(vbox), notebook, TRUE, TRUE, 0);

    gtk_notebook_append_page(GTK_NOTEBOOK(notebook), build_overview_tab(),
        gtk_label_new("Overview"));
    gtk_notebook_append_page(GTK_NOTEBOOK(notebook), build_library_tab(),
        gtk_label_new("Library Factory"));
    gtk_notebook_append_page(GTK_NOTEBOOK(notebook), build_sign_tab(),
        gtk_label_new("Sign / Verify"));
    gtk_notebook_append_page(GTK_NOTEBOOK(notebook), build_package_tab(),
        gtk_label_new("Package"));
    gtk_notebook_append_page(GTK_NOTEBOOK(notebook), build_scan_tab(),
        gtk_label_new("Scan"));
    gtk_notebook_append_page(GTK_NOTEBOOK(notebook), build_extract_tab(),
        gtk_label_new("Extract Lib"));
    gtk_notebook_append_page(GTK_NOTEBOOK(notebook), build_about_tab(),
        gtk_label_new("About"));

    GtkWidget *sep = gtk_separator_new(GTK_ORIENTATION_HORIZONTAL);
    gtk_box_pack_start(GTK_BOX(vbox), sep, FALSE, FALSE, 0);

    GtkWidget *scrolled = gtk_scrolled_window_new(NULL, NULL);
    gtk_widget_set_size_request(scrolled, -1, 240);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(scrolled),
        GTK_POLICY_AUTOMATIC, GTK_POLICY_AUTOMATIC);

    output_view = gtk_text_view_new();
    gtk_text_view_set_editable(GTK_TEXT_VIEW(output_view), FALSE);
    gtk_text_view_set_monospace(GTK_TEXT_VIEW(output_view), TRUE);
    gtk_container_add(GTK_CONTAINER(scrolled), output_view);
    gtk_box_pack_start(GTK_BOX(vbox), scrolled, FALSE, FALSE, 0);

    append_output("MXUTI GUI ready. CLI: ");
    append_output(mxuti_path);
    append_output("\n\n");

    g_printerr("mxuti-gui: showing window\n");
    gtk_widget_show_all(win);
    g_printerr("mxuti-gui: entering gtk_main\n");
    gtk_main();
    g_printerr("mxuti-gui: gtk_main returned\n");
    return 0;
}
