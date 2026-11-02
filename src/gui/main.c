/* SPDX-License-Identifier: MXFDL-1.0 */
/* MXUTI GTK3 control centre.
 * Calls the tested CLI. Contains no build, sign, package or trust
 * logic of its own — every action shells out to ./build/mxuti. */

#include <gtk/gtk.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include "mxuti/scanner.h"
#include "mxuti/generator.h"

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


/* ---- Automatic Library Catalogue ---- */
static GtkWidget *scan_tree = NULL;
static GtkWidget *scan_count = NULL;
static GtkWidget *scan_category_filter = NULL;
static GtkListStore *scan_store = NULL;


typedef struct {
    mxuti_catalogue_result result;
    char error[512];
    int rc;
} ScanJob;

static GtkWidget *scan_progress = NULL;
static GtkWidget *scan_refresh_button = NULL;
static gboolean scan_busy = FALSE;
static guint scan_pulse_id = 0;

static gboolean scan_progress_pulse(gpointer data) {
    (void)data;
    if (!scan_busy || !scan_progress) return G_SOURCE_REMOVE;
    gtk_progress_bar_pulse(GTK_PROGRESS_BAR(scan_progress));
    gtk_progress_bar_set_text(GTK_PROGRESS_BAR(scan_progress),
                              "Scanning catalogue...");
    return G_SOURCE_CONTINUE;
}

static void scan_worker(GTask *task, gpointer source,
                        gpointer task_data, GCancellable *cancel) {
    (void)source;
    (void)cancel;
    ScanJob *job = task_data;
    const char *extra[] = { NULL };
    job->rc = mxuti_catalogue_discover(
        extra, 0, &job->result, job->error, sizeof(job->error));
    g_task_return_boolean(task, job->rc == 0);
}

static void scan_apply_result(const mxuti_catalogue_result *r) {
    gtk_list_store_clear(scan_store);

    for (int i = 0; i < r->n_entries; i++) {
        const mxuti_catalogue_entry *it = &r->entries[i];
        GtkTreeIter iter;
        gtk_list_store_append(scan_store, &iter);
        gtk_list_store_set(scan_store, &iter,
            0, it->name,
            1, (it->n_sources > 0 ? it->sources[0] : it->doc_dir),
            2, it->category,
            3, it->formats,
            4, it->version,
            5, it->installed,
            -1);
    }

    if (scan_category_filter) {
        gchar *previous = gtk_combo_box_text_get_active_text(
            GTK_COMBO_BOX_TEXT(scan_category_filter));
        gtk_combo_box_text_remove_all(
            GTK_COMBO_BOX_TEXT(scan_category_filter));
        gtk_combo_box_text_append_text(
            GTK_COMBO_BOX_TEXT(scan_category_filter), "All categories");

        int active_index = 0;
        int category_index = 0;

        for (int i = 0; i < r->n_entries; i++) {
            const char *category = r->entries[i].category;
            if (!category[0]) continue;

            int duplicate = 0;
            for (int j = 0; j < i; j++) {
                if (!strcmp(r->entries[j].category, category)) {
                    duplicate = 1;
                    break;
                }
            }
            if (duplicate) continue;

            gtk_combo_box_text_append_text(
                GTK_COMBO_BOX_TEXT(scan_category_filter), category);
            category_index++;
            if (previous && !strcmp(previous, category))
                active_index = category_index;
        }

        gtk_combo_box_set_active(
            GTK_COMBO_BOX(scan_category_filter), active_index);
        g_free(previous);

        GtkTreeModel *model =
            gtk_tree_view_get_model(GTK_TREE_VIEW(scan_tree));
        if (GTK_IS_TREE_MODEL_FILTER(model))
            gtk_tree_model_filter_refilter(GTK_TREE_MODEL_FILTER(model));
    }

    char msg[256];
    snprintf(msg, sizeof(msg), "Discovered %d catalogue entries\n",
             r->n_entries);
    append_output(msg);

    if (scan_count) {
        snprintf(msg, sizeof(msg), "%d discovered items", r->n_entries);
        gtk_label_set_text(GTK_LABEL(scan_count), msg);
    }
}

static void scan_finished(GObject *source, GAsyncResult *result,
                          gpointer data) {
    (void)source;
    (void)data;

    GTask *task = G_TASK(result);
    ScanJob *job = g_task_get_task_data(task);
    GError *error = NULL;
    gboolean ok = g_task_propagate_boolean(task, &error);

    scan_busy = FALSE;
    if (scan_pulse_id) {
        g_source_remove(scan_pulse_id);
        scan_pulse_id = 0;
    }

    if (scan_refresh_button)
        gtk_widget_set_sensitive(scan_refresh_button, TRUE);

    if (scan_progress) {
        gtk_progress_bar_set_fraction(GTK_PROGRESS_BAR(scan_progress),
                                      ok ? 1.0 : 0.0);
        gtk_progress_bar_set_text(GTK_PROGRESS_BAR(scan_progress),
                                  ok ? "Scan complete" : "Scan failed");
    }

    if (ok && job) {
        scan_apply_result(&job->result);
    } else {
        append_output("Catalogue discovery failed: ");
        if (job && job->error[0])
            append_output(job->error);
        else if (error)
            append_output(error->message);
        else
            append_output("Unknown scanner error");
        append_output("\n");
    }

    if (error) g_error_free(error);
}

static void on_scan_run(GtkButton *b, gpointer d) {
    (void)d;

    if (scan_busy) {
        append_output("Catalogue scan already running.\n");
        return;
    }
    if (!scan_store) {
        append_output("Catalogue view is not ready.\n");
        return;
    }

    scan_busy = TRUE;
    if (b && GTK_IS_WIDGET(b))
        scan_refresh_button = GTK_WIDGET(b);
    if (scan_refresh_button)
        gtk_widget_set_sensitive(scan_refresh_button, FALSE);

    if (scan_progress) {
        gtk_progress_bar_set_fraction(GTK_PROGRESS_BAR(scan_progress), 0.0);
        gtk_progress_bar_set_text(GTK_PROGRESS_BAR(scan_progress),
                                  "Starting scan...");
    }

    append_output("Starting catalogue discovery in background...\n");

    ScanJob *job = g_new0(ScanJob, 1);
    GTask *task = g_task_new(NULL, NULL, scan_finished, NULL);
    g_task_set_task_data(task, job, g_free);
    scan_pulse_id = g_timeout_add(100, scan_progress_pulse, NULL);
    g_task_run_in_thread(task, scan_worker);
    g_object_unref(task);
}

static gboolean startup_scan(gpointer data) {
    (void)data;
    on_scan_run(NULL, NULL);
    return G_SOURCE_REMOVE;
}

static gboolean scan_category_visible(GtkTreeModel *model,
                                      GtkTreeIter *iter,
                                      gpointer data) {
    (void)data;

    if (!scan_category_filter) return TRUE;

    gchar *selected = gtk_combo_box_text_get_active_text(
        GTK_COMBO_BOX_TEXT(scan_category_filter));

    if (!selected || !strcmp(selected, "All categories")) {
        g_free(selected);
        return TRUE;
    }

    gchar *category = NULL;
    gtk_tree_model_get(model, iter, 2, &category, -1);

    gboolean visible = category && !strcmp(category, selected);

    g_free(category);
    g_free(selected);
    return visible;
}

static void on_category_filter_changed(GtkComboBox *combo, gpointer data) {
    (void)combo;
    (void)data;

    if (!scan_tree) return;

    GtkTreeModel *model =
        gtk_tree_view_get_model(GTK_TREE_VIEW(scan_tree));

    if (GTK_IS_TREE_MODEL_FILTER(model))
        gtk_tree_model_filter_refilter(GTK_TREE_MODEL_FILTER(model));
}

static GtkWidget *build_scan_tab(void) {
    GtkWidget *vbox = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    GtkWidget *scan_status = gtk_label_new("Catalogue discovery");
    gtk_label_set_xalign(GTK_LABEL(scan_status), 0.0);
    gtk_box_pack_start(GTK_BOX(vbox), scan_status, FALSE, FALSE, 2);

    scan_progress = gtk_progress_bar_new();
    gtk_progress_bar_set_show_text(GTK_PROGRESS_BAR(scan_progress), TRUE);
    gtk_progress_bar_set_text(GTK_PROGRESS_BAR(scan_progress), "Ready");
    gtk_box_pack_start(GTK_BOX(vbox), scan_progress, FALSE, FALSE, 4);


    gtk_widget_set_margin_start(vbox, 12);
    gtk_widget_set_margin_end(vbox, 12);
    gtk_widget_set_margin_top(vbox, 12);
    gtk_widget_set_margin_bottom(vbox, 12);

    GtkWidget *header = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);

    GtkWidget *title = gtk_label_new("Discovered libraries and applications");
    gtk_label_set_xalign(GTK_LABEL(title), 0.0);
    gtk_box_pack_start(GTK_BOX(header), title, TRUE, TRUE, 0);

    scan_count = gtk_label_new("Discovering...");
    gtk_box_pack_start(GTK_BOX(header), scan_count, FALSE, FALSE, 0);

    GtkWidget *refresh = gtk_button_new_with_label("Refresh catalogue");
    g_signal_connect(refresh, "clicked", G_CALLBACK(on_scan_run), NULL);
    gtk_box_pack_start(GTK_BOX(header), refresh, FALSE, FALSE, 0);

    gtk_box_pack_start(GTK_BOX(vbox), header, FALSE, FALSE, 0);

    GtkWidget *filter_row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    GtkWidget *filter_label = gtk_label_new("Show category:");
    gtk_box_pack_start(GTK_BOX(filter_row), filter_label, FALSE, FALSE, 0);

    scan_category_filter = gtk_combo_box_text_new();

    gtk_combo_box_text_append_text(
        GTK_COMBO_BOX_TEXT(scan_category_filter), "All categories");
    gtk_combo_box_set_active(GTK_COMBO_BOX(scan_category_filter), 0);

    g_signal_connect(scan_category_filter, "changed",
                     G_CALLBACK(on_category_filter_changed), NULL);

    gtk_box_pack_start(GTK_BOX(filter_row), scan_category_filter,
                       FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(vbox), filter_row, FALSE, FALSE, 0);

    GtkListStore *store = gtk_list_store_new(6, 
        G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING,
        G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING);

    scan_store = store;

    GtkTreeModel *filtered = gtk_tree_model_filter_new(
        GTK_TREE_MODEL(scan_store), NULL);

    gtk_tree_model_filter_set_visible_func(
        GTK_TREE_MODEL_FILTER(filtered),
        scan_category_visible, NULL, NULL);

    scan_tree = gtk_tree_view_new_with_model(filtered);
    g_object_unref(filtered);

    const char *cols[] = {
        "Name", "Source", "Category", "Formats", "Version", "Installed"
    };
    for (int i = 0; i < 6; i++) {
        GtkCellRenderer *renderer = gtk_cell_renderer_text_new();
        GtkTreeViewColumn *column =
            gtk_tree_view_column_new_with_attributes(cols[i], renderer,
                                                      "text", i, NULL);
        gtk_tree_view_column_set_resizable(column, TRUE);
        gtk_tree_view_append_column(GTK_TREE_VIEW(scan_tree), column);
    }

    GtkWidget *scroll = gtk_scrolled_window_new(NULL, NULL);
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


/* ---- Library Creation Studio ---- */
typedef struct {
    char *spec_path;
    char *outdir;
    char *sign_key;
    int do_build;
    char error[512];
} StudioJob;

static GtkWidget *studio_spec_view;
static GtkWidget *studio_spec_path;
static GtkWidget *studio_outdir;
static GtkWidget *studio_sign_key;
static GtkWidget *studio_build_check;
static GtkWidget *studio_progress;
static GtkWidget *studio_generate_button;
static guint studio_pulse_id;

static char *studio_read_spec(void) {
    GtkTextBuffer *buffer =
        gtk_text_view_get_buffer(GTK_TEXT_VIEW(studio_spec_view));
    GtkTextIter begin, end;
    gtk_text_buffer_get_bounds(buffer, &begin, &end);
    return gtk_text_buffer_get_text(buffer, &begin, &end, FALSE);
}

static gboolean studio_save_spec(void) {
    const char *path =
        gtk_entry_get_text(GTK_ENTRY(studio_spec_path));
    char *contents = studio_read_spec();
    GError *error = NULL;

    gboolean ok = *path &&
        g_file_set_contents(path, contents, -1, &error);

    if (ok) {
        append_output("Library specification saved: ");
        append_output(path);
        append_output("\n");
    } else {
        append_output("Could not save library specification: ");
        append_output(error ? error->message : "invalid path");
        append_output("\n");
    }

    if (error) g_error_free(error);
    g_free(contents);
    return ok;
}

static void studio_job_free(gpointer data) {
    StudioJob *job = data;
    if (!job) return;
    g_free(job->spec_path);
    g_free(job->outdir);
    g_free(job->sign_key);
    g_free(job);
}

static void studio_worker(GTask *task, gpointer source,
                          gpointer task_data, GCancellable *cancel) {
    (void)source;
    (void)cancel;

    StudioJob *job = task_data;
    mxuti_gen_opts opts = {
        .do_build = job->do_build,
        .sign_key = job->sign_key && *job->sign_key
                    ? job->sign_key : NULL
    };

    int result = mxuti_generate_library(
        job->spec_path, job->outdir, &opts,
        job->error, sizeof(job->error));

    g_task_return_int(task, result);
}

static gboolean studio_pulse(void *data) {
    (void)data;
    if (studio_progress)
        gtk_progress_bar_pulse(GTK_PROGRESS_BAR(studio_progress));
    return G_SOURCE_CONTINUE;
}

static void studio_finished(GObject *source, GAsyncResult *result,
                            gpointer data) {
    (void)source;
    (void)data;

    GTask *task = G_TASK(result);
    StudioJob *job = g_task_get_task_data(task);
    GError *error = NULL;
    int status = g_task_propagate_int(task, &error);

    if (studio_pulse_id) {
        g_source_remove(studio_pulse_id);
        studio_pulse_id = 0;
    }

    gtk_progress_bar_set_fraction(GTK_PROGRESS_BAR(studio_progress), 0.0);
    gtk_progress_bar_set_text(GTK_PROGRESS_BAR(studio_progress),
                              status == 0 ? "Generation complete" :
                                            "Generation failed");
    gtk_widget_set_sensitive(studio_generate_button, TRUE);

    if (status == 0) {
        append_output("Library generation completed.\nOutput: ");
        append_output(job->outdir);
        append_output("\n");
    } else {
        append_output("Library generation failed: ");
        append_output(error ? error->message :
                      (job->error[0] ? job->error : "generator error"));
        append_output("\n");
    }

    if (error) g_error_free(error);
    g_object_unref(task);
}

static void studio_save_clicked(GtkButton *button, gpointer data) {
    (void)button;
    (void)data;
    studio_save_spec();
}

static void studio_generate_clicked(GtkButton *button, gpointer data) {
    (void)button;
    (void)data;

    if (!studio_save_spec()) return;

    const char *spec =
        gtk_entry_get_text(GTK_ENTRY(studio_spec_path));
    const char *out =
        gtk_entry_get_text(GTK_ENTRY(studio_outdir));
    const char *key =
        gtk_entry_get_text(GTK_ENTRY(studio_sign_key));

    if (!*spec || !*out) {
        append_output("Generation requires a specification path and output directory.\n");
        return;
    }

    StudioJob *job = g_new0(StudioJob, 1);
    job->spec_path = g_strdup(spec);
    job->outdir = g_strdup(out);
    job->sign_key = g_strdup(key);
    job->do_build = gtk_toggle_button_get_active(
        GTK_TOGGLE_BUTTON(studio_build_check));

    gtk_widget_set_sensitive(studio_generate_button, FALSE);
    gtk_progress_bar_set_fraction(GTK_PROGRESS_BAR(studio_progress), 0.0);
    gtk_progress_bar_set_text(GTK_PROGRESS_BAR(studio_progress),
                              "Generating library...");
    studio_pulse_id = g_timeout_add(100, studio_pulse, NULL);

    append_output("Starting library generation...\n");
    GTask *task = g_task_new(NULL, NULL, studio_finished, NULL);
    g_task_set_task_data(task, job, studio_job_free);
    g_task_run_in_thread(task, studio_worker);
}

static GtkWidget *build_library_studio_tab(void) {
    GtkWidget *outer = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    gtk_widget_set_margin_start(outer, 16);
    gtk_widget_set_margin_end(outer, 16);
    gtk_widget_set_margin_top(outer, 14);
    gtk_widget_set_margin_bottom(outer, 14);

    GtkWidget *title = gtk_label_new(NULL);
    gtk_label_set_markup(GTK_LABEL(title),
        "<span size='xx-large' weight='bold'>Library Creation Studio</span>");
    gtk_label_set_xalign(GTK_LABEL(title), 0.0);
    gtk_box_pack_start(GTK_BOX(outer), title, FALSE, FALSE, 0);

    GtkWidget *description = gtk_label_new(
        "Create a library from an mxuti.library-spec.v1 document. "
        "The existing MXUTI generator remains the production engine.");
    gtk_label_set_xalign(GTK_LABEL(description), 0.0);
    gtk_label_set_line_wrap(GTK_LABEL(description), TRUE);
    gtk_box_pack_start(GTK_BOX(outer), description, FALSE, FALSE, 0);

    GtkWidget *path_grid = gtk_grid_new();
    gtk_grid_set_row_spacing(GTK_GRID(path_grid), 6);
    gtk_grid_set_column_spacing(GTK_GRID(path_grid), 8);

    GtkWidget *spec_label = gtk_label_new("Specification file:");
    gtk_label_set_xalign(GTK_LABEL(spec_label), 0.0);
    studio_spec_path = gtk_entry_new();
    gtk_entry_set_text(GTK_ENTRY(studio_spec_path), "./library-spec.json");
    gtk_widget_set_hexpand(studio_spec_path, TRUE);
    gtk_grid_attach(GTK_GRID(path_grid), spec_label, 0, 0, 1, 1);
    gtk_grid_attach(GTK_GRID(path_grid), studio_spec_path, 1, 0, 1, 1);

    GtkWidget *out_label = gtk_label_new("Output directory:");
    gtk_label_set_xalign(GTK_LABEL(out_label), 0.0);
    studio_outdir = gtk_entry_new();
    gtk_entry_set_text(GTK_ENTRY(studio_outdir), "./library-output");
    gtk_grid_attach(GTK_GRID(path_grid), out_label, 0, 1, 1, 1);
    gtk_grid_attach(GTK_GRID(path_grid), studio_outdir, 1, 1, 1, 1);

    GtkWidget *key_label = gtk_label_new("Signing key (optional):");
    gtk_label_set_xalign(GTK_LABEL(key_label), 0.0);
    studio_sign_key = gtk_entry_new();
    gtk_entry_set_placeholder_text(GTK_ENTRY(studio_sign_key),
                                   "Private PEM key path");
    gtk_grid_attach(GTK_GRID(path_grid), key_label, 0, 2, 1, 1);
    gtk_grid_attach(GTK_GRID(path_grid), studio_sign_key, 1, 2, 1, 1);

    gtk_box_pack_start(GTK_BOX(outer), path_grid, FALSE, FALSE, 4);

    GtkWidget *editor_label = gtk_label_new("Library specification JSON");
    gtk_label_set_xalign(GTK_LABEL(editor_label), 0.0);
    gtk_box_pack_start(GTK_BOX(outer), editor_label, FALSE, FALSE, 0);

    GtkWidget *editor_scroll = gtk_scrolled_window_new(NULL, NULL);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(editor_scroll),
                                   GTK_POLICY_AUTOMATIC,
                                   GTK_POLICY_AUTOMATIC);
    gtk_widget_set_vexpand(editor_scroll, TRUE);

    studio_spec_view = gtk_text_view_new();
    gtk_text_view_set_monospace(GTK_TEXT_VIEW(studio_spec_view), TRUE);
    gtk_text_view_set_wrap_mode(GTK_TEXT_VIEW(studio_spec_view),
                                GTK_WRAP_NONE);
    gtk_text_view_set_left_margin(GTK_TEXT_VIEW(studio_spec_view), 8);
    gtk_text_view_set_top_margin(GTK_TEXT_VIEW(studio_spec_view), 8);
    gtk_container_add(GTK_CONTAINER(editor_scroll), studio_spec_view);
    gtk_box_pack_start(GTK_BOX(outer), editor_scroll, TRUE, TRUE, 0);

    GtkWidget *hint = gtk_label_new(
        "Enter a complete valid mxuti.library-spec.v1 document. "
        "The generator validates the specification.");
    gtk_label_set_xalign(GTK_LABEL(hint), 0.0);
    gtk_label_set_line_wrap(GTK_LABEL(hint), TRUE);
    gtk_box_pack_start(GTK_BOX(outer), hint, FALSE, FALSE, 0);

    studio_build_check = gtk_check_button_new_with_label(
        "Build generated library after generation");
    gtk_box_pack_start(GTK_BOX(outer), studio_build_check, FALSE, FALSE, 0);

    studio_progress = gtk_progress_bar_new();
    gtk_progress_bar_set_show_text(GTK_PROGRESS_BAR(studio_progress), TRUE);
    gtk_progress_bar_set_text(GTK_PROGRESS_BAR(studio_progress), "Ready");
    gtk_box_pack_start(GTK_BOX(outer), studio_progress, FALSE, FALSE, 0);

    GtkWidget *actions = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    GtkWidget *save = gtk_button_new_with_label("Save Specification");
    studio_generate_button = gtk_button_new_with_label("Generate Library");
    apply_class(save, "action");
    apply_class(studio_generate_button, "primary");

    g_signal_connect(save, "clicked",
                     G_CALLBACK(studio_save_clicked), NULL);
    g_signal_connect(studio_generate_button, "clicked",
                     G_CALLBACK(studio_generate_clicked), NULL);

    gtk_box_pack_start(GTK_BOX(actions), save, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(actions), studio_generate_button,
                       FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(outer), actions, FALSE, FALSE, 0);

    return outer;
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
    g_signal_connect(win, "delete-event", G_CALLBACK(on_delete), NULL);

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

    GtkWidget *content = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 0);
    gtk_box_pack_start(GTK_BOX(vbox), content, TRUE, TRUE, 0);

    GtkWidget *stack = gtk_stack_new();
    gtk_stack_set_transition_type(GTK_STACK(stack), GTK_STACK_TRANSITION_TYPE_CROSSFADE);
    gtk_stack_set_transition_duration(GTK_STACK(stack), 120);
    gtk_widget_set_hexpand(stack, TRUE);
    gtk_widget_set_vexpand(stack, TRUE);

    GtkWidget *sidebar = gtk_stack_sidebar_new();
    gtk_stack_sidebar_set_stack(GTK_STACK_SIDEBAR(sidebar), GTK_STACK(stack));
    gtk_widget_set_size_request(sidebar, 190, -1);
    gtk_box_pack_start(GTK_BOX(content), sidebar, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(content), stack, TRUE, TRUE, 0);

    gtk_stack_add_titled(GTK_STACK(stack), build_overview_tab(),
        "overview", "Overview");
    gtk_stack_add_titled(GTK_STACK(stack), build_scan_tab(),
        "discovery", "Discovery");
    gtk_stack_add_titled(GTK_STACK(stack), build_library_studio_tab(),
        "library-studio", "Library Creation Studio");
    gtk_stack_add_titled(GTK_STACK(stack), build_library_tab(),
        "library", "Library Factory");
    gtk_stack_add_titled(GTK_STACK(stack), build_sign_tab(),
        "identity", "Keys & Signing");
    gtk_stack_add_titled(GTK_STACK(stack), build_package_tab(),
        "package", "Package Factory");
    gtk_stack_add_titled(GTK_STACK(stack), build_extract_tab(),
        "extract", "Library Extraction");
    gtk_stack_add_titled(GTK_STACK(stack), build_about_tab(),
        "about", "About MXUTI");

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
    g_idle_add(startup_scan, NULL);
    g_printerr("mxuti-gui: entering gtk_main\n");
    gtk_main();
    g_printerr("mxuti-gui: gtk_main returned\n");
    return 0;
}
