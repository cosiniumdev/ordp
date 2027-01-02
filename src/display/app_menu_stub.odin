#+build !darwin
package display

app_menu_install :: proc() {}

app_menu_sync_state :: proc(diag_on, clip_on, fs_on, grab_on: bool) {}

app_icon_set_dock :: proc(png_bytes: []u8) {}

metal_configure_layer :: proc(layer: rawptr) {
	_ = layer
}
