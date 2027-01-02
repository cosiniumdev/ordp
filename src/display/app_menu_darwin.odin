#+build darwin
package display

import "base:intrinsics"
import "core:c"
import objc "core:sys/darwin/ObjectiveC"

// Native macOS menu bar integration (AppKit NSMenu via Objective-C runtime).
// Adds "Session" and "View" menus (including "Diagnostics Overlay") directly into the macOS
// top menu bar alongside SDL3's default application menu, with live checkmark synchronization.

foreign import AppKit "system:AppKit.framework"

@(private, objc_class = "NSObject")
NSObject :: struct {
	using _: intrinsics.objc_object,
}

@(private, objc_class = "NSString")
NSString :: struct {
	using _: intrinsics.objc_object,
}

@(private, objc_class = "NSApplication")
NSApplication :: struct {
	using _: intrinsics.objc_object,
}

@(private, objc_class = "NSMenu")
NSMenu :: struct {
	using _: intrinsics.objc_object,
}

@(private, objc_class = "NSMenuItem")
NSMenuItem :: struct {
	using _: intrinsics.objc_object,
}

@(private, objc_class = "NSData")
NSData :: struct {
	using _: intrinsics.objc_object,
}

@(private, objc_class = "NSImage")
NSImage :: struct {
	using _: intrinsics.objc_object,
}

@(private)
g_menu_installed: bool = false
@(private)
g_menu_target: ^NSObject = nil
@(private)
g_item_diag: ^NSMenuItem = nil
@(private)
g_item_clip: ^NSMenuItem = nil
@(private)
g_item_fs: ^NSMenuItem = nil
@(private)
g_item_grab: ^NSMenuItem = nil

@(private)
ns_str :: proc(s: cstring) -> ^NSString {
	return intrinsics.objc_send(^NSString, NSString, "stringWithUTF8String:", s)
}

@(private)
ordp_menu_on_action :: proc "c" (self: objc.id, _cmd: objc.SEL, sender: ^NSMenuItem) {
	if sender == nil {
		return
	}
	tag := intrinsics.objc_send(c.long, sender, "tag")
	if tag >= c.long(App_Menu_Action.New_Tab) && tag <= c.long(App_Menu_Action.About) {
		app_menu_push_action(App_Menu_Action(tag))
	}
}

@(private)
make_menu_item :: proc(title: cstring, action_sel: objc.SEL, target: ^NSObject, act: App_Menu_Action) -> ^NSMenuItem {
	alloc_item := intrinsics.objc_send(^NSMenuItem, NSMenuItem, "alloc")
	item := intrinsics.objc_send(^NSMenuItem, alloc_item, "initWithTitle:action:keyEquivalent:", ns_str(title), action_sel, ns_str(""))
	if item != nil {
		intrinsics.objc_send(nil, item, "setTarget:", target)
		intrinsics.objc_send(nil, item, "setTag:", c.long(act))
	}
	return item
}

@(private)
insert_top_menu :: proc(main_menu: ^NSMenu, title: cstring, submenu: ^NSMenu, insert_idx: c.long) {
	alloc_top := intrinsics.objc_send(^NSMenuItem, NSMenuItem, "alloc")
	top_item := intrinsics.objc_send(^NSMenuItem, alloc_top, "initWithTitle:action:keyEquivalent:", ns_str(title), objc.SEL(nil), ns_str(""))
	if top_item == nil {
		return
	}
	intrinsics.objc_send(nil, top_item, "setSubmenu:", submenu)
	count := intrinsics.objc_send(c.long, main_menu, "numberOfItems")
	if insert_idx >= 0 && insert_idx <= count {
		intrinsics.objc_send(nil, main_menu, "insertItem:atIndex:", top_item, insert_idx)
	} else {
		intrinsics.objc_send(nil, main_menu, "addItem:", top_item)
	}
}

// Set the macOS Dock & Cmd+Tab application icon from embedded PNG bytes.
app_icon_set_dock :: proc(png_bytes: []u8) {
	if len(png_bytes) == 0 {
		return
	}
	ns_app := intrinsics.objc_send(^NSApplication, NSApplication, "sharedApplication")
	if ns_app == nil {
		return
	}
	ns_data := intrinsics.objc_send(^NSData, NSData, "dataWithBytes:length:", raw_data(png_bytes), c.ulong(len(png_bytes)))
	if ns_data == nil {
		return
	}
	alloc_img := intrinsics.objc_send(^NSImage, NSImage, "alloc")
	ns_img := intrinsics.objc_send(^NSImage, alloc_img, "initWithData:", ns_data)
	if ns_img == nil {
		return
	}
	intrinsics.objc_send(nil, ns_app, "setApplicationIconImage:", ns_img)
	intrinsics.objc_send(nil, ns_img, "release")
}

// Install native macOS About, Session & View menus into [NSApp mainMenu] (idempotent, safe to call after SDL_Init / SDL_CreateWindow).
app_menu_install :: proc() {
	ns_app := intrinsics.objc_send(^NSApplication, NSApplication, "sharedApplication")
	if ns_app == nil {
		return
	}
	main_menu := intrinsics.objc_send(^NSMenu, ns_app, "mainMenu")
	if main_menu == nil {
		alloc_m := intrinsics.objc_send(^NSMenu, NSMenu, "alloc")
		main_menu = intrinsics.objc_send(^NSMenu, alloc_m, "init")
		if main_menu == nil {
			return
		}
		intrinsics.objc_send(nil, ns_app, "setMainMenu:", main_menu)
	}

	action_sel := objc.sel_registerName("onMenuAction:")
	if g_menu_target == nil {
		target_cls := objc.objc_lookUpClass("ORDPMenuTarget")
		if target_cls == nil {
			ns_obj_cls := objc.objc_getClass("NSObject")
			target_cls = objc.objc_allocateClassPair(ns_obj_cls, "ORDPMenuTarget", 0)
			if target_cls == nil {
				return
			}
			_ = objc.class_addMethod(target_cls, action_sel, cast(objc.IMP)ordp_menu_on_action, "v@:@")
			objc.objc_registerClassPair(target_cls)
		}

		raw_target := cast(^NSObject)objc.class_createInstance(target_cls, 0)
		if raw_target == nil {
			return
		}
		g_menu_target = intrinsics.objc_send(^NSObject, raw_target, "init")
		if g_menu_target == nil {
			return
		}
	}

	// 0. Hook "About ordp" in the macOS application menu (index 0).
	// Scan for SDL3's default orderFrontStandardAboutPanel: item (or item 0) and redirect it to our custom About dialog.
	if intrinsics.objc_send(c.long, main_menu, "numberOfItems") > 0 {
		app_top := intrinsics.objc_send(^NSMenuItem, main_menu, "itemAtIndex:", c.long(0))
		if app_top != nil {
			app_sub := intrinsics.objc_send(^NSMenu, app_top, "submenu")
			if app_sub != nil {
				about_sel := objc.sel_registerName("orderFrontStandardAboutPanel:")
				sub_cnt := intrinsics.objc_send(c.long, app_sub, "numberOfItems")
				hooked := false
				for i in 0 ..< sub_cnt {
					it := intrinsics.objc_send(^NSMenuItem, app_sub, "itemAtIndex:", c.long(i))
					if it == nil {
						continue
					}
					sel := intrinsics.objc_send(objc.SEL, it, "action")
					tgt := intrinsics.objc_send(^NSObject, it, "target")
					if sel == about_sel || (tgt == g_menu_target && intrinsics.objc_send(c.long, it, "tag") == c.long(App_Menu_Action.About)) {
						intrinsics.objc_send(nil, it, "setTitle:", ns_str("About ordp"))
						intrinsics.objc_send(nil, it, "setTarget:", g_menu_target)
						intrinsics.objc_send(nil, it, "setAction:", action_sel)
						intrinsics.objc_send(nil, it, "setTag:", c.long(App_Menu_Action.About))
						hooked = true
						break
					}
				}
				if !hooked {
					about_item := make_menu_item("About ordp", action_sel, g_menu_target, .About)
					if sub_cnt > 0 {
						intrinsics.objc_send(nil, app_sub, "insertItem:atIndex:", about_item, c.long(0))
						intrinsics.objc_send(nil, app_sub, "insertItem:atIndex:", intrinsics.objc_send(^NSMenuItem, NSMenuItem, "separatorItem"), c.long(1))
					} else {
						intrinsics.objc_send(nil, app_sub, "addItem:", about_item)
						intrinsics.objc_send(nil, app_sub, "addItem:", intrinsics.objc_send(^NSMenuItem, NSMenuItem, "separatorItem"))
					}
				}
			}
		}
	}

	// 1. "Session" menu (insert only if not already present)
	if intrinsics.objc_send(c.long, main_menu, "indexOfItemWithTitle:", ns_str("Session")) < 0 {
		session_menu := intrinsics.objc_send(^NSMenu, intrinsics.objc_send(^NSMenu, NSMenu, "alloc"), "initWithTitle:", ns_str("Session"))
		if session_menu != nil {
			intrinsics.objc_send(nil, session_menu, "addItem:", make_menu_item("New Tab", action_sel, g_menu_target, .New_Tab))
			intrinsics.objc_send(nil, session_menu, "addItem:", make_menu_item("New Window", action_sel, g_menu_target, .New_Window))
			intrinsics.objc_send(nil, session_menu, "addItem:", make_menu_item("Detach Tab to Window", action_sel, g_menu_target, .Detach_Tab))
			intrinsics.objc_send(nil, session_menu, "addItem:", make_menu_item("Close Tab", action_sel, g_menu_target, .Close_Tab))
			intrinsics.objc_send(nil, session_menu, "addItem:", intrinsics.objc_send(^NSMenuItem, NSMenuItem, "separatorItem"))
			g_item_clip = make_menu_item("Shared Clipboard", action_sel, g_menu_target, .Toggle_Clipboard)
			intrinsics.objc_send(nil, session_menu, "addItem:", g_item_clip)
			insert_top_menu(main_menu, "Session", session_menu, 1)
		}
	}

	// 2. "View" menu (insert only if not already present)
	if intrinsics.objc_send(c.long, main_menu, "indexOfItemWithTitle:", ns_str("View")) < 0 {
		view_menu := intrinsics.objc_send(^NSMenu, intrinsics.objc_send(^NSMenu, NSMenu, "alloc"), "initWithTitle:", ns_str("View"))
		if view_menu != nil {
			g_item_diag = make_menu_item("Diagnostics Overlay", action_sel, g_menu_target, .Toggle_Diag)
			intrinsics.objc_send(nil, view_menu, "addItem:", g_item_diag)
			intrinsics.objc_send(nil, view_menu, "addItem:", intrinsics.objc_send(^NSMenuItem, NSMenuItem, "separatorItem"))
			g_item_fs = make_menu_item("Fullscreen", action_sel, g_menu_target, .Toggle_Fullscreen)
			intrinsics.objc_send(nil, view_menu, "addItem:", g_item_fs)
			g_item_grab = make_menu_item("Keyboard Grab", action_sel, g_menu_target, .Toggle_Grab)
			intrinsics.objc_send(nil, view_menu, "addItem:", g_item_grab)
			insert_top_menu(main_menu, "View", view_menu, 2)
		}
	}

	g_menu_installed = true
}

// Sync native macOS menu bar checkmarks to match the currently focused window & active tab.
app_menu_sync_state :: proc(diag_on, clip_on, fs_on, grab_on: bool) {
	if !g_menu_installed {
		return
	}
	if g_item_diag != nil {
		intrinsics.objc_send(nil, g_item_diag, "setState:", c.long(1 if diag_on else 0))
	}
	if g_item_clip != nil {
		intrinsics.objc_send(nil, g_item_clip, "setState:", c.long(1 if clip_on else 0))
	}
	if g_item_fs != nil {
		intrinsics.objc_send(nil, g_item_fs, "setState:", c.long(1 if fs_on else 0))
	}
	if g_item_grab != nil {
		intrinsics.objc_send(nil, g_item_grab, "setState:", c.long(1 if grab_on else 0))
	}
}

// Configure CAMetalLayer for double-buffering (2 drawables instead of default 3),
// cutting viewport swapchain IOSurface memory by ~33% (~31 MB at 4K Retina) while
// preserving full native Retina DPI sharpness.
metal_configure_layer :: proc(layer: rawptr) {
	if layer == nil {
		return
	}
	obj := cast(^NSObject)layer
	sel := objc.sel_registerName("setMaximumDrawableCount:")
	if intrinsics.objc_send(u8, obj, "respondsToSelector:", sel) != 0 {
		intrinsics.objc_send(nil, obj, "setMaximumDrawableCount:", c.ulong(2))
	}
}
