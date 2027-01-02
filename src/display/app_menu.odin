package display

// Cross-platform application menu actions (driven by native macOS NSMenu on Darwin).

App_Menu_Action :: enum int {
	None             = 0,
	New_Tab          = 1,
	New_Window       = 2,
	Detach_Tab       = 3,
	Close_Tab        = 4,
	Toggle_Clipboard = 5,
	Toggle_Diag      = 6,
	Toggle_Fullscreen = 7,
	Toggle_Grab      = 8,
	About            = 9,
}

@(private)
MENU_QUEUE_CAP :: 16

@(private)
g_menu_queue: [MENU_QUEUE_CAP]App_Menu_Action
@(private)
g_menu_head: int = 0
@(private)
g_menu_tail: int = 0

@(private)
app_menu_push_action :: proc "c" (act: App_Menu_Action) {
	if act == .None {
		return
	}
	next := (g_menu_tail + 1) % MENU_QUEUE_CAP
	if next == g_menu_head {
		return
	}
	g_menu_queue[g_menu_tail] = act
	g_menu_tail = next
	wake_ui_loop()
}

app_menu_poll_action :: proc() -> (act: App_Menu_Action, ok: bool) {
	if g_menu_head == g_menu_tail {
		return .None, false
	}
	act = g_menu_queue[g_menu_head]
	g_menu_head = (g_menu_head + 1) % MENU_QUEUE_CAP
	return act, true
}
