#+build darwin
package display

import "base:intrinsics"
import "core:c"
import "core:mem"
import "core:slice"
import "core:strings"

// Native macOS NSPasteboard bridge for rich clipboard (PNG images and Finder file URLs).

foreign import AppKit_Clip "system:AppKit.framework"

foreign AppKit_Clip {
	NSPasteboardTypeString: ^NSString
}

@(private, objc_class = "NSPasteboard")
NSPasteboard :: struct {
	using _: intrinsics.objc_object,
}

@(private, objc_class = "NSPasteboardItem")
NSPasteboardItem :: struct {
	using _: intrinsics.objc_object,
}

@(private, objc_class = "NSArray")
NSArray :: struct {
	using _: intrinsics.objc_object,
}

@(private, objc_class = "NSMutableArray")
NSMutableArray :: struct {
	using _: intrinsics.objc_object,
}

@(private, objc_class = "NSURL")
NSURL :: struct {
	using _: intrinsics.objc_object,
}

@(private, objc_class = "NSBitmapImageRep")
NSBitmapImageRep :: struct {
	using _: intrinsics.objc_object,
}

// Fast O(1) pasteboard generation counter to detect non-text clipboard changes (images, Finder files).
display_get_clipboard_change_count :: proc() -> int {
	_ = NSPasteboardTypeString
	pb := intrinsics.objc_send(^NSPasteboard, NSPasteboard, "generalPasteboard")
	if pb == nil {
		return 0
	}
	return int(intrinsics.objc_send(c.long, pb, "changeCount"))
}

// Read copied file paths (Cmd+C in Finder) from NSPasteboard.
display_get_clipboard_files :: proc(allocator := context.temp_allocator) -> (paths: []string, ok: bool) {
	pb := intrinsics.objc_send(^NSPasteboard, NSPasteboard, "generalPasteboard")
	if pb == nil {
		return nil, false
	}
	items := intrinsics.objc_send(^NSArray, pb, "pasteboardItems")
	if items == nil {
		return nil, false
	}
	count := int(intrinsics.objc_send(c.ulong, items, "count"))
	if count <= 0 {
		return nil, false
	}

	type_file_url := ns_str("public.file-url")
	out := make([dynamic]string, 0, count, allocator)
	for i in 0 ..< count {
		item := intrinsics.objc_send(^NSPasteboardItem, items, "objectAtIndex:", c.ulong(i))
		if item == nil {
			continue
		}
		url_str := intrinsics.objc_send(^NSString, item, "stringForType:", type_file_url)
		if url_str == nil {
			continue
		}
		url := intrinsics.objc_send(^NSURL, NSURL, "URLWithString:", url_str)
		if url == nil || !intrinsics.objc_send(bool, url, "isFileURL") {
			continue
		}
		if fp := intrinsics.objc_send(^NSURL, url, "filePathURL"); fp != nil {
			url = fp
		}
		path_ns := intrinsics.objc_send(^NSString, url, "path")
		if path_ns == nil {
			continue
		}
		cpath := intrinsics.objc_send(cstring, path_ns, "UTF8String")
		if cpath != nil && len(cpath) > 0 {
			append(&out, strings.clone(string(cpath), allocator))
		}
	}
	if len(out) == 0 {
		delete(out)
		return nil, false
	}
	return out[:], true
}

// Write local file paths onto NSPasteboard as NSURL objects so Cmd+V in Finder / Desktop pastes them.
display_set_clipboard_files :: proc(paths: []string) {
	if len(paths) == 0 {
		return
	}
	pb := intrinsics.objc_send(^NSPasteboard, NSPasteboard, "generalPasteboard")
	if pb == nil {
		return
	}
	arr := intrinsics.objc_send(^NSMutableArray, NSMutableArray, "arrayWithCapacity:", c.ulong(len(paths)))
	if arr == nil {
		return
	}
	for p in paths {
		if len(p) == 0 {
			continue
		}
		cp := strings.clone_to_cstring(p, context.temp_allocator)
		url := intrinsics.objc_send(^NSURL, NSURL, "fileURLWithPath:", ns_str(cp))
		if url != nil {
			intrinsics.objc_send(nil, arr, "addObject:", url)
		}
	}
	if intrinsics.objc_send(c.ulong, arr, "count") == 0 {
		return
	}
	_ = intrinsics.objc_send(c.long, pb, "clearContents")
	_ = intrinsics.objc_send(bool, pb, "writeObjects:", arr)
}

// Read PNG image bytes from NSPasteboard (direct public.png or converted from public.tiff).
display_get_clipboard_png :: proc(allocator := context.temp_allocator) -> (png: []u8, ok: bool) {
	pb := intrinsics.objc_send(^NSPasteboard, NSPasteboard, "generalPasteboard")
	if pb == nil {
		return nil, false
	}
	data := intrinsics.objc_send(^NSData, pb, "dataForType:", ns_str("public.png"))
	if data == nil {
		tiff := intrinsics.objc_send(^NSData, pb, "dataForType:", ns_str("public.tiff"))
		if tiff != nil {
			rep := intrinsics.objc_send(^NSBitmapImageRep, NSBitmapImageRep, "imageRepWithData:", tiff)
			if rep != nil {
				// NSBitmapImageFileTypePNG == 4
				data = intrinsics.objc_send(^NSData, rep, "representationUsingType:properties:", c.ulong(4), rawptr(nil))
			}
		}
	}
	if data == nil {
		return nil, false
	}
	n := int(intrinsics.objc_send(c.ulong, data, "length"))
	ptr := intrinsics.objc_send(rawptr, data, "bytes")
	if n <= 0 || ptr == nil {
		return nil, false
	}
	src := ([^]u8)(ptr)[:n]
	return slice.clone(src, allocator), true
}

// Write PNG image bytes onto NSPasteboard so Cmd+V pastes the image in macOS apps.
display_set_clipboard_png :: proc(png_bytes: []u8) {
	if len(png_bytes) == 0 {
		return
	}
	pb := intrinsics.objc_send(^NSPasteboard, NSPasteboard, "generalPasteboard")
	if pb == nil {
		return
	}
	data := intrinsics.objc_send(^NSData, NSData, "dataWithBytes:length:", raw_data(png_bytes), c.ulong(len(png_bytes)))
	if data == nil {
		return
	}
	_ = intrinsics.objc_send(c.long, pb, "clearContents")
	_ = intrinsics.objc_send(bool, pb, "setData:forType:", data, ns_str("public.png"))
}

// Clear NSPasteboard ONLY if its changeCount still equals `expected_change_count`.
// Returns (cleared, new_change_count). Never touches clipboard if user copied something else.
display_clear_clipboard_if_unchanged :: proc(expected_change_count: int, expected_text: string = "") -> (cleared: bool, new_change_count: int) {
	_ = expected_text
	if expected_change_count <= 0 {
		return false, display_get_clipboard_change_count()
	}
	pb := intrinsics.objc_send(^NSPasteboard, NSPasteboard, "generalPasteboard")
	if pb == nil {
		return false, 0
	}
	cur := int(intrinsics.objc_send(c.long, pb, "changeCount"))
	if cur != expected_change_count {
		return false, cur
	}
	_ = intrinsics.objc_send(c.long, pb, "clearContents")
	return true, int(intrinsics.objc_send(c.long, pb, "changeCount"))
}
