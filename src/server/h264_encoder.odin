#+build linux, freebsd
package server

import "core:c"
import "core:dynlib"
import "core:fmt"
import "core:mem"
import "core:strings"
import "core:sync"
import "../egfx"

// Runtime-loaded FFmpeg libavcodec + libavutil H.264 AVC420 encoder for ordpd (Linux & FreeBSD).
// Configures AVCodecContext strictly through av_opt_set + AVDictionary so no FFmpeg-version-specific
// AVCodecContext struct offsets are ever touched (ABI-safe across FFmpeg 5/6/7/8).

@(private)
AVCodec :: struct {}
@(private)
AVCodecContext :: struct {}
@(private)
AVDictionary :: struct {}

@(private)
AVOption :: struct {
	name:   cstring,
	help:   cstring,
	offset: c.int,
	type:   c.int,
}

@(private)
AVBufferRef :: struct {
	buffer: rawptr,
	data:   rawptr,
}

// AVHWFramesContext layout for FFmpeg 7+ (libavutil >= 59: `internal` moved to private FFHWFramesContext).
@(private)
AVHWFramesContext_59 :: struct {
	av_class:          rawptr,
	device_ref:        ^AVBufferRef,
	device_ctx:        rawptr,
	hwctx:             rawptr,
	free:              rawptr,
	user_opaque:       rawptr,
	pool:              rawptr,
	initial_pool_size: c.int,
	format:            c.int,
	sw_format:         c.int,
	width:             c.int,
	height:            c.int,
}

// AVHWFramesContext layout for FFmpeg 5/6 (libavutil 57/58: includes `internal` pointer).
@(private)
AVHWFramesContext_57 :: struct {
	av_class:          rawptr,
	internal:          rawptr,
	device_ref:        ^AVBufferRef,
	device_ctx:        rawptr,
	hwctx:             rawptr,
	free:              rawptr,
	user_opaque:       rawptr,
	pool:              rawptr,
	initial_pool_size: c.int,
	format:            c.int,
	sw_format:         c.int,
	width:             c.int,
	height:            c.int,
}

// Stable ABI prefix of AVPacket (libavcodec 59/60/61/62).
@(private)
AVPacket :: struct {
	buf:  rawptr,
	pts:  i64,
	dts:  i64,
	data: [^]u8,
	size: c.int,
}

// Stable ABI prefix of AVFrame (libavutil 57/58/59/60).
@(private)
AVFrame :: struct {
	data:          [8][^]u8,
	linesize:      [8]c.int,
	extended_data: ^[^]u8,
	width:         c.int,
	height:        c.int,
	nb_samples:    c.int,
	format:        c.int,
}

@(private)
FF_AV_LOG_QUIET :: c.int(-8)
@(private)
FF_AV_LOG_ERROR :: c.int(16)

@(private)
FFmpeg_Enc_API :: struct {
	loaded:    bool,
	available: bool,

	// libavcodec
	avcodec_find_encoder_by_name: proc "c" (name: cstring) -> ^AVCodec,
	avcodec_alloc_context3:       proc "c" (codec: ^AVCodec) -> ^AVCodecContext,
	avcodec_free_context:         proc "c" (avctx: ^^AVCodecContext),
	avcodec_open2:                proc "c" (avctx: ^AVCodecContext, codec: ^AVCodec, options: ^^AVDictionary) -> c.int,
	avcodec_send_frame:           proc "c" (avctx: ^AVCodecContext, frame: ^AVFrame) -> c.int,
	avcodec_receive_packet:       proc "c" (avctx: ^AVCodecContext, avpkt: ^AVPacket) -> c.int,
	av_packet_alloc:              proc "c" () -> ^AVPacket,
	av_packet_free:               proc "c" (pkt: ^^AVPacket),
	av_packet_unref:              proc "c" (pkt: ^AVPacket),

	// libavutil
	avutil_version:            proc "c" () -> c.uint,
	av_frame_alloc:            proc "c" () -> ^AVFrame,
	av_frame_free:             proc "c" (frame: ^^AVFrame),
	av_frame_unref:            proc "c" (frame: ^AVFrame),
	av_frame_get_buffer:       proc "c" (frame: ^AVFrame, align: c.int) -> c.int,
	av_frame_make_writable:    proc "c" (frame: ^AVFrame) -> c.int,
	av_opt_set:                proc "c" (obj: rawptr, name: cstring, val: cstring, search_flags: c.int) -> c.int,
	av_opt_find:               proc "c" (obj: rawptr, name: cstring, unit: cstring, opt_flags: c.int, search_flags: c.int) -> ^AVOption,
	av_dict_set:               proc "c" (pm: ^^AVDictionary, key: cstring, value: cstring, flags: c.int) -> c.int,
	av_dict_free:              proc "c" (pm: ^^AVDictionary),
	av_get_pix_fmt:            proc "c" (name: cstring) -> c.int,
	av_log_set_level:          proc "c" (level: c.int),
	av_buffer_ref:             proc "c" (buf: ^AVBufferRef) -> ^AVBufferRef,
	av_buffer_unref:           proc "c" (buf: ^^AVBufferRef),
	av_hwdevice_find_type_by_name: proc "c" (name: cstring) -> c.int,
	av_hwdevice_ctx_create:    proc "c" (device_ctx: ^^AVBufferRef, type: c.int, device: cstring, opts: ^AVDictionary, flags: c.int) -> c.int,
	av_hwframe_ctx_alloc:      proc "c" (device_ctx: ^AVBufferRef) -> ^AVBufferRef,
	av_hwframe_ctx_init:       proc "c" (ref: ^AVBufferRef) -> c.int,
	av_hwframe_get_buffer:     proc "c" (hwframe_ctx: ^AVBufferRef, frame: ^AVFrame, flags: c.int) -> c.int,
	av_hwframe_transfer_data:  proc "c" (dst: ^AVFrame, src: ^AVFrame, flags: c.int) -> c.int,
	has_vaapi_syms:            bool,
}

@(private)
g_ff: FFmpeg_Enc_API
@(private)
g_ff_mu: sync.Mutex

@(private)
ff_load_api :: proc() -> bool {
	sync.mutex_lock(&g_ff_mu)
	defer sync.mutex_unlock(&g_ff_mu)
	if g_ff.loaded {
		return g_ff.available
	}
	g_ff.loaded = true

	avc_lib, ok_avc := load_first_lib({"libavcodec.so.61", "libavcodec.so.62", "libavcodec.so.60", "libavcodec.so.59", "libavcodec.so"})
	avu_lib, ok_avu := load_first_lib({"libavutil.so.59", "libavutil.so.60", "libavutil.so.58", "libavutil.so.57", "libavutil.so"})
	if !ok_avc || !ok_avu {
		return false
	}

	load_sym :: proc(lib: dynlib.Library, name: string, dst: ^$T) -> bool {
		ptr, ok := dynlib.symbol_address(lib, name)
		if !ok || ptr == nil {
			return false
		}
		dst^ = cast(T)ptr
		return true
	}

	ok := true
	ok &= load_sym(avc_lib, "avcodec_find_encoder_by_name", &g_ff.avcodec_find_encoder_by_name)
	ok &= load_sym(avc_lib, "avcodec_alloc_context3", &g_ff.avcodec_alloc_context3)
	ok &= load_sym(avc_lib, "avcodec_free_context", &g_ff.avcodec_free_context)
	ok &= load_sym(avc_lib, "avcodec_open2", &g_ff.avcodec_open2)
	ok &= load_sym(avc_lib, "avcodec_send_frame", &g_ff.avcodec_send_frame)
	ok &= load_sym(avc_lib, "avcodec_receive_packet", &g_ff.avcodec_receive_packet)
	ok &= load_sym(avc_lib, "av_packet_alloc", &g_ff.av_packet_alloc)
	ok &= load_sym(avc_lib, "av_packet_free", &g_ff.av_packet_free)
	ok &= load_sym(avc_lib, "av_packet_unref", &g_ff.av_packet_unref)

	ok &= load_sym(avu_lib, "avutil_version", &g_ff.avutil_version)
	ok &= load_sym(avu_lib, "av_frame_alloc", &g_ff.av_frame_alloc)
	ok &= load_sym(avu_lib, "av_frame_free", &g_ff.av_frame_free)
	ok &= load_sym(avu_lib, "av_frame_unref", &g_ff.av_frame_unref)
	ok &= load_sym(avu_lib, "av_frame_get_buffer", &g_ff.av_frame_get_buffer)
	ok &= load_sym(avu_lib, "av_frame_make_writable", &g_ff.av_frame_make_writable)
	ok &= load_sym(avu_lib, "av_opt_set", &g_ff.av_opt_set)
	ok &= load_sym(avu_lib, "av_opt_find", &g_ff.av_opt_find)
	ok &= load_sym(avu_lib, "av_dict_set", &g_ff.av_dict_set)
	ok &= load_sym(avu_lib, "av_dict_free", &g_ff.av_dict_free)
	ok &= load_sym(avu_lib, "av_get_pix_fmt", &g_ff.av_get_pix_fmt)
	ok &= load_sym(avu_lib, "av_log_set_level", &g_ff.av_log_set_level)

	if !ok {
		return false
	}

	// Optional VA-API hardware context symbols
	if load_sym(avu_lib, "av_buffer_ref", &g_ff.av_buffer_ref) &&
	   load_sym(avu_lib, "av_buffer_unref", &g_ff.av_buffer_unref) &&
	   load_sym(avu_lib, "av_hwdevice_find_type_by_name", &g_ff.av_hwdevice_find_type_by_name) &&
	   load_sym(avu_lib, "av_hwdevice_ctx_create", &g_ff.av_hwdevice_ctx_create) &&
	   load_sym(avu_lib, "av_hwframe_ctx_alloc", &g_ff.av_hwframe_ctx_alloc) &&
	   load_sym(avu_lib, "av_hwframe_ctx_init", &g_ff.av_hwframe_ctx_init) &&
	   load_sym(avu_lib, "av_hwframe_get_buffer", &g_ff.av_hwframe_get_buffer) &&
	   load_sym(avu_lib, "av_hwframe_transfer_data", &g_ff.av_hwframe_transfer_data) {
		g_ff.has_vaapi_syms = true
	}

	g_ff.av_log_set_level(FF_AV_LOG_ERROR)
	g_ff.available = true
	return true
}

h264_encoder_available :: proc(mode: Encoder_Mode) -> bool {
	if mode == .None {
		return false
	}
	return ff_load_api()
}

H264_Encoder :: struct {
	ctx:           ^AVCodecContext,
	frame:         ^AVFrame,      // CPU staging frame (NV12 for VA-API, YUV420P for NVENC/libx264)
	hw_frame:      ^AVFrame,      // GPU VA-API surface frame (when is_vaapi)
	hw_device_ctx: ^AVBufferRef,
	hw_frames_ctx: ^AVBufferRef,
	pkt:           ^AVPacket,
	width:         int, // Even-padded encoded width
	height:        int, // Even-padded encoded height
	is_vaapi:      bool,
	backend_name:  string,
	ready:         bool,
}

@(private)
try_open_vaapi_encoder :: proc(
	enc: ^H264_Encoder,
	w, h, crf: int,
	device_path: string,
) -> bool {
	if !g_ff.has_vaapi_syms {
		return false
	}
	codec := g_ff.avcodec_find_encoder_by_name("h264_vaapi")
	if codec == nil {
		return false
	}
	dev_type := g_ff.av_hwdevice_find_type_by_name("vaapi")
	if dev_type <= 0 {
		return false
	}

	dev_str := device_path if len(device_path) > 0 else "/dev/dri/renderD128"
	c_dev := strings.clone_to_cstring(dev_str, context.temp_allocator)
	hw_dev: ^AVBufferRef = nil
	if g_ff.av_hwdevice_ctx_create(&hw_dev, dev_type, c_dev, nil, 0) < 0 || hw_dev == nil {
		return false
	}

	hw_frames := g_ff.av_hwframe_ctx_alloc(hw_dev)
	if hw_frames == nil || hw_frames.data == nil {
		g_ff.av_buffer_unref(&hw_dev)
		return false
	}

	vaapi_fmt := g_ff.av_get_pix_fmt("vaapi")
	nv12_fmt := g_ff.av_get_pix_fmt("nv12")
	avu_major := g_ff.avutil_version() >> 16
	if avu_major >= 59 {
		fctx := cast(^AVHWFramesContext_59)hw_frames.data
		fctx.format = vaapi_fmt
		fctx.sw_format = nv12_fmt
		fctx.width = c.int(w)
		fctx.height = c.int(h)
		fctx.initial_pool_size = 8
	} else {
		fctx := cast(^AVHWFramesContext_57)hw_frames.data
		fctx.format = vaapi_fmt
		fctx.sw_format = nv12_fmt
		fctx.width = c.int(w)
		fctx.height = c.int(h)
		fctx.initial_pool_size = 8
	}

	if g_ff.av_hwframe_ctx_init(hw_frames) < 0 {
		g_ff.av_buffer_unref(&hw_frames)
		g_ff.av_buffer_unref(&hw_dev)
		return false
	}

	ctx := g_ff.avcodec_alloc_context3(codec)
	if ctx == nil {
		g_ff.av_buffer_unref(&hw_frames)
		g_ff.av_buffer_unref(&hw_dev)
		return false
	}

	// Resolve ctx->hw_frames_ctx dynamically via AVOption offset of `hwaccel_flags` (two pointers prior).
	opt := g_ff.av_opt_find(ctx, "hwaccel_flags", nil, 0, 0)
	if opt == nil || opt.offset < 16 {
		g_ff.avcodec_free_context(&ctx)
		g_ff.av_buffer_unref(&hw_frames)
		g_ff.av_buffer_unref(&hw_dev)
		return false
	}
	hw_frames_slot := cast(^^AVBufferRef)(uintptr(ctx) + uintptr(opt.offset - 16))
	hw_frames_slot^ = g_ff.av_buffer_ref(hw_frames)

	size_cstr := strings.clone_to_cstring(fmt.tprintf("%dx%d", w, h), context.temp_allocator)
	_ = g_ff.av_opt_set(ctx, "video_size", size_cstr, 0)
	_ = g_ff.av_opt_set(ctx, "pixel_format", "vaapi", 0)
	_ = g_ff.av_opt_set(ctx, "time_base", "1/60", 0)
	_ = g_ff.av_opt_set(ctx, "g", "120", 0)
	_ = g_ff.av_opt_set(ctx, "bf", "0", 0)

	opts: ^AVDictionary = nil
	defer g_ff.av_dict_free(&opts)
	qp_val := clamp(crf, 16, 40)
	qp_cstr := strings.clone_to_cstring(fmt.tprintf("%d", qp_val), context.temp_allocator)
	_ = g_ff.av_dict_set(&opts, "rc_mode", "CQP", 0)
	_ = g_ff.av_dict_set(&opts, "qp", qp_cstr, 0)
	_ = g_ff.av_dict_set(&opts, "async_depth", "1", 0)
	_ = g_ff.av_dict_set(&opts, "profile", "main", 0)

	if g_ff.avcodec_open2(ctx, codec, &opts) < 0 {
		g_ff.avcodec_free_context(&ctx)
		g_ff.av_buffer_unref(&hw_frames)
		g_ff.av_buffer_unref(&hw_dev)
		return false
	}

	sw_fr := g_ff.av_frame_alloc()
	hw_fr := g_ff.av_frame_alloc()
	pkt := g_ff.av_packet_alloc()
	if sw_fr == nil || hw_fr == nil || pkt == nil {
		if sw_fr != nil { g_ff.av_frame_free(&sw_fr) }
		if hw_fr != nil { g_ff.av_frame_free(&hw_fr) }
		if pkt != nil { g_ff.av_packet_free(&pkt) }
		g_ff.avcodec_free_context(&ctx)
		g_ff.av_buffer_unref(&hw_frames)
		g_ff.av_buffer_unref(&hw_dev)
		return false
	}

	sw_fr.format = nv12_fmt
	sw_fr.width = c.int(w)
	sw_fr.height = c.int(h)
	if g_ff.av_frame_get_buffer(sw_fr, 0) < 0 {
		g_ff.av_frame_free(&sw_fr)
		g_ff.av_frame_free(&hw_fr)
		g_ff.av_packet_free(&pkt)
		g_ff.avcodec_free_context(&ctx)
		g_ff.av_buffer_unref(&hw_frames)
		g_ff.av_buffer_unref(&hw_dev)
		return false
	}

	// Initialize NV12 staging planes to clean black (Y=16, UV=128)
	y_stride := int(sw_fr.linesize[0])
	uv_stride := int(sw_fr.linesize[1])
	for row in 0 ..< h {
		mem.set(sw_fr.data[0][row * y_stride:], 16, w)
	}
	for row in 0 ..< h / 2 {
		mem.set(sw_fr.data[1][row * uv_stride:], 128, w)
	}

	enc.ctx = ctx
	enc.frame = sw_fr
	enc.hw_frame = hw_fr
	enc.hw_device_ctx = hw_dev
	enc.hw_frames_ctx = hw_frames
	enc.pkt = pkt
	enc.width = w
	enc.height = h
	enc.is_vaapi = true
	enc.backend_name = "h264_vaapi"
	enc.ready = true
	return true
}

@(private)
try_open_h264_encoder :: proc(name: cstring, w, h, crf: int, is_nvenc: bool) -> ^AVCodecContext {
	codec := g_ff.avcodec_find_encoder_by_name(name)
	if codec == nil {
		return nil
	}
	ctx := g_ff.avcodec_alloc_context3(codec)
	if ctx == nil {
		return nil
	}

	size_cstr := strings.clone_to_cstring(fmt.tprintf("%dx%d", w, h), context.temp_allocator)
	_ = g_ff.av_opt_set(ctx, "video_size", size_cstr, 0)
	_ = g_ff.av_opt_set(ctx, "pixel_format", "yuv420p", 0)
	_ = g_ff.av_opt_set(ctx, "time_base", "1/60", 0)
	_ = g_ff.av_opt_set(ctx, "g", "120", 0)
	_ = g_ff.av_opt_set(ctx, "bf", "0", 0)

	opts: ^AVDictionary = nil
	defer g_ff.av_dict_free(&opts)

	if is_nvenc {
		_ = g_ff.av_opt_set(ctx, "b", "8000000", 0)
		_ = g_ff.av_dict_set(&opts, "preset", "p1", 0)
		_ = g_ff.av_dict_set(&opts, "tune", "ull", 0)
		_ = g_ff.av_dict_set(&opts, "zerolatency", "1", 0)
		_ = g_ff.av_dict_set(&opts, "repeat-headers", "1", 0)
	} else {
		crf_val := clamp(crf, 16, 40)
		crf_cstr := strings.clone_to_cstring(fmt.tprintf("%d", crf_val), context.temp_allocator)
		_ = g_ff.av_opt_set(ctx, "threads", "4", 0)
		_ = g_ff.av_dict_set(&opts, "preset", "ultrafast", 0)
		_ = g_ff.av_dict_set(&opts, "tune", "zerolatency", 0)
		_ = g_ff.av_dict_set(&opts, "crf", crf_cstr, 0)
		_ = g_ff.av_dict_set(&opts, "profile", "main", 0)
		_ = g_ff.av_dict_set(&opts, "x264-params", "repeat-headers=1:annexb=1", 0)
	}

	if g_ff.avcodec_open2(ctx, codec, &opts) < 0 {
		g_ff.avcodec_free_context(&ctx)
		return nil
	}
	return ctx
}

h264_encoder_init :: proc(
	enc: ^H264_Encoder,
	width, height: int,
	mode: Encoder_Mode,
	crf := 24,
	verbose := false,
	vaapi_device := "",
) -> bool {
	h264_encoder_destroy(enc)
	if mode == .None || !ff_load_api() {
		return false
	}

	// H.264 4:2:0 requires even dimensions.
	ew := (max(width, 16) + 1) & ~int(1)
	eh := (max(height, 16) + 1) & ~int(1)

	// 1. Prefer hardware VA-API (AMD VCN / Intel QuickSync on Linux & FreeBSD) when available.
	if mode == .Auto || mode == .VAAPI {
		if !verbose {
			g_ff.av_log_set_level(FF_AV_LOG_QUIET)
		}
		va_ok := try_open_vaapi_encoder(enc, ew, eh, crf, vaapi_device)
		if !verbose {
			g_ff.av_log_set_level(FF_AV_LOG_ERROR)
		}
		if va_ok {
			if verbose {
				fmt.printf("[h264-enc] initialized '%s' (%dx%d, qp=%d, dev=%s)\n",
					enc.backend_name, ew, eh, crf, vaapi_device if len(vaapi_device) > 0 else "/dev/dri/renderD128")
			}
			return true
		}
		if mode == .VAAPI {
			return false
		}
	}

	ctx: ^AVCodecContext = nil
	chosen := ""

	if mode == .Auto || mode == .NVENC {
		if !verbose {
			g_ff.av_log_set_level(FF_AV_LOG_QUIET)
		}
		ctx = try_open_h264_encoder("h264_nvenc", ew, eh, crf, is_nvenc = true)
		if !verbose {
			g_ff.av_log_set_level(FF_AV_LOG_ERROR)
		}
		if ctx != nil {
			chosen = "h264_nvenc"
		}
	}
	if ctx == nil && (mode == .Auto || mode == .X264) {
		ctx = try_open_h264_encoder("libx264", ew, eh, crf, is_nvenc = false)
		if ctx != nil {
			chosen = "libx264"
		}
	}
	if ctx == nil {
		return false
	}

	fr := g_ff.av_frame_alloc()
	pkt := g_ff.av_packet_alloc()
	if fr == nil || pkt == nil {
		if fr != nil { g_ff.av_frame_free(&fr) }
		if pkt != nil { g_ff.av_packet_free(&pkt) }
		g_ff.avcodec_free_context(&ctx)
		return false
	}

	fr.format = g_ff.av_get_pix_fmt("yuv420p")
	fr.width = c.int(ew)
	fr.height = c.int(eh)
	if g_ff.av_frame_get_buffer(fr, 0) < 0 {
		g_ff.av_frame_free(&fr)
		g_ff.av_packet_free(&pkt)
		g_ff.avcodec_free_context(&ctx)
		return false
	}

	// Initialize YUV420P planes to clean black (Y=16, U=128, V=128)
	y_stride := int(fr.linesize[0])
	u_stride := int(fr.linesize[1])
	v_stride := int(fr.linesize[2])
	for row in 0 ..< eh {
		mem.set(fr.data[0][row * y_stride:], 16, ew)
	}
	for row in 0 ..< eh / 2 {
		mem.set(fr.data[1][row * u_stride:], 128, ew / 2)
		mem.set(fr.data[2][row * v_stride:], 128, ew / 2)
	}

	enc.ctx = ctx
	enc.frame = fr
	enc.pkt = pkt
	enc.width = ew
	enc.height = eh
	enc.backend_name = chosen
	enc.ready = true

	if verbose {
		fmt.printf("[h264-enc] initialized '%s' (%dx%d, crf=%d)\n", chosen, ew, eh, crf)
	}
	return true
}

h264_encoder_destroy :: proc(enc: ^H264_Encoder) {
	if enc == nil {
		return
	}
	if enc.pkt != nil {
		g_ff.av_packet_free(&enc.pkt)
	}
	if enc.hw_frame != nil {
		g_ff.av_frame_free(&enc.hw_frame)
	}
	if enc.frame != nil {
		g_ff.av_frame_free(&enc.frame)
	}
	if enc.ctx != nil {
		g_ff.avcodec_free_context(&enc.ctx)
	}
	if enc.hw_frames_ctx != nil && g_ff.has_vaapi_syms {
		g_ff.av_buffer_unref(&enc.hw_frames_ctx)
	}
	if enc.hw_device_ctx != nil && g_ff.has_vaapi_syms {
		g_ff.av_buffer_unref(&enc.hw_device_ctx)
	}
	enc^ = {}
}

// Convert a single dirty rectangle of BGRX32 pixels into the persistent NV12 AVFrame (for VA-API).
@(private)
bgrx_rect_to_nv12 :: proc(
	bgrx: []u8,
	src_w, src_h: int,
	fr: ^AVFrame,
	enc_w, enc_h: int,
	r: egfx.Rect16,
) {
	bgrx_rect_to_nv12_planes(bgrx, src_w, src_h, fr.data[0], fr.data[1], int(fr.linesize[0]), int(fr.linesize[1]), enc_w, enc_h, r)
}

// Convert a single dirty rectangle of BGRX32 pixels into the persistent YUV420P AVFrame.
@(private)
bgrx_rect_to_yuv420p :: proc(
	bgrx: []u8,
	src_w, src_h: int,
	fr: ^AVFrame,
	enc_w, enc_h: int,
	r: egfx.Rect16,
) {
	bgrx_rect_to_yuv420p_planes(
		bgrx, src_w, src_h,
		fr.data[0], fr.data[1], fr.data[2],
		int(fr.linesize[0]), int(fr.linesize[1]), int(fr.linesize[2]),
		enc_w, enc_h, r,
	)
}

// Update only the dirty BGRX rectangles inside the persistent staging frame and encode one H.264 Annex B frame.
h264_encoder_encode_dirty :: proc(
	enc: ^H264_Encoder,
	bgrx: []u8,
	src_w, src_h: int,
	dirty: []egfx.Rect16,
	out_annexb: ^[dynamic]u8,
) -> bool {
	if enc == nil || !enc.ready || len(dirty) == 0 || len(bgrx) < src_w * src_h * 4 {
		return false
	}
	if g_ff.av_frame_make_writable(enc.frame) < 0 {
		return false
	}

	if enc.is_vaapi {
		for r in dirty {
			bgrx_rect_to_nv12(bgrx, src_w, src_h, enc.frame, enc.width, enc.height, r)
		}
		g_ff.av_frame_unref(enc.hw_frame)
		if g_ff.av_hwframe_get_buffer(enc.hw_frames_ctx, enc.hw_frame, 0) < 0 {
			return false
		}
		if g_ff.av_hwframe_transfer_data(enc.hw_frame, enc.frame, 0) < 0 {
			return false
		}
		if g_ff.avcodec_send_frame(enc.ctx, enc.hw_frame) < 0 {
			return false
		}
	} else {
		for r in dirty {
			bgrx_rect_to_yuv420p(bgrx, src_w, src_h, enc.frame, enc.width, enc.height, r)
		}
		if g_ff.avcodec_send_frame(enc.ctx, enc.frame) < 0 {
			return false
		}
	}

	if g_ff.avcodec_receive_packet(enc.ctx, enc.pkt) < 0 {
		return false
	}
	defer g_ff.av_packet_unref(enc.pkt)

	if enc.pkt.data == nil || enc.pkt.size <= 0 {
		return false
	}
	clear(out_annexb)
	append(out_annexb, ..enc.pkt.data[:int(enc.pkt.size)])
	return true
}
