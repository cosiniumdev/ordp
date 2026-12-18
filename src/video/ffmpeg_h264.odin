package video

import "core:c"
import "core:fmt"
import "core:mem"
import "../display"

// FFmpeg libavcodec (ABI 61) + libavutil (ABI 59) H.264 AVC420 decoder backend.
// Implements display.Video_Decoder_VTable with zero-delay low-latency decoding and
// direct YUV420P / NV12 plane handoff to SDL2 GPU textures (no CPU YUV->RGB conversion).

foreign import libavcodec "system:avcodec"
foreign import libavutil "system:avutil"

AVCodec :: struct {}
AVCodecContext :: struct {}
AVDictionary :: struct {}

// Stable ABI prefix of FFmpeg AVPacket (libavcodec 59/60/61).
AVPacket :: struct {
	buf:  rawptr,
	pts:  i64,
	dts:  i64,
	data: [^]u8,
	size: c.int,
}

// Stable ABI prefix of FFmpeg AVFrame (libavutil 57/58/59).
AVFrame :: struct {
	data:          [8][^]u8,
	linesize:      [8]c.int,
	extended_data: ^[^]u8,
	width:         c.int,
	height:        c.int,
	nb_samples:    c.int,
	format:        c.int,
}

@(default_calling_convention = "c")
foreign libavcodec {
	avcodec_find_decoder_by_name :: proc(name: cstring) -> ^AVCodec ---
	avcodec_alloc_context3 :: proc(codec: ^AVCodec) -> ^AVCodecContext ---
	avcodec_free_context :: proc(avctx: ^^AVCodecContext) ---
	avcodec_open2 :: proc(avctx: ^AVCodecContext, codec: ^AVCodec, options: ^^AVDictionary) -> c.int ---
	avcodec_send_packet :: proc(avctx: ^AVCodecContext, avpkt: ^AVPacket) -> c.int ---
	avcodec_receive_frame :: proc(avctx: ^AVCodecContext, frame: ^AVFrame) -> c.int ---
	av_packet_alloc :: proc() -> ^AVPacket ---
	av_packet_free :: proc(pkt: ^^AVPacket) ---
	av_new_packet :: proc(pkt: ^AVPacket, size: c.int) -> c.int ---
	av_packet_unref :: proc(pkt: ^AVPacket) ---
}

@(default_calling_convention = "c")
foreign libavutil {
	av_frame_alloc :: proc() -> ^AVFrame ---
	av_frame_free :: proc(frame: ^^AVFrame) ---
	av_frame_unref :: proc(frame: ^AVFrame) ---
	av_hwframe_transfer_data :: proc(dst: ^AVFrame, src: ^AVFrame, flags: c.int) -> c.int ---
	av_opt_set :: proc(obj: rawptr, name: cstring, val: cstring, search_flags: c.int) -> c.int ---
	av_get_pix_fmt :: proc(name: cstring) -> c.int ---
	av_get_pix_fmt_name :: proc(pix_fmt: c.int) -> cstring ---
	av_log_set_level :: proc(level: c.int) ---
	av_strerror :: proc(errnum: c.int, errbuf: [^]u8, errbuf_size: c.size_t) -> c.int ---
}

AV_LOG_QUIET :: c.int(-8)
AV_LOG_ERROR :: c.int(16)

Surface_Decoder :: struct {
	ctx:      ^AVCodecContext,
	pkt:      ^AVPacket,
	frame:    ^AVFrame,
	sw_frame: ^AVFrame, // CPU staging frame when a hardware decoder returns a GPU-backed AVFrame
}

FFmpeg_H264 :: struct {
	codec:        ^AVCodec,
	codec_name:   string,
	streams:      map[u32]Surface_Decoder,
	pix_yuv420p:  c.int,
	pix_yuvj420p: c.int,
	pix_nv12:     c.int,
	verbose:      bool,
	frames_out:   int,
	allocator:    mem.Allocator,
}

@(rodata)
ffmpeg_vtable := display.Video_Decoder_VTable {
	decode_h264    = ffmpeg_decode_h264,
	destroy_stream = ffmpeg_destroy_stream,
	destroy        = ffmpeg_destroy,
}

@(private)
try_open_codec :: proc(name: cstring) -> ^AVCodec {
	codec := avcodec_find_decoder_by_name(name)
	if codec == nil {
		return nil
	}
	ctx := avcodec_alloc_context3(codec)
	if ctx == nil {
		return nil
	}
	defer avcodec_free_context(&ctx)
	if avcodec_open2(ctx, codec, nil) < 0 {
		return nil
	}
	return codec
}

// Unified H.264 decoder factory:
// - macOS: uses native Apple VideoToolbox hardware decoding for "auto" / "videotoolbox" / "vt",
//   or falls back cleanly to FFmpeg software H.264 (or when "none" / "software" is requested).
// - Linux: probes FFmpeg hardware decoders ("cuvid", "qsv", "v4l2m2m") for "auto" or explicit mode,
//   falling back cleanly to FFmpeg software H.264.
h264_decoder_create :: proc(hwaccel := "auto", verbose := false, allocator := context.allocator) -> (dec: display.Video_Decoder, ok: bool) {
	when ODIN_OS == .Darwin {
		if hwaccel == "" || hwaccel == "auto" || hwaccel == "videotoolbox" || hwaccel == "vt" {
			if vt_dec, vt_ok := videotoolbox_h264_decoder_create(verbose, allocator); vt_ok {
				return vt_dec, true
			}
		}
	}
	return ffmpeg_h264_decoder_create(hwaccel, verbose, allocator)
}

ffmpeg_h264_decoder_create :: proc(hwaccel := "none", verbose := false, allocator := context.allocator) -> (dec: display.Video_Decoder, ok: bool) {
	if !verbose {
		av_log_set_level(AV_LOG_ERROR)
	}

	codec: ^AVCodec = nil
	chosen := "h264"

	switch hwaccel {
	case "cuvid", "nvdec":
		if c := try_open_codec("h264_cuvid"); c != nil {
			codec, chosen = c, "h264_cuvid"
		}
	case "qsv":
		if c := try_open_codec("h264_qsv"); c != nil {
			codec, chosen = c, "h264_qsv"
		}
	case "v4l2m2m":
		if c := try_open_codec("h264_v4l2m2m"); c != nil {
			codec, chosen = c, "h264_v4l2m2m"
		}
	case "auto":
		if !verbose {
			av_log_set_level(AV_LOG_QUIET)
		}
		candidates := [3]cstring{"h264_cuvid", "h264_qsv", "h264_v4l2m2m"}
		for cand in candidates {
			if c := try_open_codec(cand); c != nil {
				codec, chosen = c, string(cand)
				break
			}
		}
		if !verbose {
			av_log_set_level(AV_LOG_ERROR)
		}
	}

	if codec == nil {
		codec = avcodec_find_decoder_by_name("h264")
		chosen = "h264"
	}
	if codec == nil {
		fmt.eprintln("[video] FFmpeg h264 decoder not found")
		return dec, false
	}

	st := new(FFmpeg_H264, allocator)
	st.codec = codec
	st.codec_name = chosen
	st.streams = make(map[u32]Surface_Decoder, 8, allocator)
	st.pix_yuv420p = av_get_pix_fmt("yuv420p")
	st.pix_yuvj420p = av_get_pix_fmt("yuvj420p")
	st.pix_nv12 = av_get_pix_fmt("nv12")
	st.verbose = verbose
	st.allocator = allocator

	if verbose {
		fmt.printf(
			"[video] initialized FFmpeg decoder '%s' (yuv420p=%d, yuvj420p=%d, nv12=%d)\n",
			chosen,
			st.pix_yuv420p,
			st.pix_yuvj420p,
			st.pix_nv12,
		)
	}
	label: string
	switch chosen {
	case "h264_cuvid":   label = "FFmpeg NVDEC/CUVID (HW)"
	case "h264_qsv":     label = "FFmpeg Intel QSV (HW)"
	case "h264_v4l2m2m": label = "FFmpeg V4L2M2M (HW)"
	case:                label = "FFmpeg h264 (SW)"
	}
	return display.Video_Decoder{ctx = st, vtable = &ffmpeg_vtable, backend_name = label}, true
}

@(private)
get_or_create_stream_decoder :: proc(st: ^FFmpeg_H264, stream_id: u32) -> (^Surface_Decoder, bool) {
	if sd, ok := &st.streams[stream_id]; ok {
		return sd, true
	}

	ctx := avcodec_alloc_context3(st.codec)
	if ctx == nil {
		return nil, false
	}
	// Configure zero-delay decoding: single thread / no frame-reorder buffer so RDP FrameAck never stalls.
	_ = av_opt_set(ctx, "flags", "low_delay", 0)
	_ = av_opt_set(ctx, "threads", "1", 0)

	if ret := avcodec_open2(ctx, st.codec, nil); ret < 0 {
		avcodec_free_context(&ctx)
		return nil, false
	}

	pkt := av_packet_alloc()
	frame := av_frame_alloc()
	sw_frame := av_frame_alloc()
	if pkt == nil || frame == nil || sw_frame == nil {
		if pkt != nil {
			av_packet_free(&pkt)
		}
		if frame != nil {
			av_frame_free(&frame)
		}
		if sw_frame != nil {
			av_frame_free(&sw_frame)
		}
		avcodec_free_context(&ctx)
		return nil, false
	}

	st.streams[stream_id] = Surface_Decoder{ctx = ctx, pkt = pkt, frame = frame, sw_frame = sw_frame}
	return &st.streams[stream_id], true
}

@(private)
ffmpeg_decode_h264 :: proc(raw_ctx: rawptr, stream_id: u32, annexb: []u8) -> (out: display.Decoded_Frame, ok: bool) {
	if raw_ctx == nil || len(annexb) == 0 {
		return out, false
	}
	st := cast(^FFmpeg_H264)raw_ctx
	sd, sd_ok := get_or_create_stream_decoder(st, stream_id)
	if !sd_ok {
		return out, false
	}

	av_packet_unref(sd.pkt)
	if av_new_packet(sd.pkt, c.int(len(annexb))) < 0 {
		return out, false
	}
	copy(sd.pkt.data[:len(annexb)], annexb)

	send_ret := avcodec_send_packet(sd.ctx, sd.pkt)
	av_packet_unref(sd.pkt)
	if send_ret < 0 {
		if st.verbose {
			ebuf: [128]u8
			av_strerror(send_ret, raw_data(ebuf[:]), len(ebuf))
			fmt.eprintf("[video] avcodec_send_packet failed: %s (%d)\n", cstring(raw_data(ebuf[:])), send_ret)
		}
		return out, false
	}

	av_frame_unref(sd.frame)
	recv_ret := avcodec_receive_frame(sd.ctx, sd.frame)
	if recv_ret < 0 {
		return out, false
	}

	out_frame := sd.frame
	fmt_id := out_frame.format
	if fmt_id != st.pix_nv12 && fmt_id != st.pix_yuv420p && fmt_id != st.pix_yuvj420p {
		// Hardware decoders (cuvid/qsv/vaapi) may return GPU-backed frames; transfer to CPU NV12/YUV420P.
		av_frame_unref(sd.sw_frame)
		if av_hwframe_transfer_data(sd.sw_frame, sd.frame, 0) == 0 {
			out_frame = sd.sw_frame
			fmt_id = out_frame.format
		}
	}

	w := int(out_frame.width)
	h := int(out_frame.height)
	if w <= 0 || h <= 0 {
		return out, false
	}

	st.frames_out += 1
	if st.verbose && st.frames_out <= 8 {
		fmt.printf(
			"[video] decoded H.264 frame #%d (surface=%d, %dx%d, fmt=%s, linesize=%d/%d/%d)\n",
			st.frames_out,
			stream_id,
			w,
			h,
			av_get_pix_fmt_name(fmt_id),
			out_frame.linesize[0],
			out_frame.linesize[1],
			out_frame.linesize[2],
		)
	}

	if fmt_id == st.pix_nv12 {
		y_pitch := int(out_frame.linesize[0])
		uv_pitch := int(out_frame.linesize[1])
		if out_frame.data[0] == nil || out_frame.data[1] == nil || y_pitch <= 0 || uv_pitch <= 0 {
			return out, false
		}
		return display.Decoded_Frame {
			format   = .NV12,
			width    = w,
			height   = h,
			y_plane  = out_frame.data[0][:y_pitch * h],
			y_pitch  = y_pitch,
			uv_plane = out_frame.data[1][:uv_pitch * ((h + 1) / 2)],
			uv_pitch = uv_pitch,
		}, true
	}

	if fmt_id == st.pix_yuv420p || fmt_id == st.pix_yuvj420p {
		y_pitch := int(out_frame.linesize[0])
		u_pitch := int(out_frame.linesize[1])
		v_pitch := int(out_frame.linesize[2])
		if out_frame.data[0] == nil || out_frame.data[1] == nil || out_frame.data[2] == nil ||
			y_pitch <= 0 || u_pitch <= 0 || v_pitch <= 0 {
			return out, false
		}
		chroma_h := (h + 1) / 2
		return display.Decoded_Frame {
			format  = .YUV420P,
			width   = w,
			height  = h,
			y_plane = out_frame.data[0][:y_pitch * h],
			y_pitch = y_pitch,
			u_plane = out_frame.data[1][:u_pitch * chroma_h],
			u_pitch = u_pitch,
			v_plane = out_frame.data[2][:v_pitch * chroma_h],
			v_pitch = v_pitch,
		}, true
	}

	if st.verbose {
		fmt.eprintf("[video] unsupported decoded pixel format: %s (%d)\n", av_get_pix_fmt_name(fmt_id), fmt_id)
	}
	return out, false
}

@(private)
ffmpeg_destroy_stream :: proc(raw_ctx: rawptr, stream_id: u32) {
	if raw_ctx == nil {
		return
	}
	st := cast(^FFmpeg_H264)raw_ctx
	if sd, ok := st.streams[stream_id]; ok {
		s := sd
		if s.sw_frame != nil {
			av_frame_free(&s.sw_frame)
		}
		if s.frame != nil {
			av_frame_free(&s.frame)
		}
		if s.pkt != nil {
			av_packet_free(&s.pkt)
		}
		if s.ctx != nil {
			avcodec_free_context(&s.ctx)
		}
		delete_key(&st.streams, stream_id)
	}
}

@(private)
ffmpeg_destroy :: proc(raw_ctx: rawptr) {
	if raw_ctx == nil {
		return
	}
	st := cast(^FFmpeg_H264)raw_ctx
	alloc := st.allocator
	for _, sd in st.streams {
		s := sd
		if s.sw_frame != nil {
			av_frame_free(&s.sw_frame)
		}
		if s.frame != nil {
			av_frame_free(&s.frame)
		}
		if s.pkt != nil {
			av_packet_free(&s.pkt)
		}
		if s.ctx != nil {
			avcodec_free_context(&s.ctx)
		}
	}
	delete(st.streams)
	free(st, alloc)
}
