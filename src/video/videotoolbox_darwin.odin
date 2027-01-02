#+build darwin
package video

import "core:c"
import "core:fmt"
import "core:mem"
import "core:slice"
import "../display"

// Native macOS Apple VideoToolbox hardware H.264 decoder backend.
// Decodes MS-RDPEGFX AVC420 and AVC444/AVC444v2 streams directly on Apple Silicon / Intel GPU
// into full-range NV12 CVPixelBuffers (zero GPU->CPU copy on unified memory).

foreign import CoreFoundation "system:CoreFoundation.framework"
foreign import CoreVideo "system:CoreVideo.framework"
foreign import CoreMedia "system:CoreMedia.framework"
foreign import VideoToolbox "system:VideoToolbox.framework"

@(private)
CFAllocatorRef :: rawptr
@(private)
CFTypeRef :: rawptr
@(private)
CFStringRef :: rawptr
@(private)
CFDictionaryRef :: rawptr
@(private)
CFNumberRef :: rawptr
@(private)
CFIndex :: c.long
@(private)
OSStatus :: i32

@(private)
CVPixelBufferRef :: rawptr
@(private)
CVImageBufferRef :: rawptr
@(private)
CVReturn :: c.int

@(private)
CMFormatDescriptionRef :: rawptr
@(private)
CMBlockBufferRef :: rawptr
@(private)
CMSampleBufferRef :: rawptr

@(private)
VTDecompressionSessionRef :: rawptr
@(private)
VTDecodeFrameFlags :: u32
@(private)
VTDecodeInfoFlags :: u32

@(private)
CMTime :: struct {
	value:     i64,
	timescale: i32,
	flags:     u32,
	epoch:     i64,
}

@(private)
CMSampleTimingInfo :: struct {
	duration:              CMTime,
	presentationTimeStamp: CMTime,
	decodeTimeStamp:       CMTime,
}

@(private)
VTDecompressionOutputCallback :: #type proc "c" (
	decompressionOutputRefCon: rawptr,
	sourceFrameRefCon: rawptr,
	status: OSStatus,
	infoFlags: VTDecodeInfoFlags,
	imageBuffer: CVImageBufferRef,
	presentationTimeStamp: CMTime,
	presentationDuration: CMTime,
)

@(private)
VTDecompressionOutputCallbackRecord :: struct {
	decompressionOutputCallback: VTDecompressionOutputCallback,
	decompressionOutputRefCon:   rawptr,
}

@(private)
kCFNumberSInt32Type :: c.int(3)
@(private)
kCVPixelFormatType_420YpCbCr8BiPlanarFullRange :: u32(0x34323066) // '420f' (NV12 full range)
@(private)
kCVPixelBufferLock_ReadOnly :: u64(1)

@(default_calling_convention = "c")
foreign CoreFoundation {
	kCFAllocatorNull: CFAllocatorRef
	kCFTypeDictionaryKeyCallBacks: u8
	kCFTypeDictionaryValueCallBacks: u8

	CFDictionaryCreate :: proc(
		allocator: CFAllocatorRef,
		keys: ^rawptr,
		values: ^rawptr,
		numValues: CFIndex,
		keyCallBacks: rawptr,
		valueCallBacks: rawptr,
	) -> CFDictionaryRef ---
	CFNumberCreate :: proc(allocator: CFAllocatorRef, theType: c.int, valuePtr: rawptr) -> CFNumberRef ---
	CFRelease :: proc(cf: CFTypeRef) ---
}

@(default_calling_convention = "c")
foreign CoreVideo {
	kCVPixelBufferPixelFormatTypeKey: CFStringRef
	kCVPixelBufferIOSurfacePropertiesKey: CFStringRef

	CVPixelBufferRetain :: proc(pixelBuffer: CVPixelBufferRef) -> CVPixelBufferRef ---
	CVPixelBufferRelease :: proc(pixelBuffer: CVPixelBufferRef) ---
	CVPixelBufferLockBaseAddress :: proc(pixelBuffer: CVPixelBufferRef, lockFlags: u64) -> CVReturn ---
	CVPixelBufferUnlockBaseAddress :: proc(pixelBuffer: CVPixelBufferRef, unlockFlags: u64) -> CVReturn ---
	CVPixelBufferGetWidth :: proc(pixelBuffer: CVPixelBufferRef) -> c.size_t ---
	CVPixelBufferGetHeight :: proc(pixelBuffer: CVPixelBufferRef) -> c.size_t ---
	CVPixelBufferGetPlaneCount :: proc(pixelBuffer: CVPixelBufferRef) -> c.size_t ---
	CVPixelBufferGetBaseAddressOfPlane :: proc(pixelBuffer: CVPixelBufferRef, planeIndex: c.size_t) -> [^]u8 ---
	CVPixelBufferGetBytesPerRowOfPlane :: proc(pixelBuffer: CVPixelBufferRef, planeIndex: c.size_t) -> c.size_t ---
}

@(default_calling_convention = "c")
foreign CoreMedia {
	CMVideoFormatDescriptionCreateFromH264ParameterSets :: proc(
		allocator: CFAllocatorRef,
		parameterSetCount: c.size_t,
		parameterSetPointers: ^[^]u8,
		parameterSetSizes: ^c.size_t,
		NALUnitHeaderLength: c.int,
		formatDescriptionOut: ^CMFormatDescriptionRef,
	) -> OSStatus ---

	CMBlockBufferCreateWithMemoryBlock :: proc(
		structureAllocator: CFAllocatorRef,
		memoryBlock: rawptr,
		blockLength: c.size_t,
		blockAllocator: CFAllocatorRef,
		customBlockSource: rawptr,
		offsetToData: c.size_t,
		dataLength: c.size_t,
		flags: u32,
		blockBufferOut: ^CMBlockBufferRef,
	) -> OSStatus ---

	CMSampleBufferCreateReady :: proc(
		allocator: CFAllocatorRef,
		dataBuffer: CMBlockBufferRef,
		formatDescription: CMFormatDescriptionRef,
		numSamples: CFIndex,
		numSampleTimingEntries: CFIndex,
		sampleTimingArray: ^CMSampleTimingInfo,
		numSampleSizeEntries: CFIndex,
		sampleSizeArray: ^c.size_t,
		sampleBufferOut: ^CMSampleBufferRef,
	) -> OSStatus ---
}

@(default_calling_convention = "c")
foreign VideoToolbox {
	VTDecompressionSessionCreate :: proc(
		allocator: CFAllocatorRef,
		videoFormatDescription: CMFormatDescriptionRef,
		videoDecoderSpecification: CFDictionaryRef,
		destinationImageBufferAttributes: CFDictionaryRef,
		outputCallback: ^VTDecompressionOutputCallbackRecord,
		decompressionSessionOut: ^VTDecompressionSessionRef,
	) -> OSStatus ---

	VTDecompressionSessionDecodeFrame :: proc(
		session: VTDecompressionSessionRef,
		sampleBuffer: CMSampleBufferRef,
		decodeFlags: VTDecodeFrameFlags,
		sourceFrameRefCon: rawptr,
		infoFlagsOut: ^VTDecodeInfoFlags,
	) -> OSStatus ---

	VTDecompressionSessionInvalidate :: proc(session: VTDecompressionSessionRef) ---
	VTDecompressionSessionWaitForAsynchronousFrames :: proc(session: VTDecompressionSessionRef) -> OSStatus ---
}

@(private)
VT_Stream :: struct {
	session:      VTDecompressionSessionRef,
	fmt_desc:     CMFormatDescriptionRef,
	last_sps:     [dynamic]u8,
	last_pps:     [dynamic]u8,
	avcc_scratch: [dynamic]u8,
	cur_pixbuf:   CVPixelBufferRef,
	has_frame:    bool,
	got_idr:      bool,
	last_status:  OSStatus,
}

@(private)
VT_H264 :: struct {
	streams:    map[u32]^VT_Stream,
	verbose:    bool,
	frames_out: int,
	allocator:  mem.Allocator,
}

@(rodata)
vt_vtable := display.Video_Decoder_VTable {
	decode_h264           = vt_decode_h264,
	release_frame         = vt_release_frame,
	retain_native_pixbuf  = vt_retain_pixbuf_raw,
	release_native_pixbuf = vt_release_pixbuf_raw,
	destroy_stream        = vt_destroy_stream,
	destroy               = vt_destroy,
}

@(private)
vt_release_pixbuf :: proc "c" (sd: ^VT_Stream) {
	if sd.cur_pixbuf != nil {
		_ = CVPixelBufferUnlockBaseAddress(sd.cur_pixbuf, kCVPixelBufferLock_ReadOnly)
		CVPixelBufferRelease(sd.cur_pixbuf)
		sd.cur_pixbuf = nil
	}
	sd.has_frame = false
}

@(private)
vt_output_callback :: proc "c" (
	decompressionOutputRefCon: rawptr,
	sourceFrameRefCon: rawptr,
	status: OSStatus,
	infoFlags: VTDecodeInfoFlags,
	imageBuffer: CVImageBufferRef,
	presentationTimeStamp: CMTime,
	presentationDuration: CMTime,
) {
	sd := cast(^VT_Stream)sourceFrameRefCon
	if sd == nil {
		return
	}
	sd.last_status = status
	if status != 0 || imageBuffer == nil {
		return
	}
	vt_release_pixbuf(sd)
	pb := CVPixelBufferRetain(imageBuffer)
	if pb != nil && CVPixelBufferLockBaseAddress(pb, kCVPixelBufferLock_ReadOnly) == 0 {
		sd.cur_pixbuf = pb
		sd.has_frame = true
	} else if pb != nil {
		CVPixelBufferRelease(pb)
	}
}

@(private)
vt_stream_reset_session :: proc(sd: ^VT_Stream) {
	vt_release_pixbuf(sd)
	sd.got_idr = false
	if sd.session != nil {
		VTDecompressionSessionInvalidate(sd.session)
		CFRelease(sd.session)
		sd.session = nil
	}
	if sd.fmt_desc != nil {
		CFRelease(sd.fmt_desc)
		sd.fmt_desc = nil
	}
}

@(private)
vt_stream_ensure_session :: proc(st: ^VT_H264, sd: ^VT_Stream, sps, pps: []u8) -> bool {
	sps_changed := len(sps) > 0 && !slice.equal(sps, sd.last_sps[:])
	pps_changed := len(pps) > 0 && !slice.equal(pps, sd.last_pps[:])

	if len(sps) > 0 {
		clear(&sd.last_sps)
		append(&sd.last_sps, ..sps)
	}
	if len(pps) > 0 {
		clear(&sd.last_pps)
		append(&sd.last_pps, ..pps)
	}

	if sd.session != nil && !sps_changed && !pps_changed {
		return true
	}
	if len(sd.last_sps) == 0 || len(sd.last_pps) == 0 {
		return false
	}

	vt_stream_reset_session(sd)

	param_ptrs := [2][^]u8{raw_data(sd.last_sps), raw_data(sd.last_pps)}
	param_sizes := [2]c.size_t{c.size_t(len(sd.last_sps)), c.size_t(len(sd.last_pps))}
	if status := CMVideoFormatDescriptionCreateFromH264ParameterSets(
		nil,
		2,
		raw_data(param_ptrs[:]),
		raw_data(param_sizes[:]),
		4,
		&sd.fmt_desc,
	); status != 0 || sd.fmt_desc == nil {
		if st.verbose {
			fmt.eprintf("[video] VideoToolbox CMVideoFormatDescriptionCreate failed: %d\n", status)
		}
		return false
	}

	// Destination CVPixelBuffer attributes: full-range NV12 ('420f') + IOSurface backing.
	pix_fmt := i32(kCVPixelFormatType_420YpCbCr8BiPlanarFullRange)
	fmt_num := CFNumberCreate(nil, kCFNumberSInt32Type, &pix_fmt)
	defer if fmt_num != nil { CFRelease(fmt_num) }

	empty_iosurf := CFDictionaryCreate(nil, nil, nil, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks)
	defer if empty_iosurf != nil { CFRelease(empty_iosurf) }

	keys := [2]rawptr{rawptr(kCVPixelBufferPixelFormatTypeKey), rawptr(kCVPixelBufferIOSurfacePropertiesKey)}
	vals := [2]rawptr{rawptr(fmt_num), rawptr(empty_iosurf)}
	dest_attrs := CFDictionaryCreate(nil, raw_data(keys[:]), raw_data(vals[:]), 2, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks)
	defer if dest_attrs != nil { CFRelease(dest_attrs) }

	cb := VTDecompressionOutputCallbackRecord {
		decompressionOutputCallback = vt_output_callback,
		decompressionOutputRefCon   = nil,
	}

	if status := VTDecompressionSessionCreate(nil, sd.fmt_desc, nil, dest_attrs, &cb, &sd.session); status != 0 || sd.session == nil {
		if st.verbose {
			fmt.eprintf("[video] VTDecompressionSessionCreate failed: %d\n", status)
		}
		vt_stream_reset_session(sd)
		return false
	}

	if st.verbose {
		fmt.printf("[video] VideoToolbox H.264 session ready (sps=%dB, pps=%dB)\n", len(sd.last_sps), len(sd.last_pps))
	}
	return true
}

videotoolbox_h264_decoder_create :: proc(verbose := false, allocator := context.allocator) -> (dec: display.Video_Decoder, ok: bool) {
	st := new(VT_H264, allocator)
	st.streams = make(map[u32]^VT_Stream, 8, allocator)
	st.verbose = verbose
	st.allocator = allocator
	if verbose {
		fmt.println("[video] initialized native macOS VideoToolbox hardware H.264 decoder")
	}
	return display.Video_Decoder{ctx = st, vtable = &vt_vtable, backend_name = "Apple VideoToolbox (HW)"}, true
}

@(private)
vt_decode_h264 :: proc(raw_ctx: rawptr, stream_id: u32, annexb: []u8) -> (out: display.Decoded_Frame, ok: bool) {
	if raw_ctx == nil || len(annexb) == 0 {
		return out, false
	}
	st := cast(^VT_H264)raw_ctx
	sd, found := st.streams[stream_id]
	if !found {
		sd = new(VT_Stream, st.allocator)
		sd.last_sps = make([dynamic]u8, 0, 64, st.allocator)
		sd.last_pps = make([dynamic]u8, 0, 64, st.allocator)
		sd.avcc_scratch = make([dynamic]u8, 0, max(len(annexb), 4096), st.allocator)
		st.streams[stream_id] = sd
	}

	pkt := parse_annexb_to_avcc(annexb, &sd.avcc_scratch)
	sps := pkt.sps
	pps := pkt.pps
	// If an AVC444 auxiliary stream omits SPS/PPS on its first frame, inherit from its companion main stream.
	if (stream_id & 1) == 1 && len(sd.last_sps) == 0 && len(sps) == 0 {
		if main_sd, has_main := st.streams[stream_id & ~u32(1)]; has_main && len(main_sd.last_sps) > 0 && len(main_sd.last_pps) > 0 {
			sps = main_sd.last_sps[:]
			pps = main_sd.last_pps[:]
		}
	}
	if !vt_stream_ensure_session(st, sd, sps, pps) {
		return out, false
	}
	if !pkt.has_slices || len(pkt.avcc) == 0 {
		return out, false
	}
	// A fresh VTDecompressionSession must start on an IDR frame; feeding P-frames before
	// the first IDR triggers kVTVideoDecoderBadDataErr (-12909).
	if !sd.got_idr {
		if !pkt.is_idr {
			return out, false
		}
		sd.got_idr = true
	}

	block_buf: CMBlockBufferRef
	if status := CMBlockBufferCreateWithMemoryBlock(
		nil,
		raw_data(pkt.avcc),
		c.size_t(len(pkt.avcc)),
		kCFAllocatorNull,
		nil,
		0,
		c.size_t(len(pkt.avcc)),
		0,
		&block_buf,
	); status != 0 || block_buf == nil {
		return out, false
	}
	defer CFRelease(block_buf)

	sample_size := c.size_t(len(pkt.avcc))
	sample_buf: CMSampleBufferRef
	if status := CMSampleBufferCreateReady(
		nil,
		block_buf,
		sd.fmt_desc,
		1,
		0,
		nil,
		1,
		&sample_size,
		&sample_buf,
	); status != 0 || sample_buf == nil {
		return out, false
	}
	defer CFRelease(sample_buf)

	sd.has_frame = false
	sd.last_status = 0
	info_flags: VTDecodeInfoFlags
	// Synchronous decode (decodeFlags = 0) invokes vt_output_callback before returning;
	// only issue WaitForAsynchronousFrames if a delayed frame didn't emit inline, avoiding
	// a redundant second synchronous XPC round-trip to VTDecoderXPCService on every frame.
	dec_status := VTDecompressionSessionDecodeFrame(sd.session, sample_buf, 0, rawptr(sd), &info_flags)
	if dec_status == 0 && !sd.has_frame {
		_ = VTDecompressionSessionWaitForAsynchronousFrames(sd.session)
	}
	if dec_status != 0 || !sd.has_frame || sd.cur_pixbuf == nil {
		if st.verbose {
			fmt.eprintf("[video] VideoToolbox decode failed (status=%d, cb_status=%d)\n", dec_status, sd.last_status)
		}
		return out, false
	}

	pb := sd.cur_pixbuf
	w := int(CVPixelBufferGetWidth(pb))
	h := int(CVPixelBufferGetHeight(pb))
	planes := int(CVPixelBufferGetPlaneCount(pb))
	if w <= 0 || h <= 0 || planes < 2 {
		return out, false
	}
	y_ptr := CVPixelBufferGetBaseAddressOfPlane(pb, 0)
	y_pitch := int(CVPixelBufferGetBytesPerRowOfPlane(pb, 0))
	uv_ptr := CVPixelBufferGetBaseAddressOfPlane(pb, 1)
	uv_pitch := int(CVPixelBufferGetBytesPerRowOfPlane(pb, 1))
	if y_ptr == nil || uv_ptr == nil || y_pitch <= 0 || uv_pitch <= 0 {
		return out, false
	}

	st.frames_out += 1
	if st.verbose && st.frames_out <= 8 {
		fmt.printf("[video] VideoToolbox decoded H.264 frame #%d (surface=%d, %dx%d, NV12 pitch=%d/%d)\n",
			st.frames_out, stream_id, w, h, y_pitch, uv_pitch)
	}

	return display.Decoded_Frame {
		format        = .NV12,
		width         = w,
		height        = h,
		native_pixbuf = rawptr(pb),
		y_plane       = y_ptr[:y_pitch * h],
		y_pitch       = y_pitch,
		uv_plane      = uv_ptr[:uv_pitch * ((h + 1) / 2)],
		uv_pitch      = uv_pitch,
	}, true
}

@(private)
vt_retain_pixbuf_raw :: proc(pb: rawptr) -> rawptr {
	if pb == nil {
		return nil
	}
	return rawptr(CVPixelBufferRetain(CVPixelBufferRef(pb)))
}

@(private)
vt_release_pixbuf_raw :: proc(pb: rawptr) {
	if pb != nil {
		CVPixelBufferRelease(CVPixelBufferRef(pb))
	}
}

@(private)
vt_release_frame :: proc(raw_ctx: rawptr, stream_id: u32) {
	if raw_ctx == nil {
		return
	}
	st := cast(^VT_H264)raw_ctx
	if sd, ok := st.streams[stream_id]; ok {
		vt_release_pixbuf(sd)
	}
}

@(private)
vt_destroy_stream :: proc(raw_ctx: rawptr, stream_id: u32) {
	if raw_ctx == nil {
		return
	}
	st := cast(^VT_H264)raw_ctx
	if sd, ok := st.streams[stream_id]; ok {
		vt_stream_reset_session(sd)
		delete(sd.last_sps)
		delete(sd.last_pps)
		delete(sd.avcc_scratch)
		free(sd, st.allocator)
		delete_key(&st.streams, stream_id)
	}
}

@(private)
vt_destroy :: proc(raw_ctx: rawptr) {
	if raw_ctx == nil {
		return
	}
	st := cast(^VT_H264)raw_ctx
	alloc := st.allocator
	for _, sd in st.streams {
		vt_stream_reset_session(sd)
		delete(sd.last_sps)
		delete(sd.last_pps)
		delete(sd.avcc_scratch)
		free(sd, alloc)
	}
	delete(st.streams)
	free(st, alloc)
}
