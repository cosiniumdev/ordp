#+build darwin
package server

import "base:runtime"
import "core:c"
import "core:encoding/endian"
import "core:fmt"
import "core:mem"
import "../egfx"

// Native macOS Apple VideoToolbox hardware H.264 AVC420 encoder for ordpd.
// Encodes dirty BGRX32 framebuffer tiles directly into a persistent NV12 CVPixelBuffer
// using the shared portable #simd BT.601 kernel, then encodes zero-reorder Annex B H.264
// frames on Apple Silicon / Intel hardware media engines.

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
CFArrayRef :: rawptr
@(private)
CFNumberRef :: rawptr
@(private)
CFBooleanRef :: rawptr
@(private)
CFIndex :: c.long
@(private)
OSStatus :: i32

@(private)
CVPixelBufferRef :: rawptr
@(private)
CVReturn :: c.int

@(private)
CMFormatDescriptionRef :: rawptr
@(private)
CMBlockBufferRef :: rawptr
@(private)
CMSampleBufferRef :: rawptr

@(private)
VTCompressionSessionRef :: rawptr
@(private)
VTEncodeInfoFlags :: u32

@(private)
CMTime :: struct {
	value:     i64,
	timescale: i32,
	flags:     u32,
	epoch:     i64,
}

@(private)
kCMTimeInvalid :: CMTime{value = 0, timescale = 0, flags = 0, epoch = 0}
@(private)
kCMTimeFlag_Valid :: u32(1)
@(private)
kCMVideoCodecType_H264 :: u32(0x61766331) // 'avc1'
@(private)
kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange :: u32(0x34323076) // '420v' (BT.601 studio range NV12)
@(private)
kCFNumberSInt32Type :: c.int(3)
@(private)
kCFNumberFloat32Type :: c.int(5)

@(private)
VTCompressionOutputCallback :: #type proc "c" (
	outputCallbackRefCon: rawptr,
	sourceFrameRefCon: rawptr,
	status: OSStatus,
	infoFlags: VTEncodeInfoFlags,
	sampleBuffer: CMSampleBufferRef,
)

@(default_calling_convention = "c")
foreign CoreFoundation {
	kCFBooleanTrue: CFBooleanRef
	kCFBooleanFalse: CFBooleanRef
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
	CFArrayGetCount :: proc(theArray: CFArrayRef) -> CFIndex ---
	CFArrayGetValueAtIndex :: proc(theArray: CFArrayRef, idx: CFIndex) -> rawptr ---
	CFDictionaryGetValue :: proc(theDict: CFDictionaryRef, key: rawptr) -> rawptr ---
	CFRelease :: proc(cf: CFTypeRef) ---
}

@(default_calling_convention = "c")
foreign CoreVideo {
	CVPixelBufferCreate :: proc(
		allocator: CFAllocatorRef,
		width: c.size_t,
		height: c.size_t,
		pixelFormatType: u32,
		pixelBufferAttributes: CFDictionaryRef,
		pixelBufferOut: ^CVPixelBufferRef,
	) -> CVReturn ---
	CVPixelBufferRelease :: proc(pixelBuffer: CVPixelBufferRef) ---
	CVPixelBufferLockBaseAddress :: proc(pixelBuffer: CVPixelBufferRef, lockFlags: u64) -> CVReturn ---
	CVPixelBufferUnlockBaseAddress :: proc(pixelBuffer: CVPixelBufferRef, unlockFlags: u64) -> CVReturn ---
	CVPixelBufferGetBaseAddressOfPlane :: proc(pixelBuffer: CVPixelBufferRef, planeIndex: c.size_t) -> [^]u8 ---
	CVPixelBufferGetBytesPerRowOfPlane :: proc(pixelBuffer: CVPixelBufferRef, planeIndex: c.size_t) -> c.size_t ---
}

@(default_calling_convention = "c")
foreign CoreMedia {
	kCMSampleAttachmentKey_NotSync: CFStringRef

	CMSampleBufferGetFormatDescription :: proc(sbuf: CMSampleBufferRef) -> CMFormatDescriptionRef ---
	CMSampleBufferGetDataBuffer :: proc(sbuf: CMSampleBufferRef) -> CMBlockBufferRef ---
	CMSampleBufferGetSampleAttachmentsArray :: proc(sbuf: CMSampleBufferRef, createIfNecessary: u8) -> CFArrayRef ---
	CMVideoFormatDescriptionGetH264ParameterSetAtIndex :: proc(
		videoDesc: CMFormatDescriptionRef,
		parameterSetIndex: c.size_t,
		parameterSetPointerOut: ^[^]u8,
		parameterSetSizeOut: ^c.size_t,
		parameterSetCountOut: ^c.size_t,
		NALUnitHeaderLengthOut: ^c.int,
	) -> OSStatus ---
	CMBlockBufferGetDataLength :: proc(theBuffer: CMBlockBufferRef) -> c.size_t ---
	CMBlockBufferCopyDataBytes :: proc(
		theSourceBuffer: CMBlockBufferRef,
		offsetToData: c.size_t,
		dataLength: c.size_t,
		destination: rawptr,
	) -> OSStatus ---
}

@(default_calling_convention = "c")
foreign VideoToolbox {
	kVTCompressionPropertyKey_RealTime: CFStringRef
	kVTCompressionPropertyKey_AllowFrameReordering: CFStringRef
	kVTCompressionPropertyKey_ProfileLevel: CFStringRef
	kVTProfileLevel_H264_Main_AutoLevel: CFStringRef
	kVTCompressionPropertyKey_MaxKeyFrameInterval: CFStringRef
	kVTCompressionPropertyKey_Quality: CFStringRef
	kVTEncodeFrameOptionKey_ForceKeyFrame: CFStringRef

	VTCompressionSessionCreate :: proc(
		allocator: CFAllocatorRef,
		width: i32,
		height: i32,
		codecType: u32,
		encoderSpecification: CFDictionaryRef,
		sourceImageBufferAttributes: CFDictionaryRef,
		compressedDataAllocator: CFAllocatorRef,
		outputCallback: VTCompressionOutputCallback,
		outputCallbackRefCon: rawptr,
		compressionSessionOut: ^VTCompressionSessionRef,
	) -> OSStatus ---
	VTSessionSetProperty :: proc(session: CFTypeRef, propertyKey: CFStringRef, propertyValue: CFTypeRef) -> OSStatus ---
	VTCompressionSessionPrepareToEncodeFrames :: proc(session: VTCompressionSessionRef) -> OSStatus ---
	VTCompressionSessionEncodeFrame :: proc(
		session: VTCompressionSessionRef,
		imageBuffer: CVPixelBufferRef,
		presentationTimeStamp: CMTime,
		duration: CMTime,
		frameProperties: CFDictionaryRef,
		sourceFrameRefCon: rawptr,
		infoFlagsOut: ^VTEncodeInfoFlags,
	) -> OSStatus ---
	VTCompressionSessionCompleteFrames :: proc(session: VTCompressionSessionRef, completeUntilPresentationTimeStamp: CMTime) -> OSStatus ---
	VTCompressionSessionInvalidate :: proc(session: VTCompressionSessionRef) ---
}

H264_Encoder :: struct {
	session:      VTCompressionSessionRef,
	pixbuf:       CVPixelBufferRef,
	avcc_scratch: [dynamic]u8,
	width:        int,
	height:       int,
	frame_index:  i64,
	backend_name: string,
	ready:        bool,
}

@(private)
VT_Encode_Req :: struct {
	ctx:          runtime.Context,
	out_annexb:   ^[dynamic]u8,
	avcc_scratch: ^[dynamic]u8,
	ok:           bool,
}

h264_encoder_available :: proc(mode: Encoder_Mode) -> bool {
	return mode != .None
}

@(private)
vt_enc_output_cb :: proc "c" (
	outputCallbackRefCon: rawptr,
	sourceFrameRefCon: rawptr,
	status: OSStatus,
	infoFlags: VTEncodeInfoFlags,
	sampleBuffer: CMSampleBufferRef,
) {
	_ = outputCallbackRefCon
	_ = infoFlags
	req := cast(^VT_Encode_Req)sourceFrameRefCon
	if req == nil || status != 0 || sampleBuffer == nil {
		return
	}
	context = req.ctx

	// Detect whether this encoded access unit is a sync/keyframe.
	is_keyframe := true
	if attachments := CMSampleBufferGetSampleAttachmentsArray(sampleBuffer, 0); attachments != nil && CFArrayGetCount(attachments) > 0 {
		dict := cast(CFDictionaryRef)CFArrayGetValueAtIndex(attachments, 0)
		if dict != nil {
			not_sync := CFDictionaryGetValue(dict, kCMSampleAttachmentKey_NotSync)
			if not_sync == kCFBooleanTrue {
				is_keyframe = false
			}
		}
	}

	clear(req.out_annexb)
	start_code := [4]u8{0x00, 0x00, 0x00, 0x01}

	// Prepend Annex B SPS + PPS parameter sets before every IDR keyframe.
	if is_keyframe {
		if fdesc := CMSampleBufferGetFormatDescription(sampleBuffer); fdesc != nil {
			param_count: c.size_t = 0
			_ = CMVideoFormatDescriptionGetH264ParameterSetAtIndex(fdesc, 0, nil, nil, &param_count, nil)
			for idx in 0 ..< param_count {
				p_ptr: [^]u8 = nil
				p_len: c.size_t = 0
				if CMVideoFormatDescriptionGetH264ParameterSetAtIndex(fdesc, idx, &p_ptr, &p_len, nil, nil) == 0 && p_ptr != nil && p_len > 0 {
					append(req.out_annexb, ..start_code[:])
					append(req.out_annexb, ..p_ptr[:int(p_len)])
				}
			}
		}
	}

	bb := CMSampleBufferGetDataBuffer(sampleBuffer)
	if bb == nil {
		return
	}
	total_len := int(CMBlockBufferGetDataLength(bb))
	if total_len <= 4 {
		return
	}
	resize(req.avcc_scratch, total_len)
	if CMBlockBufferCopyDataBytes(bb, 0, c.size_t(total_len), raw_data(req.avcc_scratch^)) != 0 {
		return
	}

	// Convert 4-byte length-prefixed AVCC NAL units to Annex B start-code NAL units.
	avcc := req.avcc_scratch^
	pos := 0
	for pos + 4 <= total_len {
		nal_len_u32, _ := endian.get_u32(avcc[pos:pos + 4], .Big)
		pos += 4
		nal_len := int(nal_len_u32)
		if nal_len <= 0 || pos + nal_len > total_len {
			break
		}
		append(req.out_annexb, ..start_code[:])
		append(req.out_annexb, ..avcc[pos:pos + nal_len])
		pos += nal_len
	}

	req.ok = len(req.out_annexb^) > 0
}

h264_encoder_init :: proc(
	enc: ^H264_Encoder,
	w, h: int,
	mode: Encoder_Mode,
	crf: int,
	verbose: bool,
	vaapi_device := "",
) -> bool {
	_ = vaapi_device
	h264_encoder_destroy(enc)
	if mode == .None || w < 16 || h < 16 {
		return false
	}

	ew := (w + 1) & ~int(1)
	eh := (h + 1) & ~int(1)

	pb: CVPixelBufferRef = nil
	if CVPixelBufferCreate(nil, c.size_t(ew), c.size_t(eh), kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange, nil, &pb) != 0 || pb == nil {
		return false
	}

	// Initialize persistent NV12 staging buffer to studio-black (Y=16, UV=128).
	if CVPixelBufferLockBaseAddress(pb, 0) == 0 {
		y_plane := CVPixelBufferGetBaseAddressOfPlane(pb, 0)
		uv_plane := CVPixelBufferGetBaseAddressOfPlane(pb, 1)
		y_stride := int(CVPixelBufferGetBytesPerRowOfPlane(pb, 0))
		uv_stride := int(CVPixelBufferGetBytesPerRowOfPlane(pb, 1))
		if y_plane != nil {
			for row in 0 ..< eh {
				mem.set(y_plane[row * y_stride:], 16, ew)
			}
		}
		if uv_plane != nil {
			for row in 0 ..< eh / 2 {
				mem.set(uv_plane[row * uv_stride:], 128, ew)
			}
		}
		_ = CVPixelBufferUnlockBaseAddress(pb, 0)
	}

	sess: VTCompressionSessionRef = nil
	st := VTCompressionSessionCreate(
		nil,
		i32(ew),
		i32(eh),
		kCMVideoCodecType_H264,
		nil,
		nil,
		nil,
		vt_enc_output_cb,
		nil,
		&sess,
	)
	if st != 0 || sess == nil {
		CVPixelBufferRelease(pb)
		return false
	}

	_ = VTSessionSetProperty(sess, kVTCompressionPropertyKey_RealTime, kCFBooleanTrue)
	_ = VTSessionSetProperty(sess, kVTCompressionPropertyKey_AllowFrameReordering, kCFBooleanFalse)
	_ = VTSessionSetProperty(sess, kVTCompressionPropertyKey_ProfileLevel, kVTProfileLevel_H264_Main_AutoLevel)

	kf_interval := i32(120)
	if cf_kf := CFNumberCreate(nil, kCFNumberSInt32Type, &kf_interval); cf_kf != nil {
		_ = VTSessionSetProperty(sess, kVTCompressionPropertyKey_MaxKeyFrameInterval, cf_kf)
		CFRelease(cf_kf)
	}

	// Map CRF 16..40 onto VideoToolbox normalized quality 0.90..0.30.
	q_val := clamp(1.0 - f32(crf - 12) / 40.0, 0.30, 0.92)
	if cf_q := CFNumberCreate(nil, kCFNumberFloat32Type, &q_val); cf_q != nil {
		_ = VTSessionSetProperty(sess, kVTCompressionPropertyKey_Quality, cf_q)
		CFRelease(cf_q)
	}

	_ = VTCompressionSessionPrepareToEncodeFrames(sess)

	enc.session = sess
	enc.pixbuf = pb
	enc.width = ew
	enc.height = eh
	enc.frame_index = 0
	enc.backend_name = "h264_videotoolbox"
	enc.ready = true

	if verbose {
		fmt.printf("[h264-enc] initialized 'h264_videotoolbox' (%dx%d, crf=%d, q=%.2f)\n", ew, eh, crf, q_val)
	}
	return true
}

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
	if CVPixelBufferLockBaseAddress(enc.pixbuf, 0) != 0 {
		return false
	}
	y_plane := CVPixelBufferGetBaseAddressOfPlane(enc.pixbuf, 0)
	uv_plane := CVPixelBufferGetBaseAddressOfPlane(enc.pixbuf, 1)
	y_stride := int(CVPixelBufferGetBytesPerRowOfPlane(enc.pixbuf, 0))
	uv_stride := int(CVPixelBufferGetBytesPerRowOfPlane(enc.pixbuf, 1))
	if y_plane != nil && uv_plane != nil {
		for r in dirty {
			bgrx_rect_to_nv12_planes(bgrx, src_w, src_h, y_plane, uv_plane, y_stride, uv_stride, enc.width, enc.height, r)
		}
	}
	_ = CVPixelBufferUnlockBaseAddress(enc.pixbuf, 0)

	frame_props: CFDictionaryRef = nil
	if enc.frame_index == 0 {
		k := rawptr(kVTEncodeFrameOptionKey_ForceKeyFrame)
		v := rawptr(kCFBooleanTrue)
		frame_props = CFDictionaryCreate(nil, &k, &v, 1, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks)
	}
	defer if frame_props != nil {
		CFRelease(frame_props)
	}

	req := VT_Encode_Req {
		ctx          = context,
		out_annexb   = out_annexb,
		avcc_scratch = &enc.avcc_scratch,
	}

	pts := CMTime{value = enc.frame_index, timescale = 60, flags = kCMTimeFlag_Valid, epoch = 0}
	dur := CMTime{value = 1, timescale = 60, flags = kCMTimeFlag_Valid, epoch = 0}
	enc.frame_index += 1

	st := VTCompressionSessionEncodeFrame(enc.session, enc.pixbuf, pts, dur, frame_props, &req, nil)
	if st != 0 {
		return false
	}
	_ = VTCompressionSessionCompleteFrames(enc.session, kCMTimeInvalid)
	return req.ok
}

h264_encoder_destroy :: proc(enc: ^H264_Encoder) {
	if enc == nil {
		return
	}
	if enc.session != nil {
		VTCompressionSessionInvalidate(enc.session)
		CFRelease(enc.session)
		enc.session = nil
	}
	if enc.pixbuf != nil {
		CVPixelBufferRelease(enc.pixbuf)
		enc.pixbuf = nil
	}
	delete(enc.avcc_scratch)
	enc^ = {}
}
