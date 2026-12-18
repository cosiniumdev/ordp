#+build !darwin
package video

import "../display"

videotoolbox_h264_decoder_create :: proc(verbose := false, allocator := context.allocator) -> (dec: display.Video_Decoder, ok: bool) {
	return dec, false
}
