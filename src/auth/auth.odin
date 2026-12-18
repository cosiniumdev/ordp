package auth

// Pluggable authentication provider abstraction for CredSSP (MS-CSSP).
// Initial backend: NTLMv2 (pure Odin). Future backends (Kerberos, SSPI, GSSAPI)
// implement this same Provider_VTable without touching CredSSP or the RDP connector.

Error :: enum {
	None,
	Invalid_State,
	Invalid_Token,
	Crypto_Failed,
	Server_Rejected,
	PubKey_Mismatch,
	Wire_Error,
}

Credentials :: struct {
	username:    string,
	password:    string,
	domain:      string,
	workstation: string,
}

Step_Result :: struct {
	out_token: []u8, // Caller owns slice (allocated with allocator passed to step)
	complete:  bool,
}

Provider_VTable :: struct {
	// Advance the authentication handshake. On the first call, in_token is empty.
	step:    proc(ctx: rawptr, in_token: []u8, allocator := context.allocator) -> (Step_Result, Error),
	// Seal (encrypt + integrity-sign) a message using the established session context.
	encrypt: proc(ctx: rawptr, plaintext: []u8, allocator := context.allocator) -> ([]u8, Error),
	// Unseal (decrypt + verify) a message from the peer.
	decrypt: proc(ctx: rawptr, ciphertext: []u8, allocator := context.allocator) -> ([]u8, Error),
	// Clean up provider state.
	destroy: proc(ctx: rawptr),
}

Provider :: struct {
	ctx:    rawptr,
	vtable: ^Provider_VTable,
}

provider_step :: proc(p: ^Provider, in_token: []u8, allocator := context.allocator) -> (Step_Result, Error) {
	if p == nil || p.vtable == nil || p.vtable.step == nil {
		return {}, .Invalid_State
	}
	return p.vtable.step(p.ctx, in_token, allocator)
}

provider_encrypt :: proc(p: ^Provider, plaintext: []u8, allocator := context.allocator) -> ([]u8, Error) {
	if p == nil || p.vtable == nil || p.vtable.encrypt == nil {
		return nil, .Invalid_State
	}
	return p.vtable.encrypt(p.ctx, plaintext, allocator)
}

provider_decrypt :: proc(p: ^Provider, ciphertext: []u8, allocator := context.allocator) -> ([]u8, Error) {
	if p == nil || p.vtable == nil || p.vtable.decrypt == nil {
		return nil, .Invalid_State
	}
	return p.vtable.decrypt(p.ctx, ciphertext, allocator)
}

provider_destroy :: proc(p: ^Provider) {
	if p != nil && p.vtable != nil && p.vtable.destroy != nil {
		p.vtable.destroy(p.ctx)
		p.ctx = nil
	}
}
