package bwclient

const (
	AesCbc256_B64                     = 0
	EncTypeStart                      = AesCbc256_B64
	AesCbc128_HmacSha256_B64          = 1
	AesCbc256_HmacSha256_B64          = 2
	Rsa2048_OaepSha256_B64            = 3
	Rsa2048_OaepSha1_B64              = 4
	Rsa2048_OaepSha256_HmacSha256_B64 = 5
	Rsa2048_OaepSha1_HmacSha256_B64   = 6
	EncTypeEnd                        = Rsa2048_OaepSha1_HmacSha256_B64
)
const (
	EntryLogin      = 1
	EntrySecureNote = 2
	EntryCard       = 3
	EntryIdentity   = 4
)
const (
	EntryFieldText    = 0
	EntryFieldHidden  = 1
	EntryFieldBoolean = 2
)
const (
	U2f           = 4
	Yubikey       = 3
	Duo           = 2
	Authenticator = 0
	Email         = 1
	Remember      = 5
)
