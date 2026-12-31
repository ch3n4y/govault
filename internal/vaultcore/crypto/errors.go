package crypto

import "errors"

var (
	ErrInvalidKDF               = errors.New("crypto: invalid KDF configuration")
	ErrInvalidKeyLength         = errors.New("crypto: invalid symmetric key")
	ErrInvalidEncString         = errors.New("crypto: invalid EncString format")
	ErrUnsupportedEncType       = errors.New("crypto: unsupported EncString type")
	ErrInvalidMAC               = errors.New("crypto: MAC verification failed")
	ErrInvalidIV                = errors.New("crypto: IV must be 16 bytes")
	ErrInvalidPadding           = errors.New("crypto: invalid PKCS#7 padding")
	ErrInvalidCOSEMessage       = errors.New("crypto: invalid COSE message")
	ErrWrongKeyType             = errors.New("crypto: key type does not match the encrypted data")
	ErrWrongKeyID               = errors.New("crypto: encrypted data is for a different key ID")
	ErrKeyOperationNotSupported = errors.New("crypto: key does not allow this operation")
	ErrInvalidSignature         = errors.New("crypto: signature verification failed")
)
