package grabberkit

// Crypto toolbox for kit-config decryption. Everything stdlib-only:
// PBKDF2 and ChaCha20 are hand-rolled (the project's go.mod carries no
// third-party dependencies by design).

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rc4"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"math/big"
)

// ------------------------------------------------------------------ RC4 ---

// RC4Crypt decrypts/encrypts with RC4 (key stream is symmetric).
func RC4Crypt(key, data []byte) []byte {
	if len(key) == 0 {
		return nil
	}
	c, err := rc4.NewCipher(key)
	if err != nil {
		return nil
	}
	out := make([]byte, len(data))
	c.XORKeyStream(out, data)
	return out
}

// ------------------------------------------------------------------ XOR ---

// XORKey applies a repeating single-byte or multi-byte key.
func XORKey(data []byte, key []byte) []byte {
	if len(key) == 0 {
		return nil
	}
	out := make([]byte, len(data))
	for i, b := range data {
		out[i] = b ^ key[i%len(key)]
	}
	return out
}

// XORByte applies a single-byte key.
func XORByte(data []byte, k byte) []byte {
	out := make([]byte, len(data))
	for i, b := range data {
		out[i] = b ^ k
	}
	return out
}

// BruteXORByte returns the single-byte XOR key whose result looks most
// like printable ASCII (config strings are usually ASCII).
func BruteXORByte(data []byte) (byte, bool) {
	best, bestScore := byte(0), -1
	for k := 0; k < 256; k++ {
		score := 0
		for _, b := range data {
			if b >= 0x20 && b < 0x7f {
				score++
			}
		}
		if score > bestScore {
			bestScore = score
			best = byte(k)
		}
	}
	if bestScore == len(data) && len(data) > 0 {
		return best, true
	}
	return best, bestScore*10 >= len(data)*8
}

// ------------------------------------------------------------- PBKDF2 --
// PBKDF2SHA1 derives key material via PBKDF2-HMAC-SHA1.
func PBKDF2SHA1(password, salt []byte, iter, dkLen int) []byte {
	return pbkdf2Generic(sha1.New, password, salt, iter, dkLen)
}

// PBKDF2SHA256 derives key material via PBKDF2-HMAC-SHA256.
func PBKDF2SHA256(password, salt []byte, iter, dkLen int) []byte {
	return pbkdf2Generic(sha256.New, password, salt, iter, dkLen)
}

// PBKDF2SHA512 derives key material via PBKDF2-HMAC-SHA512.
func PBKDF2SHA512(password, salt []byte, iter, dkLen int) []byte {
	return pbkdf2Generic(sha512.New, password, salt, iter, dkLen)
}

func pbkdf2Generic(newHash func() hash.Hash, password, salt []byte, iter, dkLen int) []byte {
	prf := hmac.New(newHash, password)
	hLen := prf.Size()
	nBlocks := (dkLen + hLen - 1) / hLen
	var out []byte
	for block := 1; block <= nBlocks; block++ {
		prf.Reset()
		prf.Write(salt)
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(block))
		prf.Write(b[:])
		u := prf.Sum(nil)
		t := make([]byte, len(u))
		copy(t, u)
		for i := 1; i < iter; i++ {
			prf.Reset()
			prf.Write(u)
			u = prf.Sum(nil)
			for j := range t {
				t[j] ^= u[j]
			}
		}
		out = append(out, t...)
	}
	return out[:dkLen]
}

// ------------------------------------------------------------- AES/DES ----

// AESCBCDecrypt decrypts AES-CBC with PKCS7 stripping.
func AESCBCDecrypt(key, iv, ct []byte) ([]byte, bool) {
	if len(ct) == 0 || len(ct)%aes.BlockSize != 0 {
		return nil, false
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, false
	}
	plain := make([]byte, len(ct))
	cipher.NewCBCDecrypter(blk, iv).CryptBlocks(plain, ct)
	if n := len(plain); n > 0 {
		pad := int(plain[n-1])
		if pad > 0 && pad <= 16 && pad <= n {
			plain = plain[:n-pad]
		}
	}
	return plain, true
}

// AESECBDecrypt decrypts AES-ECB.
func AESECBDecrypt(key, ct []byte) ([]byte, bool) {
	if len(ct) == 0 || len(ct)%aes.BlockSize != 0 {
		return nil, false
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, false
	}
	plain := make([]byte, len(ct))
	for off := 0; off < len(ct); off += aes.BlockSize {
		blk.Decrypt(plain[off:off+aes.BlockSize], ct[off:off+aes.BlockSize])
	}
	return plain, true
}

// AESGCMDecrypt decrypts AES-GCM with a 12-byte nonce and appended tag.
func AESGCMDecrypt(key, nonce, ct []byte) ([]byte, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	g, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	return g.Open(nil, nonce, ct, nil)
}

// TripleDES CBC decrypt (PKCS7 stripped). key = 24 bytes.
func TripleDESCBCDecrypt(key, iv, ct []byte) ([]byte, bool) {
	if len(key) < 24 {
		return nil, false
	}
	k := key[:24]
	d, err := des.NewTripleDESCipher(k)
	if err != nil {
		return nil, false
	}
	if len(ct)%des.BlockSize != 0 {
		return nil, false
	}
	plain := make([]byte, len(ct))
	cipher.NewCBCDecrypter(d, iv).CryptBlocks(plain, ct)
	if n := len(plain); n > 0 {
		pad := int(plain[n-1])
		if pad > 0 && pad <= 8 && pad <= n {
			plain = plain[:n-pad]
		}
	}
	return plain, true
}

// -------------------------------------------------------------- MD5 -------

// MD5Hex returns the hex MD5 of b.
func MD5Hex(b []byte) string {
	s := md5.Sum(b)
	return hex.EncodeToString(s[:])
}

// SHA1Hex / SHA256Hex return hex digests.
func SHA1Hex(b []byte) string {
	s := sha1.Sum(b)
	return hex.EncodeToString(s[:])
}

func SHA256HexOf(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// ----------------------------------------------------------- ChaCha20 ----

// ChaCha20Block computes one keystream block (64 bytes) for key/counter.
func chachaBlock(key []byte, counter uint32, nonce []byte) [64]byte {
	state := make([]uint32, 16)
	state[0], state[1], state[2], state[3] = 0x61707865, 0x3320646e, 0x79622d32, 0x6b206574
	for i := 0; i < 8; i++ { // RFC 8439: 8 key words (32-byte key)
		state[4+i] = binary.LittleEndian.Uint32(key[i*4:])
	}
	state[12] = counter
	for i := 0; i < 3; i++ {
		state[13+i] = binary.LittleEndian.Uint32(nonce[i*4:])
	}
	ws := make([]uint32, 16)
	copy(ws, state)
	for i := 0; i < 10; i++ {
		quarter(ws, 0, 4, 8, 12)
		quarter(ws, 1, 5, 9, 13)
		quarter(ws, 2, 6, 10, 14)
		quarter(ws, 3, 7, 11, 15)
		quarter(ws, 0, 5, 10, 15)
		quarter(ws, 1, 6, 11, 12)
		quarter(ws, 2, 7, 8, 13)
		quarter(ws, 3, 4, 9, 14)
	}
	var out [64]byte
	for i := 0; i < 16; i++ {
		binary.LittleEndian.PutUint32(out[i*4:], ws[i]+state[i])
	}
	return out
}

func quarter(s []uint32, a, b, c, d int) {
	s[a] += s[b]
	s[d] ^= s[a]
	s[d] = (s[d] << 16) | (s[d] >> 16)
	s[c] += s[d]
	s[b] ^= s[c]
	s[b] = (s[b] << 12) | (s[b] >> 20)
	s[a] += s[b]
	s[d] ^= s[a]
	s[d] = (s[d] << 8) | (s[d] >> 24)
	s[c] += s[d]
	s[b] ^= s[c]
	s[b] = (s[b] << 7) | (s[b] >> 25)
}

// ChaCha20Crypt XORs data with the ChaCha20 keystream (RFC 8439 nonce:
// 12 bytes; counter starts at 0 or 1 per caller).
func ChaCha20Crypt(key, nonce []byte, counter uint32, data []byte) []byte {
	if len(key) != 32 || len(nonce) != 12 || len(data) == 0 {
		return nil
	}
	out := make([]byte, len(data))
	off := 0
	for off < len(data) {
		ks := chachaBlock(key, counter, nonce)
		n := 64
		if len(data)-off < 64 {
			n = len(data) - off
		}
		for i := 0; i < n; i++ {
			out[off+i] = data[off+i] ^ ks[i]
		}
		off += n
		counter++
	}
	return out
}

// ------------------------------------------------------------- base64 ----

// B64Std / B64URL decode with tolerant padding handling.
func B64Std(s string) ([]byte, error) {
	return base64.StdEncoding.WithPadding(base64.NoPadding).DecodeString(
		trimB64(s, '-'))
}

func B64URL(s string) ([]byte, error) {
	return base64.URLEncoding.WithPadding(base64.NoPadding).DecodeString(
		trimB64(s, '-'))
}

func trimB64(s string, _ byte) string {
	for len(s) > 0 && (s[len(s)-1] == '=' || s[len(s)-1] == '.') {
		s = s[:len(s)-1]
	}
	return s
}

// B64Custom decodes with an arbitrary 64-char alphabet (custom alphabets
// are common in kit obfuscation, e.g. '-_' with '.' padding).
func B64Custom(alphabet, s string) ([]byte, error) {
	if len(alphabet) != 64 {
		return nil, errors.New("alphabet must be 64 chars")
	}
	rev := map[byte]byte{}
	for i := 0; i < 64; i++ {
		rev[alphabet[i]] = byte(i)
	}
	// strip padding chars
	for len(s) > 0 && (s[len(s)-1] == '=' || s[len(s)-1] == '.') {
		s = s[:len(s)-1]
	}
	var out []byte
	var buf uint32
	var bits int
	for i := 0; i < len(s); i++ {
		v, ok := rev[s[i]]
		if !ok {
			return nil, fmt.Errorf("bad char %q", string(s[i]))
		}
		buf = buf<<6 | uint32(v)
		bits += 6
		if bits >= 8 {
			bits -= 8
			out = append(out, byte(buf>>uint(bits)))
		}
	}
	return out, nil
}

// LooksBase64 reports a quick heuristic: length%4==0-ish and only std chars.
func LooksBase64(s string) bool {
	if len(s) < 8 {
		return false
	}
	for _, c := range s {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' ||
			c == '+' || c == '/' || c == '=' || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}

// HexDecode decodes a hex string (errors on bad input).
func HexDecode(s string) ([]byte, error) {
	return hex.DecodeString(s)
}

// BigPowMod is unused hook for RSA-modulus factors; kept for completeness.
func BigPowMod(b, e, m string) string {
	bb, _ := new(big.Int).SetString(b, 10)
	ee, _ := new(big.Int).SetString(e, 10)
	mm, _ := new(big.Int).SetString(m, 10)
	return bb.Exp(bb, ee, mm).String()
}
