package main

// xz.go — minimal pure-Go XZ/LZMA2 decoder (stdlib-only).
//
// Implements the subset of the .xz container format produced by
// Python's lzma.compress (FORMAT_XZ): stream header, block headers
// with a single LZMA2 filter (id 0x21 + 1-byte props), LZMA2 chunk
// streams, block padding/check skipping, and multiple blocks. No
// checksum verification is performed (not needed for recovery).
//
// The LZMA range decoder follows the public LZMA specification
// (LZMA SDK / LzmaSpec), cross-checked against the ulikunitz/xz
// reference implementation: 11-bit adaptive probabilities (move bits
// 5), 12-state machine, rep0..3 (0-based distance offsets), literal
// coder with matched-literal mode (probs[(1+matchBit)<<8 | symbol]),
// separate LenDecoder instances for matches and rep matches
// (low 3 / mid 3 / high 8), posSlot 6-bit trees with per-posSlot
// reverse trees for posSlots 4..13 and direct bits + 4-bit align tree
// above (kEndPosModelIndex 14). The symbol order in a match is
// isMatch -> isRep -> (new: length, distance) | (rep: isRepG0 ->
// isRep0Long/G1/G2 -> length). The range coder is re-initialized at
// every LZMA2 chunk start with 5 bytes from the chunk data; the
// probability state persists when the chunk reset bits are 0.

import "fmt"

// ---------------------------------------------------------- range coder --

const (
	kTopValue      = 1 << 24
	kBitModelTotal = 1 << 11
	kProbInitVal   = kBitModelTotal / 2
)

type rangeDecoder struct {
	data []byte
	pos  int
	code uint32
	rng  uint32
	err  error
}

func (r *rangeDecoder) init(data []byte) {
	r.data = data
	r.pos = 0
	r.rng = 0xFFFFFFFF
	r.code = 0
	r.pos++ // first byte ignored
	for i := 0; i < 4; i++ {
		r.code = (r.code << 8) | uint32(r.data[r.pos])
		r.pos++
	}
}

func (r *rangeDecoder) nextByte() byte {
	if r.pos >= len(r.data) {
		if r.err == nil {
			r.err = fmt.Errorf("lzma: range coder out of input")
		}
		return 0
	}
	b := r.data[r.pos]
	r.pos++
	return b
}

func (r *rangeDecoder) normalize() {
	if r.rng < kTopValue {
		r.rng <<= 8
		r.code = (r.code << 8) | uint32(r.nextByte())
	}
}

// decodeBit decodes one bit with an 11-bit adaptive probability.
func (r *rangeDecoder) decodeBit(p *uint16) uint32 {
	bound := (r.rng >> 11) * uint32(*p)
	var bit uint32
	if r.code < bound {
		r.rng = bound
		*p += uint16((kBitModelTotal - uint32(*p)) >> 5)
		bit = 0
	} else {
		r.code -= bound
		r.rng -= bound
		*p -= *p >> 5
		bit = 1
	}
	r.normalize()
	return bit
}

// directBit decodes one raw (non-adaptive) bit.
func (r *rangeDecoder) directBit() uint32 {
	r.rng >>= 1
	r.code -= r.rng
	t := uint32(0) - (r.code >> 31) // 0 or 0xFFFFFFFF
	r.code += r.rng & t
	r.normalize()
	return (t + 1) & 1
}

func (r *rangeDecoder) directBits(n int) uint32 {
	var res uint32
	for i := 0; i < n; i++ {
		res = (res << 1) + r.directBit()
	}
	return res
}

// treeDecode decodes an n-bit value from a bit-tree (MSB first).
func (r *rangeDecoder) treeDecode(probs []uint16, n int) uint32 {
	m := uint32(1)
	for i := 0; i < n; i++ {
		m = (m << 1) + r.decodeBit(&probs[m])
	}
	return m - (1 << uint(n))
}

// treeReverseDecode decodes an n-bit value LSB-first (align/posModel).
func (r *rangeDecoder) treeReverseDecode(probs []uint16, n int) uint32 {
	m := uint32(1)
	var sym uint32
	for i := 0; i < n; i++ {
		bit := r.decodeBit(&probs[m])
		m = (m << 1) + bit
		sym |= bit << uint(i)
	}
	return sym
}

// ------------------------------------------------------ LZMA state ------

const (
	kNumStates          = 12
	kNumLitStates       = 7
	kNumPosStateMax     = 1 << 4
	kStartPosModelIndex = 4
	kEndPosModelIndex   = 14
	kNumAlignBits       = 4
)

// lenProbs is the length decoder probability tree set (choice, choice2,
// low/mid per posState, high).
type lenProbs struct {
	choice, choice2 uint16
	low, mid        [kNumPosStateMax][1 << 3]uint16
	high            [1 << 8]uint16
}

func (l *lenProbs) init() {
	l.choice = kProbInitVal
	l.choice2 = kProbInitVal
	for s := range l.low {
		for i := range l.low[s] {
			l.low[s][i] = kProbInitVal
			l.mid[s][i] = kProbInitVal
		}
	}
	for i := range l.high {
		l.high[i] = kProbInitVal
	}
}

// decodeLen returns the match length (2..273).
func (r *rangeDecoder) decodeLen(l *lenProbs, posState int) int {
	if r.decodeBit(&l.choice) == 0 {
		return 2 + int(r.treeDecode(l.low[posState][:], 3))
	}
	if r.decodeBit(&l.choice2) == 0 {
		return 10 + int(r.treeDecode(l.mid[posState][:], 3))
	}
	return 18 + int(r.treeDecode(l.high[:], 8))
}

type distProbs struct {
	posSlot  [4][1 << 6]uint16
	posModel [kEndPosModelIndex - kStartPosModelIndex][]uint16 // per-posSlot reverse trees
	align    [1 << kNumAlignBits]uint16
}

func newDistProbs() *distProbs {
	d := &distProbs{}
	for s := range d.posSlot {
		for i := range d.posSlot[s] {
			d.posSlot[s][i] = kProbInitVal
		}
	}
	for i := kStartPosModelIndex; i < kEndPosModelIndex; i++ {
		bits := (i >> 1) - 1
		tree := make([]uint16, 1<<uint(bits))
		for j := range tree {
			tree[j] = kProbInitVal
		}
		d.posModel[i-kStartPosModelIndex] = tree
	}
	for i := range d.align {
		d.align[i] = kProbInitVal
	}
	return d
}

// decodeDist decodes the 0-based distance offset given the match length.
func (r *rangeDecoder) decodeDist(d *distProbs, length int) uint32 {
	ltps := length - 2
	if ltps > 3 {
		ltps = 3
	}
	posSlot := r.treeDecode(d.posSlot[ltps][:], 6)
	if posSlot < kStartPosModelIndex {
		return posSlot
	}
	bits := int(posSlot>>1) - 1
	base := uint32((2 | (posSlot & 1)) << uint(bits))
	if posSlot < kEndPosModelIndex {
		u := r.treeReverseDecode(d.posModel[posSlot-kStartPosModelIndex], bits)
		return base + u
	}
	u := r.directBits(bits-kNumAlignBits) << kNumAlignBits
	return base + u + r.treeReverseDecode(d.align[:], kNumAlignBits)
}

type lzmaDecoder struct {
	rc       rangeDecoder
	state    int
	rep      [4]uint32 // 0-based distance offsets
	out      []byte
	lc, lp   int
	pb       int
	posMask  int // (1<<pb) - 1
	ctxMask  int // (1<<lp) - 1
	isMatch  [kNumStates << 4]uint16
	isRep    [kNumStates]uint16
	isRepG0  [kNumStates]uint16
	isRepG1  [kNumStates]uint16
	isRepG2  [kNumStates]uint16
	isRep0Ln [kNumStates << 4]uint16
	lit      []uint16 // 0x300 << (lc+lp)
	lenCode  lenProbs // new matches
	repLen   lenProbs // rep matches
	dist     *distProbs
}

func newLZMADecoder(props byte, dict []byte) *lzmaDecoder {
	d := &lzmaDecoder{out: dict, dist: newDistProbs()}
	d.resetProps(props)
	return d
}

func (d *lzmaDecoder) resetProps(props byte) {
	p := int(props)
	if p >= 9*5*5 {
		p = 0
	}
	d.lc = p % 9
	p /= 9
	d.lp = p % 5
	p /= 5
	d.pb = p
	if d.pb > 4 {
		d.pb = 4
	}
	d.posMask = (1 << uint(d.pb)) - 1
	d.ctxMask = (1 << uint(d.lp)) - 1
	d.resetState()
}

func (d *lzmaDecoder) resetState() {
	for i := range d.isMatch {
		d.isMatch[i] = kProbInitVal
		d.isRep0Ln[i] = kProbInitVal
	}
	for i := range d.isRep {
		d.isRep[i] = kProbInitVal
		d.isRepG0[i] = kProbInitVal
		d.isRepG1[i] = kProbInitVal
		d.isRepG2[i] = kProbInitVal
	}
	d.lenCode.init()
	d.repLen.init()
	d.dist = newDistProbs()
	d.lit = make([]uint16, 0x300<<uint(d.lc+d.lp))
	for i := range d.lit {
		d.lit[i] = kProbInitVal
	}
	d.state = 0
	d.rep = [4]uint32{}
}

func (d *lzmaDecoder) decodeLiteral() byte {
	prev := byte(0)
	if len(d.out) > 0 {
		prev = d.out[len(d.out)-1]
	}
	litState := ((len(d.out) & d.ctxMask) << uint(d.lc)) + int(prev>>(8-uint(d.lc)))
	probs := d.lit[litState*0x300 : (litState+1)*0x300]
	if d.state < kNumLitStates {
		sym := uint32(1)
		for sym < 0x100 {
			sym = (sym << 1) | d.rc.decodeBit(&probs[sym])
		}
		return byte(sym - 0x100)
	}
	// matched literal: matchByte is the byte at distance rep0+1.
	idx := len(d.out) - int(d.rep[0]) - 1
	if idx < 0 {
		if d.rc.err == nil {
			d.rc.err = fmt.Errorf("lzma: matched literal references before dictionary start")
		}
		return 0
	}
	m := uint32(d.out[idx])
	sym := uint32(1)
	for sym < 0x100 {
		matchBit := (m >> 7) & 1
		m = (m << 1) & 0xFF
		i := ((1 + matchBit) << 8) | sym
		bit := d.rc.decodeBit(&probs[i])
		sym = (sym << 1) | bit
		if matchBit != bit {
			break // diverged from the match byte; continue in normal mode
		}
	}
	for sym < 0x100 {
		sym = (sym << 1) | d.rc.decodeBit(&probs[sym])
	}
	return byte(sym - 0x100)
}

func (d *lzmaDecoder) copyMatch(dist uint32, length int) error {
	src := len(d.out) - int(dist) - 1
	if src < 0 {
		return fmt.Errorf("lzma: match distance %d exceeds dictionary (%d bytes)", dist+1, len(d.out))
	}
	for i := 0; i < length; i++ {
		d.out = append(d.out, d.out[src+i])
	}
	return nil
}

func (d *lzmaDecoder) updateStateLiteral() {
	switch {
	case d.state < 4:
		d.state = 0
	case d.state < 10:
		d.state -= 3
	default:
		d.state -= 6
	}
}

func (d *lzmaDecoder) updateStateMatch() {
	if d.state < kNumLitStates {
		d.state = 7
	} else {
		d.state = 10
	}
}

func (d *lzmaDecoder) updateStateRep() {
	if d.state < kNumLitStates {
		d.state = 8
	} else {
		d.state = 11
	}
}

func (d *lzmaDecoder) updateStateShortRep() {
	if d.state < kNumLitStates {
		d.state = 9
	} else {
		d.state = 11
	}
}

// decodeSymbol decodes one literal/match/rep symbol into d.out, following
// the symbol order isMatch -> isRep -> (length, distance | rep structure,
// length).
func (d *lzmaDecoder) decodeSymbol() error {
	posState := len(d.out) & d.posMask
	state2 := d.state<<4 + posState
	if d.rc.decodeBit(&d.isMatch[state2]) == 0 {
		d.out = append(d.out, d.decodeLiteral())
		d.updateStateLiteral()
		return d.rc.err
	}
	if d.rc.decodeBit(&d.isRep[d.state]) == 0 {
		// simple match: length, then distance
		d.updateStateMatch()
		d.rep[3], d.rep[2], d.rep[1] = d.rep[2], d.rep[1], d.rep[0]
		length := d.rc.decodeLen(&d.lenCode, posState)
		d.rep[0] = d.rc.decodeDist(d.dist, length)
		if err := d.copyMatch(d.rep[0], length); err != nil {
			return err
		}
		return d.rc.err
	}
	// rep match: structure first, then the rep length
	dist := d.rep[0]
	if d.rc.decodeBit(&d.isRepG0[d.state]) == 0 {
		if d.rc.decodeBit(&d.isRep0Ln[state2]) == 0 {
			// short rep: single byte at distance rep0+1
			d.updateStateShortRep()
			src := len(d.out) - int(d.rep[0]) - 1
			if src < 0 {
				return fmt.Errorf("lzma: short rep before dictionary start")
			}
			d.out = append(d.out, d.out[src])
			return d.rc.err
		}
	} else {
		if d.rc.decodeBit(&d.isRepG1[d.state]) == 0 {
			dist = d.rep[1]
		} else {
			if d.rc.decodeBit(&d.isRepG2[d.state]) == 0 {
				dist = d.rep[2]
			} else {
				dist = d.rep[3]
				d.rep[3] = d.rep[2]
			}
			d.rep[2] = d.rep[1]
		}
		d.rep[1] = d.rep[0]
		d.rep[0] = dist
	}
	length := d.rc.decodeLen(&d.repLen, posState)
	d.updateStateRep()
	if err := d.copyMatch(d.rep[0], length); err != nil {
		return err
	}
	return d.rc.err
}

// ------------------------------------------------------- LZMA2 chunks ---

// lzma2DecodeStream decodes an LZMA2 chunk stream (control-byte
// sequence) and returns (output, consumed bytes incl. 0x00 terminator).
func lzma2DecodeStream(data []byte, initialProps byte) ([]byte, int, error) {
	var dec *lzmaDecoder
	out := []byte{}
	pos := 0
	props := initialProps
	for pos < len(data) {
		ctrl := data[pos]
		if ctrl == 0x00 {
			pos++
			return out, pos, nil
		}
		if ctrl < 3 { // uncompressed chunk (0x01 dict-reset / 0x02 no-reset)
			pos++
			if pos+2 > len(data) {
				return nil, 0, fmt.Errorf("lzma2: truncated uncompressed chunk")
			}
			size := int(be16(data[pos:])) + 1
			pos += 2
			if pos+size > len(data) {
				return nil, 0, fmt.Errorf("lzma2: truncated uncompressed data")
			}
			out = append(out, data[pos:pos+size]...)
			pos += size
			continue
		}
		if ctrl < 0x80 {
			return nil, 0, fmt.Errorf("lzma2: invalid control byte %#x", ctrl)
		}
		pos++
		if pos+4 > len(data) {
			return nil, 0, fmt.Errorf("lzma2: truncated chunk header")
		}
		unpacked := (int(ctrl&0x1f) << 16) + int(be16(data[pos:])) + 1
		packed := int(be16(data[pos+2:])) + 1
		pos += 4
		reset := (ctrl >> 5) & 3
		if reset >= 2 {
			if pos >= len(data) {
				return nil, 0, fmt.Errorf("lzma2: truncated props")
			}
			props = data[pos]
			pos++
		}
		if pos+packed > len(data) {
			return nil, 0, fmt.Errorf("lzma2: truncated chunk data")
		}
		chunk := data[pos : pos+packed]
		if reset >= 1 {
			dec = newLZMADecoder(props, out)
		} else if dec == nil {
			dec = newLZMADecoder(props, out)
		} else {
			dec.out = out
		}
		dec.rc.init(chunk)
		target := len(out) + unpacked
		for len(dec.out) < target {
			if err := dec.decodeSymbol(); err != nil {
				return nil, 0, err
			}
		}
		out = dec.out
		pos += packed
	}
	return out, pos, nil
}

func be16(b []byte) int {
	return int(b[0])<<8 | int(b[1])
}

// ------------------------------------------------------------ XZ -------

// xzCheckLen maps the stream-flag check id (liblzma enum values:
// 0=NONE, 1=CRC32, 4=CRC64, 10=SHA256 — python's lzma.compress default
// is CRC64) to its byte length.
func xzCheckLen(id byte) int {
	switch id & 0x0F {
	case 0:
		return 0 // NONE
	case 1:
		return 4 // CRC32
	case 4:
		return 8 // CRC64
	case 10:
		return 32 // SHA256
	default:
		return 4
	}
}

func xzVLI(d []byte, p int) (uint64, int) {
	var v uint64
	for i := 0; p+i < len(d) && i < 9; i++ {
		b := d[p+i]
		v |= uint64(b&0x7F) << uint(7*i)
		if b&0x80 == 0 {
			return v, i + 1
		}
	}
	return 0, 0
}

var LastXZErr error

// XZDecompress decodes an XZ stream (as produced by python lzma.compress)
// starting at data[0]. Returns (output, ok). Check fields are skipped,
// not verified. Supports multi-block streams with LZMA2 filters.
func XZDecompress(data []byte) ([]byte, bool) {
	if len(data) < 12 {
		return nil, false
	}
	if data[0] != 0xFD || data[1] != '7' || data[2] != 'z' || data[3] != 'X' || data[4] != 'Z' || data[5] != 0x00 {
		return nil, false
	}
	checkLen := xzCheckLen(data[7])
	pos := 12
	var out []byte
	decodedAny := false
	for pos < len(data) {
		b0 := data[pos]
		if b0 == 0x00 {
			break // index follows; done with blocks
		}
		hdrSize := (int(b0) + 1) * 4
		if hdrSize < 8 || pos+hdrSize > len(data) {
			if decodedAny {
				break
			}
			return nil, false
		}
		flags := data[pos+1]
		numFilters := int(flags&0x03) + 1
		p := pos + 2
		if flags&0x40 != 0 { // compressed size VLI present
			_, n := xzVLI(data, p)
			if n == 0 {
				if decodedAny {
					break
				}
				return nil, false
			}
			p += n
		}
		if flags&0x80 != 0 { // uncompressed size VLI present
			_, n := xzVLI(data, p)
			if n == 0 {
				if decodedAny {
					break
				}
				return nil, false
			}
			p += n
		}
		props := byte(0)
		hasLZMA2 := false
		for f := 0; f < numFilters && p < pos+hdrSize-4; f++ {
			id, n1 := xzVLI(data, p)
			if n1 == 0 {
				return nil, false
			}
			p += n1
			psize, n2 := xzVLI(data, p)
			if n2 == 0 || psize > 64 {
				return nil, false
			}
			p += n2
			if id == 0x21 && psize >= 1 && p < len(data) {
				hasLZMA2 = true
				props = data[p]
			}
			p += int(psize)
		}
		if !hasLZMA2 {
			if decodedAny {
				break // keep what we decoded
			}
			return nil, false
		}
		chunkStart := pos + hdrSize
		if chunkStart >= len(data) {
			if decodedAny {
				break
			}
			return nil, false
		}
		res, consumed, err := lzma2DecodeStream(data[chunkStart:], props)
		if err != nil {
			LastXZErr = err
			if decodedAny {
				break
			}
			return nil, false
		}
		out = append(out, res...)
		decodedAny = true
		blockLen := hdrSize + consumed
		pad := (4 - blockLen%4) % 4
		pos = chunkStart + consumed + pad + checkLen
	}
	return out, true
}
