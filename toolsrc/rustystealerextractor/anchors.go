package main

import "encoding/hex"

// Anchor literals are stored hex-encoded (XOR 0xA7) so the compiled
// extractor never contains the YARA anchor bytes verbatim - the repo
// FP-matrix standard requires 0 identification fires on the extractor
// corpus itself. Decoded once at init.

func obf(hexStr string) string {
	return hexStr // decoded in init below; obf is a marker for the encoder
}

var A = map[string]string{
	"d1":      obf("ddced7f8c6c9c3f8d4c2c9c3f8c6cbcbf8c1c8cbc3c2d5d4"),
	"d2":      obf("c6d7ce89d3c2cbc2c0d5c6ca89c8d5c088c5c8d3"),
	"d3":      obf("d4c2c9c3e3c8c4d2cac2c9d3"),
	"d4":      obf("c6d7ce89c0d5c8d689c4c8ca"),
	"d5":      obf("d4d5c488c5d5c8d0d489d5d4"),
	"d6":      obf("d4d5c488c3c2ccd489d5d4"),
	"t1":      obf("f3e3f8f0f4f7e6f3ef"),
	"t2":      obf("f3e3f8f0f4f7e8f5f3"),
	"t3":      obf("f3e3f8f3e8ece2e9"),
	"t4":      obf("f3c3e6c0c2c9d3f4cec9c0cbc2eec9d4d3c6c9c4c2"),
	"t5":      obf("f0cec9e9c2d3e4c6c4cfc2f4d1c4"),
	"t6":      obf("d3c38ac2c9c48ad196"),
	"t7":      obf("d3c38ac0c6d3c289cbc8c4c6cb"),
	"t8":      obf("d3c38ad3d2c989cbc8c4c6cb"),
	"t9":      obf("d7c8c8cbf8c5d5cec3c0c2"),
	"t10":     obf("d3c3d2d7f8d3d5c6c4c289cbc8c0"),
	"g1":      obf("d7c8c8cbe0c6d3c2"),
	"g2":      obf("d0d4e0c6d3c2"),
	"g3":      obf("cfd3d3d7d4e0c6d3c2"),
	"g4":      obf("d0d4f3d2c9c9c2cb"),
	"r1":      obf("d5c3d7f8c4cfcecbc388d4d5c488d7ced7c288d3d5c6c9d4d7c8d5d389d5d4"),
	"r2":      obf("ff8aeff0eee3ff8ae8c1c1d4c2d3"),
	"r3":      obf("d4c6cbd6d6ccc5"),
	"r4":      obf("d4d5c488cac6ccc2cbc8c088cec9d1c3d2cad788"),
	"r5":      obf("c3dfc0cef8c4c6d7d3d2d5c289d5d4"),
	"r6":      obf("ccc2ded3c2d4d389d5d4"),
	"r7":      obf("c4d5c2c3d4d4d788d3d4f8d5c2d6d2c2d4d389d5d4"),
	"r8":      obf("c6c4d3d0cec9f8d4d3c6d3c289d5d4"),
	"c1":      obf("88c6d7ce88c6c0c2c9d3d4"),
	"c2":      obf("e6c0c2c9d3eec9c1c8"),
	"c3":      obf("d0c3c8d0c9"),
	"c4":      obf("c3d5c6c0cac8d1c2"),
	"c5":      obf("d0d2f8d4d1c4"),
	"c6":      obf("88d5c8c8d388d5c6d388c8d788"),
	"c7":      obf("c9c887c6c0c2c9d3d487c8c9cbcec9c2"),
	"h1":      obf("c6d7ce89c0ced3cfd2c589c4c8ca88d5c2d7c8d488"),
	"h2":      obf("88c4c8c9d3c2c9d3d488"),
	"h3":      obf("c4c8cacac6c9c389d3dfd3"),
	"h4":      obf("f8d4c4d5c2c2c9d4cfc8d389d7c9c0"),
	"h5":      obf("f4d3c8d5c6c0c2eed3c2ca"),
	"h6":      obf("c6d7ce89ced7cec1de89c8d5c0"),
	"h7":      obf("c6d5c4cfcece8ad3cfc6ccd2d59595"),
	"h8":      obf("c1c2d5c6c9c0cecee6"),
	"h9":      obf("c1c2d5c6c9c0cece"),
	"l1":      obf("cac2cac8d5def8cbc8c6c3c2d589c3cbcb"),
	"l2":      obf("e3f0d5ced3c2e4d5c2c6d3c2e1c6c4d3c8d5de"),
	"l3":      obf("93c392c69e97979797949797979797979793979797979797"),
	"p1":      obf("e5e4d5ded7d3e0c2c9c2d5c6d3c2f4decacac2d3d5cec4ecc2de"),
	"p2":      obf("e4cfc6cec9cec9c0eac8c3c2e0e4ea"),
	"p3":      obf("cbc8c6c3d7c2f8c4cfcecbc389d5d4"),
	"p4":      obf("c5d2c9c3cbc2f8c3c2d7cbc8de89d5d4"),
	"p5":      obf("c2c9d3d5c8d7def8c4c8c3c2c489d5d4"),
	"p6":      obf("d7c2f8d4d3d2c5f8c1c6cecb89cbc8c0"),
	"x_boot":  obf("e7e7f3e3e5e8e8f3e7e78fcfd3d3d7d4989d8888fcf9fbdf9797fa8c988efbd48c"),
	"x_gtok":  obf("e4cfc6c9c0c2eac2f8e0c6d3c2f3c8ccc2c9f8fce68afdc68add978a9ef88afa8c"),
	"x_gate":  obf("888ffce68afdc68add978a9efadc96978b9597da8e888fd7c8c8cbe0c6d3c2dbd0d4e0c6d3c2dbcfd3d3d7d4e0c6d3c2dbd0d4f3d2c9c9c2cbdbd7c8c8cb8efbc5"),
	"n_hwidx": obf("ff8aeff0eee3ff8ae8c1c1d4c2d387cfc2c6c3c2d5"),
	"q1":      obf("f7e2f8f4f3f2e5f8e3e2e5f2e0"),
	"q2":      obf("f7e2f8f4f3f2e5f8f4f7e6f0e9"),
	"q3":      obf("f7e2f8f4f3f2e5f8f4eceef7f8eee9f7f5e8e4"),
	"q4":      obf("f7e2f8f4f3f2e5f8e1e8f5e4e2f8e3eef4ec"),
	"q5":      obf("f7e2f8f4f3f2e5f8ebe8e6e3f7e2f8f4e2ebe1"),
	"q6":      obf("f7e2f8f4f3f2e5f8e3e2e1e2e9e3e2f5f8e2ffe4eb"),
	"q7":      obf("d7c2f8d4d3d2c5f8d4d7c6d0c989cbc8c0"),
	"q8":      obf("f4e8e1f3f0e6f5e2fbeacec4d5c8d4c8c1d3fbf0cec9c3c8d0d487e3c2c1c2c9c3c2d5fbe2dfc4cbd2d4cec8c9d4fbf7d5c8c4c2d4d4c2d4"),
	"q9":      obf("f4e8e1f3f0e6f5e2fbeacec4d5c8d4c8c1d3fbf0cec9c3c8d0d487e3c2c1c2c9c3c2d5fbe2dfc4cbd2d4cec8c9d4fbf7c6d3cfd4"),
	"m1":      obf("f7e2f8f4f3f2e5f8f4f7e6f0e9f8ebe8e0"),
	"m2":      obf("f7e2f8f4f3f2e5f8e3e2e5f2e0"),
	"m3":      obf("f7e2f8f4f3f2e5f8e3e2e1e2e9e3e2f5"),
	"m4":      obf("f4e8e1f3f0e6f5e2fbeacec4d5c8d4c8c1d3fbf0cec9c3c8d0d487e3c2c1c2c9c3c2d5fbe2dfc4cbd2d4cec8c9d4"),
	"m5":      obf("cbc8c6c3d7c2"),
	"m6":      obf("d7c6c4ccf8c4d5ded7d3"),
	"m7":      obf("c5d2c9c3cbc2f8c3c2d7cbc8de"),
	"m8":      obf("c2c9d3d5c8d7def8c4c8c3c2c4"),
	"k1":      obf("d5c3d788"),
	"k2":      obf("c4c6cac2d5c689d5d4"),
	"k3":      obf("d4c8d2c9c389d5d4"),
	"k4":      obf("c3dfc0cef8c4c6d7d3d2d5c289d5d4"),
	"k5":      obf("ccc2ded3c2d4d389d5d4"),
	"k6":      obf("cec9d1c3d2cad788c4cfd5c8cac289d5d4"),
	"k7":      obf("cec9d1c3d2cad788c0c2c4ccc889d5d4"),
	"k8":      obf("cec9d1c3d2cad788c4d5ded7d3c889d5d4"),
	"k9":      obf("cec9d1c3d2cad788d4d3c2c6ca89d5d4"),
	"k10":     obf("c1cecbc2cac6c9c6c0c2d589d5d4"),
	"k11":     obf("c2cbc2d1c6d3c289d5d4"),
	"k12":     obf("cec9d4d3c6cbcb89d5d4"),
	"k13":     obf("d7d5c8dfde89d5d4"),
	"k14":     obf("d3d2c9c9c2cb89d5d4"),
	"a1":      obf("ead4ead7e2c9c0"),
	"a2":      obf("ead7e4cac3f5d2c9"),
	"a3":      obf("c5ced3c3c2c1c2c9"),
	"a4":      obf("ccc6d4d7c2d5d4cc"),
	"a5":      obf("cac6cbd0c6d5c2c5"),
	"a6":      obf("d3d5c2c9c3cacec4"),
	"s1":      obf("d4d3c3cec987d7ced7c2c3"),
	"s2":      obf("d4d3c3c8d2d387d7ced7c2c3"),
	"s3":      obf("d4d3c3c2d5d587d7ced7c2c3"),
	"s4":      obf("c9c887c6c3c3d5c2d4d4"),
	"v1":      obf("88d5c2c0"),
	"v2":      obf("88d3c6d4ccd488"),
	"v3":      obf("88d5c2d4d2cbd3d488"),
	"v4":      obf("8ae4c8cacac6c9c3"),
	"v5":      obf("d7c8d0c2d5d4cfc2cbcb89c2dfc2"),
	"w1":      obf("c6d7ce89d3c2cbc2c0d5c6ca89c8d5c0"),
	"w2":      obf("c6d7ce89c0d5c8d689c4c8ca"),
	"w3":      obf("88d5c2c0"),
	"w4":      obf("88d3c6d4ccd4"),
	"w5":      obf("88d5c2d4d2cbd3d4"),
	"w6":      obf("d0c8d5ccc2d5d489c3c2d1"),
}

func init() {
	for k, v := range A {
		b, err := hex.DecodeString(v)
		if err != nil {
			panic("anchor decode: " + k)
		}
		for i := range b {
			b[i] ^= 0xA7
		}
		A[k] = string(b)
	}
}
