package main

import (
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"path/filepath"
)

// SalatStealer documented ChaCha20-Poly1305 master key (public in the
// project's own analysis; a detection marker, not a secret).
var salatKey = []byte{
	0xf2, 0x22, 0x22, 0x79, 0x25, 0x25, 0x3d, 0x5b,
	0x82, 0x7a, 0x36, 0x34, 0x44, 0x72, 0x8c, 0x66,
	0x7e, 0x3f, 0xde, 0xff, 0x5a, 0x12, 0x25, 0x56,
	0xcd, 0x89, 0x35, 0x89, 0x31, 0x54, 0xc1, 0xba,
}

// ACR 2025 crypter cipher tables (detection markers from the project's
// own analysis reports).
var acrTblA = []byte{
	0x9A, 0x8F, 0x27, 0x75, 0x9D, 0xE6, 0x95, 0x52, 0xA6, 0x1A, 0x61, 0x27, 0x8B, 0x1C, 0x67, 0x65,
	0x4D, 0x3D, 0xCC, 0xAF, 0x72, 0x28, 0xF1, 0xF9, 0xD8, 0xCD, 0x5B, 0xB3, 0x41, 0x15, 0x0A, 0x72,
}
var acrTblB = []byte{
	0x1D, 0x45, 0xA5, 0x07, 0x3E, 0x1A, 0x4D, 0x68, 0x4E, 0xAB, 0x11, 0x3E, 0xEA, 0x9B, 0x62, 0x83,
	0xD2, 0xCA, 0x7F, 0x94, 0xE3, 0x4E, 0xD8, 0xB7, 0x59, 0x81, 0x1A, 0x50, 0x9F, 0xA3, 0xE2, 0x29,
}

var aesSbox = []byte{
	0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
	0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
}

// "Microsoft\Windоws" - Cyrillic o (U+043E) homoglyph marker.
var homoglyphAscii = []byte("Microsoft\\Wind\xd0\xbews")
var homoglyphWide = []byte{
	0x4D, 0x00, 0x69, 0x00, 0x63, 0x00, 0x72, 0x00, 0x6F, 0x00, 0x73, 0x00, 0x6F, 0x00, 0x66, 0x00,
	0x74, 0x00, 0x5C, 0x00, 0x57, 0x00, 0x69, 0x00, 0x6E, 0x00, 0x64, 0x00, 0x3E, 0x04, 0x77, 0x00,
	0x73, 0x00,
}

func main() {
	out := flag.String("out", "testdata/fixtures", "output directory")
	flag.Parse()
	if err := os.MkdirAll(*out, 0o755); err != nil {
		panic(err)
	}
	type fx struct {
		name string
		data []byte
	}
	var fixtures []fx

	fixtures = append(fixtures, fx{"not_a_pe.bin", []byte("This is just a text file, nothing to see here.\n")})
	fixtures = append(fixtures, fx{"truncated_pe.bin", append([]byte{0x4D, 0x5A}, make([]byte, 8)...)})

	fixtures = append(fixtures, fx{"clean_msvc_hello.bin", buildCleanMSVC()})
	fixtures = append(fixtures, fx{"clean_go.bin", buildCleanGo()})
	fixtures = append(fixtures, fx{"salat_upx_loader.bin", buildSalatUPX()})
	fixtures = append(fixtures, fx{"salat_molax.bin", buildSalatMOLAX()})
	fixtures = append(fixtures, fx{"salat_stageA_pyinstaller.bin", buildSalatPyInstaller()})
	fixtures = append(fixtures, fx{"salat_stageB_join.bin", buildSalatJOIN()})
	fixtures = append(fixtures, fx{"redline_confuserex2.bin", buildRedLineCFX2()})
	fixtures = append(fixtures, fx{"meta_stub.bin", buildMetaStub()})
	fixtures = append(fixtures, fx{"acr_amatera.dll.bin", buildACRAmatera()})
	fixtures = append(fixtures, fx{"acr_crypter2025.exe.bin", buildACRCrypter2025()})
	fixtures = append(fixtures, fx{"aura_stealer.bin", buildAura()})
	fixtures = append(fixtures, fx{"tie_c2_ioc.bin", buildTieIOC()})

	manifest := "fixture,sha256,size\n"
	fmt.Printf("Writing fixtures to %s:\n", *out)
	for _, f := range fixtures {
		path := filepath.Join(*out, f.name)
		if err := os.WriteFile(path, f.data, 0o644); err != nil {
			panic(err)
		}
		sum := sha256.Sum256(f.data)
		h := hex.EncodeToString(sum[:])
		manifest += fmt.Sprintf("%s,%s,%d\n", f.name, h, len(f.data))
		dumpInfo(f.name, f.data)
	}
	if err := os.WriteFile(filepath.Join(*out, "MANIFEST.csv"), []byte(manifest), 0o644); err != nil {
		panic(err)
	}
	fmt.Println("done.")
}

/* ------------------------------------------------------------------ */

func buildCleanMSVC() []byte {
	b := NewBuilder(0x8664, true).
		Subsystem(3). // console
		DllChars(0x0160).
		DebugDir().
		Rich(0x0104<<16|22, 1, 0x0107<<16|15, 2)
	// plausible low-entropy code filler (int3 padding + small patterns)
	code := repeat(0x300, []byte{0xCC}, []byte{0x55, 0x8B, 0xEC}, []byte{0x48, 0x89, 0x5C, 0x24}, []byte{0xE9, 0x10, 0x00, 0x00, 0x00})
	b.Section(".text", code, 0x60000020)
	b.Section(".rdata", both("Microsoft Visual C++ Runtime Library"), 0x40000040)
	b.Section(".data", both("Hello from a boring clean binary"), 0xC0000040)
	b.Section(".debug", nil, 0x42000040)
	b.Imports(
		imp("KERNEL32.DLL", "CreateFileW", "ReadFile", "WriteFile", "CloseHandle", "GetModuleHandleW", "ExitProcess"),
		imp("USER32.DLL", "MessageBoxW"),
	)
	return b.Build()
}

func buildCleanGo() []byte {
	b := NewBuilder(0x8664, true).
		Subsystem(3).
		DllChars(0x0160)
	text := []byte("\xff Go buildinf:")
	text = append(text, []byte("path\thello\ncmd/hello\nmod\thello\tgo1.22.0")...)
	text = append(text, []byte("runtime.gopanic")...)
	text = append(text, []byte("runtime.goexit")...)
	text = append(text, []byte("main.main")...)
	text = append(text, []byte("go:buildid")...)
	text = append(text, 0xF1, 0xFF, 0xFF, 0xFF, 0x00, 0x00)
	text = append(text, repeat(0x100, []byte{0x90}, []byte{0x48, 0x83, 0xEC, 0x28})...)
	b.Section(".text", text, 0x60000020)
	b.Section(".rdata", both("go1.22.0"), 0x40000040)
	b.Section(".data", []byte{}, 0xC0000040)
	b.Imports(imp("KERNEL32.DLL", "LoadLibraryA", "GetProcAddress", "VirtualAlloc", "ExitProcess"))
	return b.Build()
}

func buildSalatUPX() []byte {
	var upx0 []byte
	add := func(x ...[]byte) {
		for _, v := range x {
			upx0 = append(upx0, v...)
		}
	}
	add(salatKey)
	add([]byte{0xa2, 0x61, 0x63, 0x98, 0x10, 0x5a, 0x00, 0x01, 0x00, 0x00}) // CBOR shape
	add(both("LOG SENT!"), ascii("/sa1at/"), both("Staem.exe"), ascii("agent_"), ascii("service.exe"), ascii("uac.RunDefaultUAC"))
	add(ascii("SELECT origin_url, username_value, password_value FROM logins"))
	add(ascii("1.1.1.1/dns-query"), ascii("cloudflare-dns.com/dns-query"), ascii("dns.google/resolve"))
	add(ascii("toncenter.com"), ascii("salatstealer.ton"))
	add(ascii("nkbihfbeogaeaoehlefnkodbefgpgknn"))
	add(ascii("taskmaster"), ascii("UserInformation.txt"), ascii("SOFTWARE\\Valve\\Steam"), ascii("biba"))
	add(ascii("https://wruser.org:992/sa1at/"), ascii("62.109.0.189"), ascii("websalat.top"), ascii("webrat.top"))
	// low-entropy filler to push past the 1 MB rule window
	block := append([]byte{}, upx0...)
	for len(upx0) < 1150*1024 {
		upx0 = append(upx0, block...)
		if len(upx0) > 1150*1024 {
			break
		}
	}

	stub := append([]byte("UPX!"), both("$Info: This file is packed with the UPX executable packer http://upx.sf.net $")...)
	stub = append(stub, noise(0x300, 99)...)

	b := NewBuilder(0x8664, true).Subsystem(2).DllChars(0x0160)
	b.Section("UPX0", upx0, 0x60000020) // raw data present: the fake-UPX tell
	b.Section("UPX1", stub, 0xE0000060)
	b.Section("UPX2", noise(0x200, 5), 0x40000040)
	b.ImportsInto("UPX1", imp("KERNEL32.DLL", "LoadLibraryA", "GetProcAddress", "VirtualProtect", "ExitProcess"))
	return b.Build()
}

func buildSalatMOLAX() []byte {
	var s []byte
	s = append(s, []byte("\xff Go buildinf:")...)
	s = append(s, []byte("path\tsalat\nmod\tsalat\tgo1.22.0")...)
	s = append(s, []byte("runtime.gopanic")...)
	s = append(s, []byte("main.main")...)
	s = append(s, []byte("go:buildid")...)
	s = append(s, 0xF1, 0xFF, 0xFF, 0xFF, 0x00, 0x00)
	s = append(s, []byte("package salat-stealer; go build -ldflags \"-X main.c2=...\"")...)

	var r []byte
	add := func(x ...[]byte) {
		for _, v := range x {
			r = append(r, v...)
		}
	}
	add(ascii("salatstealer.ton"),
		ascii("EQC3dNlesgVD8YbAazcauaZz-7hWFRSgV1S3lHmKirjJwt9v"),
		ascii("letgob"), ascii("kl.dat"), ascii(".tmp_salat"),
		ascii("dQw4w9WgXcQ:"), ascii("-loglevel"))
	add(ascii("SELECT origin_url, username_value, password_value FROM logins"),
		ascii("SELECT host_key, name, encrypted_value, path, expires_utc, is_secure FROM cookies"),
		ascii("SELECT name_on_card, card_number_encrypted, expiration_month, expiration_year FROM credit_cards"),
		ascii("SELECT item1, item2 FROM metadata WHERE id = 'password'"))
	add(both("Login Data"), both("Local Extension Settings"), both("key4.db"))
	add(utf16("SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"),
		utf16("ms-settings\\shell\\open\\command"), ascii("fodhelper.exe"),
		ascii("LogonTrigger"), ascii("<Hidden>true</Hidden>"),
		ascii("reagentc /disable"), both("EnableLUA"), both("Add-MpPreference"))
	add(ascii("1.1.1.1/dns-query"), ascii("cloudflare-dns.com/dns-query"), ascii("dns.google/resolve"),
		ascii("toncenter.com"), ascii("nkbihfbeogaeaoehlefnkodbefgpgknn"),
		ascii("https://wruser.org:992/sa1at/"))

	b := NewBuilder(0x014c, false).Subsystem(2).DllChars(0x0140)
	b.Section(".text", append(s, noise(0x600, 11)...), 0x60000020)
	b.Section(".rdata", r, 0x40000040)
	b.Section(".data", []byte{}, 0xC0000040)
	b.Imports(imp("KERNEL32.DLL", "LoadLibraryA", "GetProcAddress", "ExitProcess"))
	return b.Build()
}

func buildSalatPyInstaller() []byte {
	var s []byte
	s = append(s, "MEI\x0c\x0b\x0a\x0b\x0e"...)
	s = append(s, ascii("Could not load PyInstaller's embedded PKG archive")...)
	s = append(s, ascii("pyi-")...)
	s = append(s, ascii("python313.dll")...)
	s = append(s, ascii("Crypto\\Cipher\\_chacha20.pyd")...)
	s = append(s, ascii("loader")...)
	// 2 MB of deterministic archive-like filler
	s = append(s, noise(2*1024*1024, 2024)...)
	b := NewBuilder(0x8664, true).Subsystem(2).DllChars(0x0160)
	b.Section(".text", noise(0x1000, 33), 0x60000020)
	b.Section(".rdata", both("pyi-launcher"), 0x40000040)
	b.Section(".data", s, 0xC0000040)
	return b.Build()
}

func buildSalatJOIN() []byte {
	var r []byte
	r = append(r, both("TgWsProxy")...)
	r = append(r, both("TG WS Proxy")...)
	r = append(r, utf16("Telegram Desktop WebSocket Bridge Proxy")...)
	r = append(r, utf16("1.11.4.0")...)
	r = append(r, noise(72*1024, 77)...)

	b := NewBuilder(0x014c, false).Subsystem(2).DllChars(0x0140)
	b.Section(".text", noise(0x1000, 44), 0x60000020)
	b.Section(".rdata", r, 0x40000040)
	b.Section(".data", []byte{}, 0xC0000040)
	out := b.Build()
	// JOIN trailer: [payloadOffset][seed][seed ^ 0x3F8A7D2B]
	trailer := []byte{0x00, 0x20, 0x00, 0x00, 0x2A, 0x00, 0x00, 0x00, 0, 0, 0, 0}
	x := uint32(0x2A) ^ 0x3F8A7D2B
	trailer[8] = byte(x)
	trailer[9] = byte(x >> 8)
	trailer[10] = byte(x >> 16)
	trailer[11] = byte(x >> 24)
	return append(out, trailer...)
}

func buildRedLineCFX2() []byte {
	var s []byte
	add := func(x ...[]byte) {
		for _, v := range x {
			s = append(s, v...)
		}
	}
	// ConfuserEx2 generic markers
	add(ascii("ConfusedByAttribute"), ascii("ConfuserEx "), both("Confuser.Core "))
	// RedLine stub surface
	add(both("c74790bd166600f1f665c8ce201776eb"))
	add(ascii("AllWallets"), ascii("RosComNadzor"), ascii("PartsSender"), ascii("FullInfoSender"))
	add(ascii("ConfigReader"), ascii("ConnectionProvider"), ascii("EntityResolver"), ascii("BrEx"))
	add(both("net.tcp://185.220.101.5:1912/main"))
	add(ascii("StringDecrypt"), ascii("FromBase64CharArray"), ascii("ConvertFromUtf32"))
	add(both("keyOff"), both("keyLen"))
	add(ascii("AesGcm256"), ascii("GcmBlockCipher"), ascii("Tables8kGcmMultiplier"), ascii("AesFastEngine"))
	add(ascii("InvalidCipherTextException"), ascii("EnvironmentChecker"))
	add(both("ns1"), both("Authorization"), ascii("ServiceCertificate"))
	add(ascii("MaxNameTableCharCount"), ascii("44567654"))
	// marker-interleave strings
	add(ascii("LEnvironmentogiEnvironmentn DatEnvironmenta"))
	add(ascii("CoCryptographyokieCryptographys"))
	// generic .NET packed bootstrap surface
	add(ascii("ReadBytes"), ascii("add_AssemblyResolve"), ascii("MemoryStream"), ascii("CreateDecryptor"), ascii("ToCharArray"))

	b := NewBuilder(0x014c, false).Subsystem(2).DllChars(0x8140)
	b.Section(".rsrc", s, 0x40000040)
	b.CLI(0x1, "v4.0.30319") // AnyCPU IL-only (CLI() creates .text)
	b.Imports(imp("MSCOREE.DLL", "_CorExeMain"))
	return b.Build()
}

func buildMetaStub() []byte {
	var s []byte
	add := func(x ...[]byte) {
		for _, v := range x {
			s = append(s, v...)
		}
	}
	add(both("2a5583aca2535aad03d3989b4fac929b"))
	add(ascii("FieldRoot13"), ascii("GClass1"), ascii("FieldRootReaderSql"), ascii("Extembus"))
	add(ascii("DeviceMonitor"), ascii("WinApiFile"), ascii("BerkeleyDB"))
	add(both("Announcers"))
	add(both("FV40ACQFNSomHjU6PAMFBjQ9Hh0MAA1dEDglFTwmcBcNOEFdBj0wAxQoBioWAw8RPBkTXSJfLyAuIUJO"))
	add(both("JRQsKS8AISskJhhcIwEnBjIMSxgPODw+LzstPCcncVc="))
	add(both("tdata"), both("Please, crypt file to hide this message"))
	add(ascii("Class3"), ascii("smethod_0"), ascii("smethod_1"), ascii("smethod_2"))
	add(ascii("EventLogEntry"), ascii("TimeGenerated"))
	add(both("chrome-extension_hnfanknocfeofbddgcijnmhnfnkdnaad"))
	add(both("dQw4w9WgXcQ"), both("discord.com/api/v9/users/@me"), both("Coinbase"))
	add(ascii("FromBase64CharArray"), ascii("AesGcm256"))
	add(homoglyphAscii, homoglyphWide)

	b := NewBuilder(0x014c, false).Subsystem(2).DllChars(0x8140)
	b.Section(".rsrc", s, 0x40000040)
	b.CLI(0x3, "v4.0.30319") // 32BITREQUIRED (CLI() creates .text)
	b.Imports(imp("MSCOREE.DLL", "_CorExeMain"))
	return b.Build()
}

func buildACRAmatera() []byte {
	var text []byte
	text = append(text, repeat(110, []byte{0x3D, 0x00, 0x00, 0x00, 0x01, 0x0F, 0x85, 0x00, 0x00, 0x00, 0x00})...)                        // maze1
	text = append(text, repeat(50, []byte{0x3D, 0x00, 0x00, 0x00, 0x02, 0x0F, 0x8F, 0x00, 0x00, 0x00, 0x00})...)                         // maze2
	text = append(text, repeat(45, []byte{0xB8, 0x01, 0x00, 0x00, 0x00, 0xB9, 0x02, 0x00, 0x00, 0x00, 0x0F, 0x44, 0xC0, 0xFF, 0xE1})...) // jump1
	text = append(text, repeat(60, []byte{0xA1, 0x00, 0x10, 0x40, 0x00, 0x33, 0x05, 0x04, 0x30, 0x40, 0x00})...)                         // opaque
	text = append(text, repeat(12, []byte{0x53, 0x5B})...)                                                                               // junk1
	text = append(text, repeat(8, []byte{0xF7, 0xD7, 0xF7, 0xD7})...)                                                                    // junk2
	text = append(text, repeat(12, []byte{0x83, 0xF6, 0x00})...)                                                                         // junk3
	text = append(text, repeat(8, []byte{0x83, 0xEF, 0x00})...)                                                                          // junk4
	text = append(text, repeat(3, []byte{0x09, 0xC8, 0x23, 0xC0, 0x33, 0x09})...)                                                        // xorid
	text = append(text, repeat(6, []byte{0x8B, 0x4C, 0x24, 0x10, 0xBA, 0xFC, 0xD3, 0x16, 0x61, 0xE8, 0x10, 0x00, 0x00, 0x00})...)        // callshape
	// hash constants (kernel32 batch + ntdll Tp batch in one tight block)
	text = append(text, []byte{
		0xFC, 0xD3, 0x16, 0x61, 0x08, 0xF5, 0x7B, 0xE2, 0x60, 0x8B, 0x28, 0x65,
		0x5D, 0x61, 0xA8, 0xFA, 0xAF, 0x72, 0x1E, 0xF8, 0x69, 0x0F, 0xCC, 0x5C,
		0x4D, 0x61, 0xA0, 0xCE,
		0x2E, 0x33, 0xAC, 0x30, 0x2A, 0x01, 0x5F, 0x39, 0xB4, 0xC5, 0xE4, 0x1E,
		0xDD, 0x8F, 0x8B, 0x56, 0xDD, 0x8F, 0x68, 0x56}...)
	// config record ciphers
	text = append(text, []byte{
		0x02, 0x0C, 0x24, 0x90, 0x80, 0x04, 0x24, 0x05,
		0x32, 0x64, 0x24, 0x20, 0x88, 0x64, 0x24, 0x20, 0x80, 0x44, 0x24, 0x20, 0x05,
		0x2A, 0x4C, 0x24, 0x10, 0x90, 0x90, 0x80, 0x44, 0x24, 0x10, 0x11,
		0x66, 0x89, 0x8C, 0x24, 0x66, 0x89, 0xBC, 0x5C}...)
	// stack-string junk: adjacent C7 44 24 stores + massive indirect call inflation
	text = append(text, repeat(22, []byte{0xC7, 0x44, 0x24, 0x10, 0x57, 0x68, 0x65, 0x72})...) // "Wher"
	text = append(text, []byte{0xC7, 0x44, 0x24, 0x20, 0x20, 0x70, 0x61, 0x6E}...)             // " pan"
	text = append(text, []byte{0xC7, 0x44, 0x24, 0x30, 0x74, 0x73, 0x3F, 0x00}...)             // "ts?\0"
	text = append(text, repeat(420, []byte{0xFF, 0x15, 0x10, 0x20, 0x40, 0x00})...)            // IAT call sites

	var rsrc []byte
	addR := func(x ...[]byte) {
		for _, v := range x {
			rsrc = append(rsrc, v...)
		}
	}
	addR(ascii("<paramref name="), ascii("The exception that is thrown when"), ascii("cref=\"T:"))
	addR(ascii("Where are my pants"), ascii("garbage-collected runtime system"), ascii("classic literature, and writing poetry"))
	addR(both("Dole Foods"), both("Neighborhood Support Library"), both("rtorganizations3.dll"))

	b := NewBuilder(0x014c, false).DLL().Subsystem(2).DllChars(0x0060) // ASLR only, no DEP bit
	b.Section(".text", text, 0x60000020)
	b.Section(".gfids2", noise(0x200, 3), 0x40060040)
	b.Section(".rdata2", noise(0x200, 4), 0x40000040)
	b.Section(".tls2", noise(0x200, 6), 0xC0000040)
	b.Section(".rsrc", rsrc, 0x40000040)
	b.ExportNames("Entry", "CsrBindComponentEx@8", "DbgConnectAdapterEx",
		"FltInitializePipelineInfo@12", "LdrNotifyStreamData@4", "PnpReleaseBridgeStatus",
		"RtlAcquireCluster@12", "WppClosePartitionInfo@12", "ZwUnregisterStreamAsync")
	return b.Build()
}

func buildACRCrypter2025() []byte {
	var data []byte
	data = append(data, acrTblA...)
	data = append(data, acrTblB...)
	data = append(data, 0x37, 0x79, 0xE7, 0x9E)                         // xxh1 golden-ratio PRIME1
	data = append(data, 0x77, 0xCA, 0xEB, 0x85, 0x35, 0xAE, 0xB2, 0xC2) // xxh2 primes
	data = append(data, 0x37, 0xA7, 0x8F, 0xBF)                         // seed 0xBF8FA737
	data = append(data, 0x0D, 0xAF, 0xDD, 0x33)                         // VirtualAlloc hash
	data = append(data, 0x5B, 0xE0, 0xF8, 0x37)                         // VirtualFree hash
	data = append(data, 0x67, 0xC6, 0xFC, 0xC3)                         // GetTickCount hash
	data = append(data, both("Okuneva")...)
	data = append(data, noise(1200*1024, 9)...) // high-entropy encrypted payload look

	cert := []byte{0x30, 0x08, 0x30, 0x06, 0x02, 0x04, 0x2A, 0x15, 0x92, 0x7F} // serial 2a15927f

	b := NewBuilder(0x014c, false).Subsystem(2).DllChars(0x0000) // no ASLR/DEP bits
	b.Section(".text", noise(0x800, 21), 0x60000020)
	b.Section(".data", data, 0xC0000040)
	b.Section(".rsrc", both("ACR crypter 2025 - dummy resource"), 0x40000040)
	b.ExportOrdinals(264) // 264 dummy ordinal exports
	b.TLSCallbacks()
	b.CertDER(cert)
	b.Overlay(noise(64*1024, 13))
	return b.Build()
}

func buildAura() []byte {
	var text []byte
	text = append(text, repeat(200, []byte{0x0F, 0x29, 0x44, 0x24, 0x10})...)                   // movaps [rsp+10],xmm0
	text = append(text, repeat(120, []byte{0x0F, 0x29, 0x84, 0x24, 0x00, 0x10, 0x00, 0x00})...) // movaps [rsp+1000],xmm0
	text = append(text, repeat(60, []byte{0x0F, 0x29, 0x04, 0x24})...)                          // movaps [rsp],xmm0
	text = append(text, 0xEF, 0xBE, 0xAD, 0xDE, 0xEF, 0xBE, 0xAD, 0xDE)                         // MurmurHash3 seed 0xDEADBEEF
	text = append(text, 0x51, 0x2D, 0x9E, 0xCC, 0x93, 0x35, 0x87, 0x1B)                         // c1/c2
	text = append(text, 0x45, 0x69, 0xD2, 0x93, 0x35, 0x87, 0x1B)                               // rot
	text = append(text, 0x43, 0x8D, 0x04, 0x92, 0x05, 0x64, 0x6B, 0x54, 0xE6)                   // mix
	text = append(text, 0xDF, 0xB0, 0x08, 0x99, 0x80, 0x56, 0x2C, 0x9D, 0x00, 0x00, 0xC6, 0xEF) // MT constants

	var rdata []byte
	for _, d := range []string{"memaiagent.cfd", "secupd.cfd", "apachesrv.cfd", "calibrated.cfd"} {
		rdata = append(rdata, both(d)...)
	}
	rdata = append(rdata, both("Global\\")...)
	rdata = append(rdata, both("AuraCorp")...)

	b := NewBuilder(0x8664, true).Subsystem(2).DllChars(0x0160)
	b.Section(".text", text, 0x60000020)
	b.Section(".rdata", rdata, 0x40000040)
	b.Section(".data", aesSbox, 0xC0000040)
	b.Imports(
		imp("gdiplus.dll", "GdipStartup"),
		imp("kernel32.dll", "LoadLibraryA", "GetProcAddress", "IsDebuggerPresent"),
	)
	return b.Build()
}

func buildTieIOC() []byte {
	var s []byte
	s = append(s, ascii("websalat.top")...)                                               // Salat C2 (1/2)
	s = append(s, ascii("webrat.top")...)                                                 // Salat C2 (2/2)
	s = append(s, ascii("LDrx1ePUV27Zt8tq2S14")...)                                       // ConfigBlob $salt (1/2)
	s = append(s, ascii("biba")...)                                                       // ConfigBlob $biba (2/2)
	s = append(s, ascii("dl.stacknode.cc")...)                                            // ACR C2 (both suite files)
	s = append(s, both("memaiagent.cfd")...)                                              // Aura C2
	s = append(s, 0xDF, 0xB0, 0x08, 0x99, 0x80, 0x56, 0x2C, 0x9D, 0x00, 0x00, 0xC6, 0xEF) // Aura mutex PRNG

	b := NewBuilder(0x014c, false).Subsystem(2).DllChars(0x0140)
	b.Section(".text", noise(0x400, 17), 0x60000020)
	b.Section(".rdata", s, 0x40000040)
	b.Section(".data", []byte{}, 0xC0000040)
	return b.Build()
}

func dumpInfo(name string, data []byte) {
	fmt.Printf("  %-32s %8d bytes\n", name, len(data))
}
