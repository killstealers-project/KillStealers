// ByteToolsExtractor — KillStealers family extractor for the ByteTools
// Token Stealer kit ("Token Stealer v1.1", "Powered by ByteTools", part of
// the ByteTools Discord Raider toolkit).
//
// KillStealers extractor contract (EXTRACTOR_SPEC.md §3):
//
//	argv[1] = working sample path; stdout = [ByteTools] progress lines;
//	ByteTools_extractor_output.json written to the CWD and announced with
//	KSEXTRACT:JSONFILE:<path>; exit 0 = ran to completion (even when the
//	sample is not this family); non-zero only for operational failures.
//
// Config storage (from the v0.3 analysis, work/analysis/bytetools): a single
// operator value — the Discord webhook URL — patched by the builder lib
// RaidAPI.dll with Mono.Cecil into the static string field of class
// StealerBin.API inside the stub template GetToken.bin (namespace
// StealerBin). The template ships the field empty; a shipped victim exe
// carries the webhook as an initialized #US literal. No crypto anywhere in
// the family.
//
// The sample is parsed statically, never executed. No network. No writes
// outside the CWD JSON artifact.
package main

import (
	"fmt"
	"os"
	"strings"

	"killstealers/toolsrc/grabberkit"
)

const (
	toolVersion = "1.0.0"
	familyLabel = "ByteTools"
)

// Family-specific identification markers (analysis anchors.json).
const (
	mPowered    = "Powered by ByteTools"
	mTokenSteal = "Token Stealer v1.1"
	mAvatarURL  = "http://acurartm.bplaced.net/Bilder/Bytetools_Logo.png"
	mInvite     = "https://discordapp.com/api/v6/invite/jjPsxg"
	mGUID       = "90059c37-1320-41a4-b58d-2b75a9850d2f"
	mMFAToken   = `mfa\.[\w-]{84}`
	mTSC        = "ByteToolsTSC"
	mGetToken   = "GetToken.bin"
	mStealerBin = "StealerBin"
	mCantCreate = "Cant create .exe"
	mWebHookPh  = "WebHook Here"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "[ByteTools] usage: bytetoolsextractor <sample-path>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "[ByteTools] operational failure: %v\n", err)
		os.Exit(1)
	}
}

func run(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	rep := grabberkit.NewReport(familyLabel, toolVersion, path, data)
	fmt.Printf("[ByteTools] analyzing %s (%d bytes)\n", path, len(data))

	if len(data) < 2 || data[0] != 'M' || data[1] != 'Z' {
		fmt.Println("[ByteTools] not a PE file; nothing to do")
		return rep.EmitChecked()
	}

	// ---- identification gate (family-specific markers only) ----
	wide := func(s string) bool { return len(grabberkit.FindWide(data, s)) > 0 }
	asc := func(s string) bool { return len(grabberkit.FindASCII(data, s)) > 0 }

	stubMarkers := wide(mPowered) || wide(mTokenSteal) || wide(mAvatarURL)
	builderMarkers := asc(mTSC) || wide(mTSC) ||
		(wide(mGetToken) && (wide(mCantCreate) || asc("field_name") || asc(mStealerBin)))
	if !stubMarkers && !builderMarkers {
		fmt.Println("[ByteTools] no ByteTools markers (Powered by ByteTools / Token Stealer v1.1 / acurartm.bplaced.net / ByteToolsTSC / GetToken.bin+RaidAPI); not this family")
		return rep.EmitChecked()
	}
	rep.Identified = true

	fields := map[string]string{}
	var placeholders []string

	if stubMarkers {
		extractStub(rep, fields, &placeholders, data)
	} else {
		extractBuilder(rep, fields, &placeholders, data)
	}

	rep.Config["fields"] = fields
	if len(placeholders) > 0 {
		rep.Config["placeholder_fields"] = placeholders
	}
	fmt.Printf("[ByteTools] identified=true variant=%s fields=%d iocs=%d\n",
		rep.Variant, len(fields), countIocs(rep.Iocs))
	return rep.EmitChecked()
}

// extractStub handles the shipped victim artifact (GetToken.bin template or
// a Cecil-patched operator build): webhook read from the #US heap.
func extractStub(rep *grabberkit.Report, fields map[string]string, placeholders *[]string, data []byte) {
	pe, err := grabberkit.NewPEFile(data)
	if err != nil || !pe.IsDotNet() {
		fmt.Println("[ByteTools] stub markers present but not a parseable .NET PE")
		return
	}
	meta, err := grabberkit.CLIMetadata(pe)
	if err != nil {
		fmt.Printf("[ByteTools] %v\n", err)
		return
	}
	rep.Components = append(rep.Components, grabberkit.Comp{
		Type:    "stub",
		Version: "v1.1",
		Detail:  "StealerBin token stealer: Discord App/Chrome/Opera/OperaGX/Firefox leveldb tokens -> webhook",
	})

	var usTexts []string
	if us, ok := meta.Stream("#US"); ok {
		for _, s := range grabberkit.DualWalkUS(us) {
			usTexts = append(usTexts, s.Text)
		}
	}

	// webhook: the single operator value (Cecil-patched static string of
	// StealerBin.API; template ships it empty).
	for _, s := range usTexts {
		if grabberkit.IsDiscordWebhook(s) {
			fields["webhook"] = s
			rep.AddIoc(s)
			break
		}
	}
	if _, ok := fields["webhook"]; !ok {
		rep.Variant = "unbuilt_stub_template"
		fields["webhook"] = ""
		*placeholders = append(*placeholders, "webhook (empty in template; RaidAPI/Mono.Cecil patches it from the builder's WebHookTxt)")
		rep.ConfigNotes = "unbuilt stub template: StealerBin.API webhook field empty; builder ByteToolsTSC + RaidAPI.dll patch it via Mono.Cecil at build time"
	} else {
		rep.Variant = "built_sample"
		rep.ConfigNotes = "operator webhook recovered from the StealerBin.API static string (plain plaintext — no crypto in this family)"
	}

	// family constants as IOCs (invite endpoint / brand avatar / GUID)
	for _, s := range usTexts {
		switch {
		case strings.HasPrefix(s, "https://discordapp.com/api/v6/invite/"):
			rep.AddIoc(s)
		case s == mAvatarURL:
			rep.AddIoc(s)
		case s == mGUID:
			rep.AddIoc(s)
		}
	}

	// corroborating stub features (token regexes)
	var hasMFA, hasTokenRe bool
	for _, s := range usTexts {
		if s == mMFAToken {
			hasMFA = true
		}
		if strings.HasPrefix(s, `[\\w-]{24}`) || strings.Contains(s, `{24}\\.[\\w-]{6}\\.[\\w-]{27}`) {
			hasTokenRe = true
		}
	}
	if hasMFA || hasTokenRe {
		rep.Components = append(rep.Components, grabberkit.Comp{
			Type:   "token-regex",
			Detail: "leveldb token regexes ([\\w-]{24}\\.[\\w-]{6}\\.[\\w-]{27}, mfa\\.[\\w-]{84})",
		})
	}
	rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
		Scheme: "none",
		Notes:  "no crypto in this family (plaintext webhook field; tokens are plaintext leveldb strings)",
	})
	fmt.Printf("[ByteTools] stub #US: %d strings; webhook=%q\n", len(usTexts), fields["webhook"])
}

// extractBuilder handles builder-side artifacts (ByteToolsTSC.exe UI and
// the RaidAPI.dll Mono.Cecil patcher lib).
func extractBuilder(rep *grabberkit.Report, fields map[string]string, placeholders *[]string, data []byte) {
	wide := func(s string) bool { return len(grabberkit.FindWide(data, s)) > 0 }
	asc := func(s string) bool { return len(grabberkit.FindASCII(data, s)) > 0 }

	switch {
	case wide(mGetToken) && (wide(mCantCreate) || asc("field_name") || asc(mStealerBin)):
		rep.Components = append(rep.Components, grabberkit.Comp{
			Type:   "patcher-lib",
			Detail: "RaidAPI.dll: Mono.Cecil assembly rewriter — reads GetToken.bin, sets the StealerBin.API static string field (field_name/field_value) from the operator webhook, writes the .exe",
		})
		fields["stub_template"] = mGetToken
		fields["patched_class"] = "StealerBin.API"
		if wide(mCantCreate) {
			fields["write_error"] = mCantCreate
		}
	default:
		rep.Components = append(rep.Components, grabberkit.Comp{
			Type:    "builder",
			Version: "v1.1 (TSC)",
			Detail:  "ByteToolsTSC.exe 'DISCORD TOKEN STEALER' WinForms builder: WebHookTxt -> CREATE TOKEN STEALER",
		})
	}
	if wide(mWebHookPh) {
		*placeholders = append(*placeholders, mWebHookPh)
		fields["webhook_placeholder"] = mWebHookPh
	}
	rep.Variant = "builder"
	rep.ConfigNotes = "builder-side artifact: webhook taken from the builder UI at build time and patched into the stub by RaidAPI/Mono.Cecil; no operator value present"
	rep.Crypto = append(rep.Crypto, grabberkit.CryptoInfo{
		Scheme: "none",
		Notes:  "no crypto in this family (plaintext field patch)",
	})
}

func countIocs(i *grabberkit.Iocs) int {
	if i == nil {
		return 0
	}
	return len(i.DiscordWebhooks) + len(i.TelegramTokens) + len(i.TelegramChats) +
		len(i.C2) + len(i.Gates) + len(i.BtcWallets) + len(i.EthWallets) + len(i.Other)
}
