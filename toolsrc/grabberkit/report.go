package grabberkit

// Extractor output contract glue (EXTRACTOR_SPEC.md §3): every family
// extractor builds its report struct, emits it as
// <Family>_extractor_output.json in the CWD and prints the
// KSEXTRACT:JSONFILE:<path> marker. This file keeps the contract in one
// place so extractor mains stay thin.

import (
        "encoding/json"
        "fmt"
        "os"
        "strings"
)

// Report is the common JSON envelope every extractor emits. Family code
// fills the fields it has; JSON omits empties.
type Report struct {
        Tool        string `json:"tool"`
        Version     string `json:"version"`
        Input       Input  `json:"input"`
        Family      string `json:"family"`
        Identified  bool   `json:"identified"`
        Variant     string `json:"variant,omitempty"`
        Components  []Comp `json:"components,omitempty"`
        Config      map[string]any `json:"config,omitempty"`
        ConfigNotes string `json:"config_notes,omitempty"`
        Crypto      []CryptoInfo `json:"crypto,omitempty"`
        Iocs        *Iocs  `json:"iocs,omitempty"`
        Artifacts   []Artifact `json:"artifacts,omitempty"`
        Notes       string `json:"notes,omitempty"`
}

type Input struct {
        Path   string `json:"path"`
        Size   int64  `json:"size"`
        Sha256 string `json:"sha256"`
}

type Comp struct {
        Type    string `json:"type"`
        Version string `json:"version,omitempty"`
        Detail  string `json:"detail"`
}

type CryptoInfo struct {
        Scheme    string `json:"scheme,omitempty"`
        KDF       string `json:"kdf,omitempty"`
        KeyHex    string `json:"key_hex,omitempty"`
        IVHex     string `json:"iv_hex,omitempty"`
        Notes     string `json:"notes,omitempty"`
}

type Iocs struct {
        DiscordWebhooks []string `json:"discord_webhooks,omitempty"`
        TelegramTokens []string `json:"telegram_tokens,omitempty"`
        TelegramChats  []string `json:"telegram_chats,omitempty"`
        C2              []string `json:"c2,omitempty"`
        Gates           []string `json:"gates,omitempty"`
        BtcWallets      []string `json:"btc_wallets,omitempty"`
        EthWallets      []string `json:"eth_wallets,omitempty"`
        Other           []string `json:"other,omitempty"`
}

type Artifact struct {
        Kind     string `json:"kind,omitempty"`
        Path     string `json:"path,omitempty"`
        Detail   string `json:"detail,omitempty"`
}

// NewReport scaffolds a report for the extractor binary named family.
func NewReport(family, version, path string, data []byte) *Report {
        return &Report{
                Tool:    family + "Extractor",
                Version: version,
                Input: Input{
                        Path:   path,
                        Size:   int64(len(data)),
                        Sha256: Sha256Hex(data),
                },
                Family:    family,
                Identified: false,
                Config:    map[string]any{},
                Iocs:      &Iocs{},
        }
}

// AddIoc routes a value into the right IOC bucket by pattern.
func (r *Report) AddIoc(v string) {
        i := r.Iocs
        if i == nil {
                i = &Iocs{}
                r.Iocs = i
        }
        switch {
        case strings.Contains(v, "discord.com/api/webhooks"),
                strings.Contains(v, "discordapp.com/api/webhooks"):
                i.DiscordWebhooks = append(i.DiscordWebhooks, v)
        case IsTelegramToken(v):
                i.TelegramTokens = append(i.TelegramTokens, v)
        case IsTelegramChatID(v):
                i.TelegramChats = append(i.TelegramChats, v)
        case strings.HasPrefix(v, "bc1") || (len(v) >= 26 && len(v) <= 35 && strings.HasPrefix(v, "1")):
                i.BtcWallets = append(i.BtcWallets, v)
        case strings.HasPrefix(v, "0x") && len(v) == 42:
                i.EthWallets = append(i.EthWallets, v)
        case strings.Contains(v, "://"):
                i.Gates = append(i.Gates, v)
        default:
                if v != "" {
                        i.Other = append(i.Other, v)
                }
        }
}

// Emit writes <family>_extractor_output.json to the CWD and prints the
// marker line. Returns the artifact path.
func (r *Report) Emit() (string, error) {
        name := strings.ReplaceAll(r.Family, " ", "") + "_extractor_output.json"
        blob, err := json.MarshalIndent(r, "", "  ")
        if err != nil {
                return "", err
        }
        if err := os.WriteFile(name, blob, 0o644); err != nil {
                return "", err
        }
        fmt.Printf("KSEXTRACT:JSONFILE:%s\n", name)
        return name, nil
}

// EmitChecked writes the report and returns the write error (if any).
func (r *Report) EmitChecked() error {
        _, err := r.Emit()
        return err
}

// -------------------------------------------------------------- patterns --

// IsTelegramToken matches the bot-token shape <digits>:'<35 alnum>'.
func IsTelegramToken(s string) bool {
        parts := strings.SplitN(s, ":", 2)
        if len(parts) != 2 || len(parts[0]) < 5 || len(parts[0]) > 12 {
                return false
        }
        for _, c := range parts[0] {
                if c < '0' || c > '9' {
                        return false
                }
        }
        if len(parts[1]) < 30 || len(parts[1]) > 45 {
                return false
        }
        for _, c := range parts[1] {
                if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
                        return false
                }
        }
        return true
}

// IsTelegramChatID matches -?\d{6,}.
func IsTelegramChatID(s string) bool {
        if s == "" {
                return false
        }
        i := 0
        if s[0] == '-' {
                i = 1
        }
        if len(s)-i < 6 || len(s)-i > 15 {
                return false
        }
        for ; i < len(s); i++ {
                if s[i] < '0' || s[i] > '9' {
                        return false
                }
        }
        return true
}

// IsDiscordWebhook reports whether s is a discord webhook URL.
func IsDiscordWebhook(s string) bool {
        return strings.Contains(s, "discord.com/api/webhooks/") ||
                strings.Contains(s, "discordapp.com/api/webhooks/")
}

// IsHTTPURL reports http(s) URLs.
func IsHTTPURL(s string) bool {
        return strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://")
}

// Interesting filters a string set down to config-relevant values
// (webhooks, tokens, chat ids, URLs, wallets, mutexes-with-suffix,
// base64 blobs above 24 chars).
func Interesting(ss []string) []string {
        var out []string
        seen := map[string]bool{}
        for _, s := range ss {
                s = strings.TrimSpace(s)
                if s == "" || seen[s] || len(s) < 6 || len(s) > 512 {
                        continue
                }
                if IsDiscordWebhook(s) || IsTelegramToken(s) || IsTelegramChatID(s) ||
                        IsHTTPURL(s) || strings.HasPrefix(s, "bc1") ||
                        (strings.HasPrefix(s, "0x") && len(s) == 42) ||
                        LooksBase64(s) && len(s) >= 24 {
                        seen[s] = true
                        out = append(out, s)
                }
        }
        return out
}
