// Package report defines the structured JSON report written with
// --json-out (spec section 5) so batch/CI runs can consume results.
package report

// Report is the full KillStealers run record.
type Report struct {
	ToolVersion string `json:"tool_version"`
	StartedUTC  string `json:"started_utc"`
	FinishedUTC string `json:"finished_utc"`
	InputPath   string `json:"input_path"`
	WorkingPath string `json:"working_path"`

	Hashes Hashes `json:"hashes"`

	Language LanguageInfo `json:"language"`
	Entropy  EntropyInfo  `json:"entropy"`
	Flags    []string     `json:"flags"`
	Cert     CertInfo     `json:"cert"`

	DIE       DIEInfo      `json:"die"`
	Generic   GenericInfo  `json:"generic"`
	Unpacking []UnpackStep `json:"unpacking"`

	Families FamiliesInfo `json:"families"`

	Extractor      *ExtractorRun `json:"extractor"`
	Classification string        `json:"classification"`
}

type Hashes struct {
	MD5     string `json:"md5"`
	SHA1    string `json:"sha1"`
	SHA256  string `json:"sha256"`
	ImpHash string `json:"imphash"`
}

type LanguageInfo struct {
	Name       string `json:"name"`
	Detail     string `json:"detail"`
	Confidence string `json:"confidence"`
}

type EntropyInfo struct {
	File     float64          `json:"file"`
	Sections []SectionEntropy `json:"sections"`
}

type SectionEntropy struct {
	Name    string  `json:"name"`
	Entropy float64 `json:"entropy"`
}

type CertInfo struct {
	Signed       bool   `json:"signed"`
	Thumbprint   string `json:"thumbprint,omitempty"`
	Serial       string `json:"serial,omitempty"`
	BlocklistHit string `json:"blocklist_hit,omitempty"`
}

type DIEInfo struct {
	Available bool   `json:"available"`
	Raw       string `json:"raw,omitempty"`
	Note      string `json:"note,omitempty"`
}

type GenericMatch struct {
	Rule string            `json:"rule"`
	File string            `json:"file"`
	Meta map[string]string `json:"meta,omitempty"`
}

type GenericInfo struct {
	Matches []GenericMatch `json:"matches"`
	Errors  []string       `json:"errors,omitempty"`
}

type UnpackStep struct {
	Step         int      `json:"step"`
	Rule         string   `json:"rule"`
	Tool         string   `json:"tool"`
	Args         []string `json:"args"`
	ExitCode     int      `json:"exit_code"`
	TimedOut     bool     `json:"timed_out"`
	DurationMS   int64    `json:"duration_ms"`
	OutputPath   string   `json:"output_path,omitempty"`
	OutputSHA256 string   `json:"output_sha256,omitempty"`
}

type FamilyScoreInfo struct {
	Family   string   `json:"family"`
	Score    int      `json:"score"`
	Priority int      `json:"priority"`
	Rules    []string `json:"rules"`
	Suites   []string `json:"suites"`
}

type FamiliesInfo struct {
	Scores   []FamilyScoreInfo `json:"scores"`
	Winner   string            `json:"winner,omitempty"`
	Ties     []string          `json:"ties,omitempty"`
	MinScore int               `json:"min_score"`
}

type ExtractorRun struct {
	Family   string   `json:"family"`
	Path     string   `json:"path"`
	ExitCode int      `json:"exit_code"`
	TimedOut bool     `json:"timed_out"`
	Stdout   string   `json:"stdout"`
	Files    []string `json:"files,omitempty"`
}
