package fingerprint

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/Ikaleio/dubias/sdk/go"
	"github.com/MoeForge/moego/ojson"
	"github.com/klauspost/compress/zstd"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
)

// The release pins both the SDK and its matching website data. No background
// refresh, HTTP client or SDK credential is needed for offline scoring.
const (
	dubiasVersion   = "3910a6041914fdcee18b55bbd7e210a1d59164087365d81e934023549a8b0a82"
	dubiasBundleSHA = "2a21b5f395e41fdcc8926a0f53c63d7925e930b6a3de255b8ee845febe1d980b"
	dubiasRevision  = "dubias/v0.4.0/" + dubiasVersion
)

//go:embed data/dubias/bundle.json
var dubiasManifest []byte

//go:embed data/dubias/shared_detector.bin.zst
var dubiasCompressed []byte

type dubiasDetector struct {
	sdk    *lmfpd.Detector
	models map[string]bool
}

var (
	dubiasMu     sync.Mutex
	dubiasShared *dubiasDetector
)

// The SDK supports concurrent analysis. Only cache a successful load so that
// transient local storage failures can recover on the next scheduled attempt.
func loadDubias() (*dubiasDetector, error) {
	dubiasMu.Lock()
	defer dubiasMu.Unlock()
	if dubiasShared == nil {
		d, err := decodeDubias(dubiasManifest, dubiasCompressed)
		if err != nil {
			return nil, err
		}
		dubiasShared = d
	}
	return dubiasShared, nil
}

func decodeDubias(manifest, compressed []byte) (*dubiasDetector, error) {
	if fmt.Sprintf("%x", sha256.Sum256(manifest)) != dubiasBundleSHA ||
		ojson.GetBytes(manifest, "files.shared_detector\\.bin.sha256").String() != dubiasVersion {
		return nil, fmt.Errorf("fingerprint: invalid Dubias manifest")
	}
	decoder, err := zstd.NewReader(nil, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(32<<20))
	if err != nil {
		return nil, fmt.Errorf("fingerprint: create Dubias decoder: %w", err)
	}
	defer decoder.Close()
	raw, err := decoder.DecodeAll(compressed, nil)
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(raw)) != dubiasVersion {
		return nil, fmt.Errorf("fingerprint: invalid Dubias detector")
	}
	// The Go SDK's offline loader accepts a directory. The bundle includes
	// all the bank metadata the SDK reads. Use a private temporary directory
	// only for this load and never write prompts or replies to it.
	dir, err := os.MkdirTemp("", "cpa-dubias-*")
	if err != nil {
		return nil, fmt.Errorf("fingerprint: prepare Dubias directory: %w", err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	for name, data := range map[string][]byte{"unified_bank.json": manifest, "shared_detector.bin": raw} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			return nil, fmt.Errorf("fingerprint: prepare Dubias data: %w", err)
		}
	}
	local, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("fingerprint: resolve Dubias directory: %w", err)
	}
	sdk, err := lmfpd.Load(context.Background(), lmfpd.LoadOptions{Sources: []string{local}})
	if err != nil {
		return nil, fmt.Errorf("fingerprint: load Dubias data: %w", err)
	}
	models := make(map[string]bool)
	for _, model := range ojson.GetBytes(manifest, "models").Array() {
		models[model.Get("id").String()] = true
	}
	return &dubiasDetector{sdk: sdk, models: models}, nil
}

func (d *dubiasDetector) HasModel(model string) bool { return d.models[model] }

func (d *dubiasDetector) challenges() ([]lmfpd.Challenge, error) {
	return lmfpd.GenerateChallenges(len(Prompts))
}

func (d *dubiasDetector) analyze(answers []Answer) (Classification, error) {
	out := Classification{Engine: config.FingerprintEngineDubias, BankVersion: dubiasVersion}
	if len(answers) == 0 {
		return out, nil
	}
	inputs := make([]lmfpd.Output, len(answers))
	for i, a := range answers {
		inputs[i] = lmfpd.Output{Text: a.Text, ExpectedCount: a.ExpectedCount}
	}
	// Strict mode retains the complete-sample gate even for per-question
	// validation. Never expose partial ranks or invent missing probabilities.
	a, err := d.sdk.Analyze(inputs, true)
	if err != nil {
		return out, fmt.Errorf("fingerprint: analyze Dubias replies: %w", err)
	}
	out.Decision, out.UsedOutputs = a.Decision, a.UsedOutputs
	for _, diag := range a.Diagnostics {
		out.ParsedNumbers = append(out.ParsedNumbers, diag.ParsedNumbers)
	}
	if a.Decision != "scored" || a.UsedOutputs != 3 || a.ProbabilityStatus != "reference_calibrated" || a.Probability == nil {
		return out, nil
	}
	out.Prediction, out.Probability = a.Prediction, a.Probability
	for _, candidate := range a.Results {
		if candidate.Probability == nil {
			return out, fmt.Errorf("fingerprint: missing Dubias candidate probability")
		}
		out.Candidates = append(out.Candidates, Candidate{Model: candidate.Model, Probability: *candidate.Probability})
	}
	return out, nil
}
