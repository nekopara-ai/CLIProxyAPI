package fingerprint

import (
	"fmt"

	"github.com/Ikaleio/dubias/sdk/go"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
)

// A detector supplies challenges and scores their answers. The monitor remains
// the only owner of credential selection, upstream dispatch, budget and routing.
type detector interface {
	HasModel(string) bool
	challenges() ([]lmfpd.Challenge, error)
	analyze([]Answer) (Classification, error)
}

func loadDetector(c config.FingerprintConfig) (detector, error) {
	switch c.Engine {
	case "", config.FingerprintEngineModelTrace:
		return LoadBank(c.BankFile)
	case config.FingerprintEngineDubias:
		if c.BankFile == "" {
			return loadDubias()
		}
	}
	return nil, fmt.Errorf("invalid fingerprint engine configuration")
}

func (b *Bank) challenges() ([]lmfpd.Challenge, error) {
	out := make([]lmfpd.Challenge, len(Prompts))
	for i, prompt := range Prompts {
		out[i] = lmfpd.Challenge{Prompt: prompt, ExpectedCount: ExpectedCounts[i]}
	}
	return out, nil
}

func (b *Bank) analyze(answers []Answer) (Classification, error) {
	return b.Classify(answers), nil
}
