package fingerprint

import (
	"strings"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
)

func decisionMode(p config.FingerprintPolicy) string {
	if p.DecisionMode == nil {
		return config.FingerprintDecisionExact
	}
	mode := strings.ToLower(strings.TrimSpace(*p.DecisionMode))
	if mode == "" {
		return config.FingerprintDecisionExact
	}
	return mode
}

func isLunaPrediction(model string) bool {
	return strings.Contains(strings.ToLower(strings.TrimSpace(model)), "luna")
}

// requiresConfidence reports whether a below-threshold probability withholds the
// verdict. reject-luna only screens out Luna, and closely related models split the
// probability between them, so a non-Luna prediction passes at any probability.
func requiresConfidence(p config.FingerprintPolicy, prediction string) bool {
	return decisionMode(p) != config.FingerprintDecisionRejectLuna ||
		strings.TrimSpace(prediction) == "" || isLunaPrediction(prediction)
}

func acceptsPrediction(p config.FingerprintPolicy, expected, prediction string) (bool, string) {
	if strings.TrimSpace(prediction) == "" {
		return false, "fingerprint_unverified"
	}
	if decisionMode(p) == config.FingerprintDecisionRejectLuna {
		if isLunaPrediction(prediction) {
			return false, "luna_model_detected"
		}
		return true, ""
	}
	return prediction == expected, ""
}
