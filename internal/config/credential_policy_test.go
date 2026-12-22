package config

import (
	"gopkg.in/yaml.v3"
	"testing"
)

func TestCredentialPolicyConfiguration(t *testing.T) {
	var c Config
	err := yaml.Unmarshal([]byte("fingerprint:\n  enabled: false\n  models: [gpt-6-sol]\n  cooldown-seconds: 120\ncredential-policies:\n  a.json:\n    timezone-override: ''\n    fingerprint:\n      interval-seconds: 300\n"), &c)
	if err != nil {
		t.Fatal(err)
	}
	if err = c.ValidateCredentialPolicies(); err != nil {
		t.Fatal(err)
	}
	if c.CredentialPolicies["a.json"].Timezone == nil || *c.CredentialPolicies["a.json"].Timezone != "" {
		t.Fatal("off lost")
	}
	if c.Fingerprint.Enabled == nil || *c.Fingerprint.Enabled {
		t.Fatal("off lost")
	}
}
func TestCredentialPolicyRejectInvalid(t *testing.T) {
	for _, raw := range []string{"fingerprint: {models: []}", "fingerprint: {confidence: 0}", "fingerprint: {interval-seconds: 0}", "credential-policies: {a: {timezone-override: Mars/Test}}"} {
		var c Config
		if err := yaml.Unmarshal([]byte(raw), &c); err != nil {
			t.Fatal(err)
		}
		if c.ValidateCredentialPolicies() == nil {
			t.Fatal(raw)
		}
	}
}

func TestFingerprintDecisionModeInheritance(t *testing.T) {
	p := DefaultFingerprintPolicy()
	if p.DecisionMode == nil || *p.DecisionMode != FingerprintDecisionRejectLuna {
		t.Fatal("missing reject-luna default")
	}
	for _, mode := range []string{FingerprintDecisionExact, FingerprintDecisionRejectLuna, "invalid", ""} {
		override := FingerprintPolicy{DecisionMode: &mode}
		merged := MergeFingerprintPolicy(p, override)
		valid := mode == FingerprintDecisionExact || mode == FingerprintDecisionRejectLuna
		if *merged.DecisionMode != mode || (merged.Validate() == nil) != valid {
			t.Fatal(mode)
		}
	}
}

func TestFingerprintEngineConfigV8(t *testing.T) {
	for _, tc := range []struct {
		fields string
		valid  bool
	}{
		{"engine: dubias", true},
		{"engine: modeltrace, bank-file: bank.json", true},
		{"engine: dubias, bank-file: bank.json", false},
		{"engine: unknown", false},
	} {
		cfg, err := ParseConfigBytes([]byte("config-version: 8\ncredentials:\n  fingerprint: {enabled: true, " + tc.fields + "}\n"))
		if (err == nil) != tc.valid || (err == nil && cfg.Fingerprint.Engine == "") {
			t.Fatalf("fingerprint configuration %q, err=%v", tc.fields, err)
		}
	}
}
