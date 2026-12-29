//go:build ci_invariant

package main

import (
	"os"
	"strings"
	"testing"
)

// The start origin crosses three package boundaries on its way to the mailer,
// and this adapter is the one that lives in main. A dropped field here is
// invisible to the auth and recovery tests on either side: the proof is still
// sent, the token still redeems, and the mail opens the wrong app's connect
// screen. Check the wiring where it cannot be expressed as a behaviour test
// without standing up a full recovery.Service.
func TestTheSocialLinkAdapterForwardsTheStartOrigin(t *testing.T) {
	source, err := os.ReadFile("social_link_adapter.go")
	if err != nil {
		t.Fatalf("reading social_link_adapter.go: %v", err)
	}
	text := string(source)

	const signature = "func (a socialLinkProof) SendSocialLinkProof"
	at := strings.Index(text, signature)
	if at < 0 {
		t.Fatalf("social_link_adapter.go has no %s", signature)
	}
	body := text[at:]
	if !strings.Contains(body, "Origin:") || !strings.Contains(body, "in.Origin") {
		t.Error("socialLinkProof.SendSocialLinkProof does not forward in.Origin to " +
			"recovery.MintSocialLinkInput. A social-link proof sent from kawibot.com " +
			"would then open the global anywaye.com connect screen configured in " +
			"SOCIAL_LINK_TEMPLATE.")
	}
}
