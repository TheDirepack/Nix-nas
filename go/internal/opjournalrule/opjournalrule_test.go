package opjournalrule

import "testing"

func TestDecide(t *testing.T) {
	tests := []struct {
		name                                                           string
		present, finished, schemaOK, workflowOK, fingerprintOK, manual bool
		want                                                           Open
	}{
		{"no journal", false, false, false, false, false, false, OpenCreate},
		{"finished replaced", true, true, true, false, false, false, OpenCreate},
		{"finished of unknown schema", true, true, false, true, true, false, OpenRefuseSchema},
		{"different schema", true, false, false, true, true, false, OpenRefuseForeign},
		{"different workflow", true, false, true, false, true, false, OpenRefuseForeign},
		{"different fingerprint", true, false, true, true, false, false, OpenRefuseDiffers},
		{"foreign wins over fingerprint", true, false, true, false, false, false, OpenRefuseForeign},
		{"manual recovery", true, false, true, true, true, true, OpenRefuseManual},
		{"fingerprint wins over manual", true, false, true, true, false, true, OpenRefuseDiffers},
		{"resume", true, false, true, true, true, false, OpenResume},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := Decide(tc.present, tc.finished, tc.schemaOK, tc.workflowOK, tc.fingerprintOK, tc.manual); got != tc.want {
				t.Fatalf("Decide = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestDecideAcknowledge(t *testing.T) {
	tests := []struct {
		name                                    string
		present, schemaOK, workflowOK, awaiting bool
		want                                    Acknowledge
	}{
		{"missing", false, true, true, true, AcknowledgeMissing},
		{"other workflow", true, true, false, true, AcknowledgeForeign},
		{"other schema", true, false, true, true, AcknowledgeForeign},
		{"not awaiting", true, true, true, false, AcknowledgeNotAwaiting},
		{"allowed", true, true, true, true, AcknowledgeAllowed},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := DecideAcknowledge(tc.present, tc.schemaOK, tc.workflowOK, tc.awaiting); got != tc.want {
				t.Fatalf("DecideAcknowledge = %v, want %v", got, tc.want)
			}
		})
	}
}
