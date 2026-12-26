package dmarc

import (
	"reflect"
	"testing"
	"time"
)

func intPtr(i int) *int {
	return &i
}

func TestParse(t *testing.T) {
	for _, test := range []struct {
		txt string
		rec Record
	}{
		{
			"v=DMARC1; p=none",
			Record{Policy: PolicyNone},
		},
		{
			"v=DMARC1;p=quarantine;sp=reject;adkim=s;aspf=s;fo=1:d:s;pct=42;rf=afrf;ri=3600;" +
				"rua=mailto:a@example.org,mailto:b@example.org!10m;ruf=mailto:c@example.org;",
			Record{
				DKIMAlignment:      AlignmentStrict,
				SPFAlignment:       AlignmentStrict,
				FailureOptions:     FailureAny | FailureDKIM | FailureSPF,
				Policy:             PolicyQuarantine,
				Percent:            intPtr(42),
				ReportFormat:       []ReportFormat{ReportFormatAFRF},
				ReportInterval:     time.Hour,
				ReportURIAggregate: []string{"mailto:a@example.org", "mailto:b@example.org!10m"},
				ReportURIFailure:   []string{"mailto:c@example.org"},
				SubdomainPolicy:    PolicyReject,
			},
		},
		{
			"v=DMARC1; p=reject; adkim=r; aspf=r; fo=0; pct=0; x=unknown; rua=mailto:a@example.org , mailto:b@example.org",
			Record{
				FailureOptions:     FailureAll,
				Policy:             PolicyReject,
				Percent:            intPtr(0),
				ReportURIAggregate: []string{"mailto:a@example.org", "mailto:b@example.org"},
			},
		},
	} {
		expectRecord(t, test.txt, test.rec)
	}
}

func expectRecord(t *testing.T, txt string, want Record) {
	t.Helper()

	if want.DKIMAlignment == "" {
		want.DKIMAlignment = AlignmentRelaxed
	}
	if want.SPFAlignment == "" {
		want.SPFAlignment = AlignmentRelaxed
	}

	rec, err := Parse(txt)
	if err != nil {
		t.Errorf("Expected no error when parsing %q, got: %v", txt, err)
	} else if !reflect.DeepEqual(rec, &want) {
		t.Errorf("Expected record %q to be\n%+v\n but got\n%+v", txt, &want, rec)
	}
}
