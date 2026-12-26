// Package dmarc implements DMARC as specified in RFC 9989.
package dmarc

import (
	"time"
)

type AlignmentMode string

const (
	AlignmentStrict  AlignmentMode = "s"
	AlignmentRelaxed               = "r"
)

type FailureOptions int

const (
	FailureAll  FailureOptions = 1 << iota // "0"
	FailureAny                             // "1"
	FailureDKIM                            // "d"
	FailureSPF                             // "s"
)

type Policy string

const (
	PolicyNone       Policy = "none"
	PolicyQuarantine        = "quarantine"
	PolicyReject            = "reject"
)

// PublicSuffix tells whether the subdomains of a domain belong to independent
// organizations, like the ones of "co.uk".
type PublicSuffix string

const (
	PublicSuffixYes     PublicSuffix = "y"
	PublicSuffixNo      PublicSuffix = "n" // it's an organizational domain
	PublicSuffixUnknown PublicSuffix = "u"
)

type ReportFormat string

const (
	ReportFormatAFRF ReportFormat = "afrf"
)

// Record is a DMARC record, as defined in RFC 9989 section 4.7.
//
// RFC 9989 has removed the "pct", "rf" and "ri" tags of RFC 7489. They are still
// parsed, but Discover ignores them.
type Record struct {
	DKIMAlignment              AlignmentMode  // "adkim"
	SPFAlignment               AlignmentMode  // "aspf"
	FailureOptions             FailureOptions // "fo"
	NonexistentSubdomainPolicy Policy         // "np"
	Policy                     Policy         // "p"
	Percent                    *int           // "pct"
	PublicSuffix               PublicSuffix   // "psd"
	ReportFormat               []ReportFormat // "rf"
	ReportInterval             time.Duration  // "ri"
	ReportURIAggregate         []string       // "rua"
	ReportURIFailure           []string       // "ruf"
	SubdomainPolicy            Policy         // "sp"
	Testing                    bool           // "t"
}
