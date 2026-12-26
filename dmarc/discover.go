package dmarc

import "strings"

// maxParentLabels limits a tree walk to eight DNS queries: one for the domain
// itself, and one for each of its parents with up to seven labels. The sender of
// a message chooses its domain, which can have many more labels.
const maxParentLabels = 7

// Discovery is the DMARC policy which applies to a domain.
type Discovery struct {
	// Domain is the one at which the record was found: the domain itself, its
	// organizational domain, or the public suffix domain above that.
	Domain string
	Record Record
	// Policy is the domain owner's policy for messages which fail DMARC. It
	// comes from the "p", "sp" or "np" tag of the record, and is lowered by one
	// level if the "t" tag says that it's only being tested. Messages must not
	// be rejected only because of it (RFC 9989 section 7.4).
	Policy Policy
}

// Discover finds the DMARC policy which applies to messages from a domain, as
// specified in RFC 9989 section 4.10.1. If the domain doesn't have a record,
// the one of a parent domain can apply. It's found with up to eight DNS queries,
// and an "np" tag can need another one.
//
// The domain is the one of the From header field. Internationalized domains
// must be converted to ASCII (A-labels). The options can be nil.
//
// DMARC doesn't apply to a message if there's no record (ErrNoPolicy), or if the
// record is invalid. Use IsTempFail to tell these errors from a failed lookup.
func Discover(domain string, options *LookupOptions) (Discovery, error) {
	domain = normalizeDomain(domain)

	found, err := lookupRecord(domain, options)
	if err == ErrNoPolicy {
		found, err = lookupInheritedRecord(domain, options)
	}
	if err != nil {
		return Discovery{}, err
	}
	rec, err := Parse(found.txt)
	if err != nil {
		return Discovery{}, err
	}

	policy := rec.Policy
	if found.domain != domain {
		policy, err = subdomainPolicy(rec, domain, options)
		if err != nil {
			return Discovery{}, err
		}
	}
	if rec.Testing {
		policy = testingPolicy(policy)
	}
	return Discovery{Domain: found.domain, Record: *rec, Policy: policy}, nil
}

// OrganizationalDomain finds the organizational domain of a domain with up to
// eight DNS queries, as specified in RFC 9989 section 4.10.2. It's returned in
// lower case and without a trailing dot.
//
// The domain of the From header field and one which was authenticated by DKIM or
// SPF are in relaxed alignment if they have the same organizational domain.
// Internationalized domains must be converted to ASCII (A-labels). The options
// can be nil. Use IsTempFail to check whether an error is temporary.
func OrganizationalDomain(domain string, options *LookupOptions) (string, error) {
	domain = normalizeDomain(domain)

	found, err := treeWalk(domain, options)
	if err != nil {
		return "", err
	}
	if len(found) == 0 {
		return domain, nil
	}
	return selectOrganizationalDomain(domain, found), nil
}

// publishedRecord is a DMARC record which was found in the DNS.
type publishedRecord struct {
	domain       string
	txt          string
	publicSuffix PublicSuffix
}

// treeWalk looks up the records of a domain and of its parents, as specified in
// RFC 9989 section 4.10. They are returned from the longest domain to the
// shortest. Only the last one can have "psd=y" or "psd=n", which end the walk.
func treeWalk(domain string, options *LookupOptions) ([]publishedRecord, error) {
	var found []publishedRecord
	for ; domain != ""; domain = parentDomain(domain) {
		rec, err := lookupRecord(domain, options)
		if err == ErrNoPolicy {
			continue
		}
		if err != nil {
			return nil, err
		}
		found = append(found, rec)
		if rec.publicSuffix != PublicSuffixUnknown {
			break
		}
	}
	return found, nil
}

// selectOrganizationalDomain returns the organizational domain of a domain,
// given the records found by a tree walk (RFC 9989 section 4.10.2).
func selectOrganizationalDomain(domain string, found []publishedRecord) string {
	last := found[len(found)-1]
	if last.publicSuffix == PublicSuffixYes && last.domain != domain {
		return childDomain(last.domain, domain)
	}
	return last.domain
}

// lookupInheritedRecord finds the record which applies to a domain without one
// of its own: the one of its organizational domain, or else the one of the
// public suffix domain above that.
func lookupInheritedRecord(domain string, options *LookupOptions) (publishedRecord, error) {
	found, err := treeWalk(parentDomain(domain), options)
	if err != nil {
		return publishedRecord{}, err
	}
	if len(found) == 0 {
		return publishedRecord{}, ErrNoPolicy
	}

	orgDomain := selectOrganizationalDomain(domain, found)
	for _, rec := range found {
		if rec.domain == orgDomain {
			return rec, nil
		}
	}
	if isSkippedByWalk(orgDomain, domain) {
		rec, err := lookupRecord(orgDomain, options)
		if err != ErrNoPolicy {
			return rec, err
		}
	}
	return found[len(found)-1], nil
}

// subdomainPolicy returns the policy of a record for a domain below the one at
// which it was found.
func subdomainPolicy(rec *Record, domain string, options *LookupOptions) (Policy, error) {
	policy := rec.Policy
	if rec.SubdomainPolicy != "" {
		policy = rec.SubdomainPolicy
	}

	np := rec.NonexistentSubdomainPolicy
	if np == "" || np == policy {
		return policy, nil // the same for all subdomains
	}
	exists, err := domainExists(domain, options)
	if err != nil {
		return "", err
	}
	if !exists {
		policy = np
	}
	return policy, nil
}

// testingPolicy returns the policy one level below another one.
func testingPolicy(policy Policy) Policy {
	switch policy {
	case PolicyReject:
		return PolicyQuarantine
	default:
		return PolicyNone
	}
}

// parentDomain returns the next domain of a tree walk, or an empty string if
// there's none left.
func parentDomain(domain string) string {
	labels := strings.Split(domain, ".")
	return strings.Join(labels[max(1, len(labels)-maxParentLabels):], ".")
}

// isSkippedByWalk returns true if a tree walk from a domain doesn't look at its
// organizational domain, because that has too many labels.
func isSkippedByWalk(orgDomain, domain string) bool {
	return orgDomain != domain && strings.Count(orgDomain, ".") >= maxParentLabels
}

// childDomain returns the domain one label below a parent of a domain.
func childDomain(parent, domain string) string {
	labels := strings.Split(strings.TrimSuffix(domain, "."+parent), ".")
	return labels[len(labels)-1] + "." + parent
}

// normalizeDomain makes it possible to compare domains. Only ASCII letters are
// changed: strings.ToLower turns some others into these, e.g. U+0130 into "i",
// and so a domain into the one of somebody else.
func normalizeDomain(domain string) string {
	return strings.Map(func(r rune) rune {
		if 'A' <= r && r <= 'Z' {
			return r - 'A' + 'a'
		}
		return r
	}, strings.TrimSuffix(domain, "."))
}
