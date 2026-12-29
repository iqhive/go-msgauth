package dmarc_test

import (
	"log"

	"github.com/emersion/go-msgauth/dmarc"
)

func Example() {
	// The domain of the From header field, and the one of a valid DKIM signature,
	// both in lower case
	fromDomain, dkimDomain := "news.example.org", "mail.example.org"

	discovery, err := dmarc.Discover(fromDomain, nil)
	if err == dmarc.ErrNoPolicy {
		log.Println("DMARC doesn't apply")
		return
	}
	if err != nil {
		log.Fatal(err)
	}

	aligned := dkimDomain == fromDomain
	if !aligned && discovery.Record.DKIMAlignment == dmarc.AlignmentRelaxed {
		fromOrgDomain, err := dmarc.OrganizationalDomain(fromDomain, nil)
		if err != nil {
			log.Fatal(err)
		}
		dkimOrgDomain, err := dmarc.OrganizationalDomain(dkimDomain, nil)
		if err != nil {
			log.Fatal(err)
		}
		aligned = dkimOrgDomain == fromOrgDomain
	}

	if aligned {
		log.Println("DMARC passed")
	} else {
		log.Println("DMARC failed, policy:", discovery.Policy)
	}
}
