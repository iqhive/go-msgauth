package main

import (
	"flag"
	"log"

	"github.com/emersion/go-msgauth/dmarc"
)

func main() {
	flag.Parse()

	domain := flag.Arg(0)
	if domain == "" {
		log.Fatal("usage: dmarc-lookup <domain>")
	}

	discovery, err := dmarc.Discover(domain, nil)
	if err != nil {
		log.Fatal(err)
	}

	rec := discovery.Record
	log.Printf("%#v\n", rec)
	if rec.Percent != nil {
		log.Printf("Percent: %v", *rec.Percent) // printed as a pointer above
	}
	log.Printf("Record found at: %v", discovery.Domain)
	log.Printf("Policy: %v", discovery.Policy)

	orgDomain, err := dmarc.OrganizationalDomain(domain, nil)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("Organizational domain: %v", orgDomain)
}
