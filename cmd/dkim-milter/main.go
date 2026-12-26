package main

import (
	"bytes"
	"cmp"
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/ioutil"
	"log"
	"mime"
	"net"
	"net/mail"
	"net/textproto"
	"os"
	"os/signal"
	"path"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/emersion/go-milter"
	"github.com/emersion/go-msgauth/authres"
	"github.com/emersion/go-msgauth/dkim"
	"golang.org/x/crypto/ed25519"
)

var (
	signDomains    stringSliceFlag
	identity       string
	listenURI      string
	privateKeyPath string
	selector       string
	verbose        bool
)

var privateKey crypto.Signer

var signHeaderKeys = []string{
	"From",
	"Reply-To",
	"Subject",
	"Date",
	"To",
	"Cc",
	"Resent-Date",
	"Resent-From",
	"Resent-To",
	"Resent-Cc",
	"In-Reply-To",
	"References",
	"List-Id",
	"List-Help",
	"List-Unsubscribe",
	"List-Subscribe",
	"List-Post",
	"List-Owner",
	"List-Archive",
}

const maxVerifications = 5

// messageTimeout is how long to wait for more data before giving up on a
// message. go-milter doesn't tell when the connection to the MTA is lost.
//
// According to RFC 5321 section 4.5.3.2.6, SMTP clients should wait at least 10
// minutes for the reply to a message. They may have given up after that.
const messageTimeout = 10 * time.Minute

var (
	errAborted = errors.New("dkim-milter: message aborted")
	errTimeout = errors.New("dkim-milter: timeout while waiting for message data")
)

const usage = `usage: dkim-milter [options....]

Mail filter to verify and sign messages with DKIM.

By default, message signatures are verified and an Authentication-Results
header field is inserted.

When -d, -k and -s are provided, messages matching the domain(s) are signed.
dkim-keygen can be used to generate a private key.

The sender isn't authenticated: a message is signed if its From (or Sender)
header field matches, whoever sent it. Only enable signing for a mail server
which authenticates its clients, not for one which receives mail from the
Internet, or else forged messages will be signed too.

Options:
`

func init() {
	flag.Var(&signDomains, "d", "Domain(s) whose mail should be signed (glob patterns are allowed)")
	flag.StringVar(&identity, "i", "", "Server identity (defaults to hostname)")
	flag.StringVar(&listenURI, "l", "unix:///tmp/dkim-milter.sock", "Listen URI")
	flag.StringVar(&privateKeyPath, "k", "", "Private key (PEM-formatted)")
	flag.StringVar(&selector, "s", "", "Selector")
	flag.BoolVar(&verbose, "v", false, "Enable verbose logging")

	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(), usage)
		flag.PrintDefaults()
	}
}

type stringSliceFlag []string

func (f *stringSliceFlag) String() string {
	return strings.Join(*f, ", ")
}

func (f *stringSliceFlag) Set(value string) error {
	*f = append(*f, value)
	return nil
}

type session struct {
	milter.NoOpMilter

	authResDelete []int // per header name, 1-based indices
	headerBuf     bytes.Buffer

	fromDomain     string // empty if it shouldn't be signed for
	senderDomain   string // empty if it shouldn't be signed for
	signHeaderKeys []string

	timeout *time.Timer
	done    <-chan error
	pw      *io.PipeWriter
	verifs  []*dkim.Verification // only valid after done is closed
	signer  *dkim.Signer
	mw      io.Writer
}

// addressParser accepts any charset in display names, since they aren't used.
// By default, net/mail fails if it doesn't support the charset.
var addressParser = mail.AddressParser{
	WordDecoder: &mime.WordDecoder{
		CharsetReader: func(charset string, input io.Reader) (io.Reader, error) {
			return input, nil
		},
	},
}

var unfolder = strings.NewReplacer("\r", "", "\n", "")

func parseAddressDomain(s string) (string, error) {
	addr, err := addressParser.Parse(unfolder.Replace(s))
	if err != nil {
		return "", err
	}

	// The local part may contain an "@" as well
	at := strings.LastIndexByte(addr.Address, '@')
	if at < 0 {
		return "", fmt.Errorf("dkim-milter: malformed address: missing '@'")
	}

	return addr.Address[at+1:], nil
}

// matchSignDomain returns the domain of the address in a header field if
// messages should be signed for it, or an empty string. Anybody can send
// malformed addresses, so they aren't a reason to fail.
func matchSignDomain(value string) string {
	domain, err := parseAddressDomain(value)
	if err != nil {
		if verbose {
			log.Printf("Not signing for malformed address: %q", err)
		}
		return ""
	}
	domain = strings.ToLower(domain)

	matches := func(pattern string) bool {
		ok, _ := path.Match(pattern, domain) // patterns are checked on startup
		return ok
	}
	if !slices.ContainsFunc(signDomains, matches) {
		return ""
	}
	return domain
}

func (s *session) MailFrom(from string, m *milter.Modifier) (milter.Response, error) {
	s.reset()
	return milter.RespContinue, nil
}

func (s *session) Header(name string, value string, m *milter.Modifier) (milter.Response, error) {
	switch strings.ToLower(name) {
	case "from":
		s.fromDomain = matchSignDomain(value)
	case "sender":
		s.senderDomain = matchSignDomain(value)
	}

	for _, k := range signHeaderKeys {
		if strings.EqualFold(name, k) {
			s.signHeaderKeys = append(s.signHeaderKeys, name)
		}
	}

	field := name + ": " + value + "\r\n"
	_, err := s.headerBuf.WriteString(field)
	return milter.RespContinue, err
}

func getIdentity(authRes string) string {
	parts := strings.SplitN(authRes, ";", 2)
	return strings.TrimSpace(parts[0])
}

func shouldDeleteAuthRes(field string) bool {
	id, results, err := authres.Parse(field)
	if err != nil {
		// Delete fields we can't parse, because other implementations might
		// accept malformed fields
		return true
	}

	if !strings.EqualFold(id, identity) {
		// Not our Authentication-Results, ignore the field
		return false
	}

	for _, res := range results {
		// Delete existing DKIM Authentication-Results fields
		switch res := res.(type) {
		case *authres.DKIMResult:
			return true
		case *authres.GenericResult:
			// Other implementations might ignore the version
			if strings.HasPrefix(res.Method, "dkim/") {
				return true
			}
		}
	}

	// This is our Authentication-Results field, but it isn't about DKIM. Maybe
	// a previous milter has generated it (e.g. SPF), so keep it.
	return false
}

func (s *session) Headers(h textproto.MIMEHeader, m *milter.Modifier) (milter.Response, error) {
	// Write final CRLF to begin message body
	if _, err := s.headerBuf.WriteString("\r\n"); err != nil {
		return nil, err
	}

	// Delete any existing Authentication-Results header field with our identity
	fields := h["Authentication-Results"]
	for i, field := range fields {
		if shouldDeleteAuthRes(field) {
			s.authResDelete = append(s.authResDelete, i+1)
		}
	}

	// Sign if necessary
	if domain := cmp.Or(s.fromDomain, s.senderDomain); domain != "" {
		opts := dkim.SignOptions{
			Domain:   domain,
			Selector: selector,
			Signer:   privateKey,
			// The exact header isn't known: MTAs strip the space after the colon,
			// and don't tell if there was none
			HeaderCanonicalization: dkim.CanonicalizationRelaxed,
			// List From once more than there are fields: the signature becomes
			// invalid if another author is added
			HeaderKeys:   append([]string{"From"}, s.signHeaderKeys...),
			QueryMethods: []dkim.QueryMethod{dkim.QueryMethodDNSTXT},
		}

		var err error
		s.signer, err = dkim.NewSigner(&opts)
		if err != nil {
			return nil, err
		}
	}

	// Verify existing signatures
	done := make(chan error, 1)
	pr, pw := io.Pipe()

	s.done = done
	s.pw = pw

	// TODO: limit max. number of signatures
	go func() {
		options := dkim.VerifyOptions{MaxVerifications: maxVerifications}

		var err error
		s.verifs, err = dkim.VerifyWithOptions(pr, &options)
		io.Copy(ioutil.Discard, pr)
		pr.Close()
		done <- err
		close(done)
	}()

	signer := s.signer
	s.timeout = time.AfterFunc(messageTimeout, func() {
		pw.CloseWithError(errTimeout)
		if signer != nil {
			signer.Close()
		}
	})

	// Process header
	return s.BodyChunk(s.headerBuf.Bytes(), m)
}

// Abort may be called at any time, even if there is no message. The session is
// then used for the next message.
func (s *session) Abort(m *milter.Modifier) error {
	s.reset()
	return nil
}

// reset discards the current message, if there is one.
func (s *session) reset() {
	if s.pw != nil {
		s.stop(errAborted)
	}
	*s = session{}
}

// stop makes sure that nothing is left running for the message.
func (s *session) stop(err error) {
	s.timeout.Stop()
	s.pw.CloseWithError(err)
	if s.signer != nil {
		s.signer.Close()
	}
	<-s.done
}

func (s *session) BodyChunk(chunk []byte, m *milter.Modifier) (milter.Response, error) {
	s.timeout.Reset(messageTimeout)

	if _, err := s.pw.Write(chunk); err != nil {
		return nil, err
	}
	if s.signer != nil {
		if _, err := s.signer.Write(chunk); err != nil {
			return nil, err
		}
	}
	return milter.RespContinue, nil
}

func (s *session) Body(m *milter.Modifier) (milter.Response, error) {
	defer s.stop(errAborted)

	if err := s.pw.Close(); err != nil {
		return nil, err
	}

	slices.Reverse(s.authResDelete)
	for _, index := range s.authResDelete {
		if err := m.ChangeHeader(index, "Authentication-Results", ""); err != nil {
			return nil, err
		}
	}

	if err := <-s.done; err == dkim.ErrTooManySignatures {
		if verbose {
			log.Printf("Too many signatures in message: %v", err)
		}
		// Ignore the error
	} else if err != nil {
		if verbose {
			log.Printf("DKIM verification failed: %v", err)
		}
		return nil, err
	}

	if s.signer != nil {
		if err := s.signer.Close(); err != nil {
			if verbose {
				log.Printf("DKIM signature failed: %v", err)
			}
			return nil, err
		}

		kv := s.signer.Signature()
		parts := strings.SplitN(kv, ": ", 2)
		if len(parts) != 2 {
			panic("dkim-milter: malformed DKIM-Signature header field")
		}
		k, v := parts[0], strings.TrimSuffix(parts[1], "\r\n")

		if err := m.InsertHeader(0, k, v); err != nil {
			return nil, err
		}
	}

	results := make([]authres.Result, 0, len(s.verifs))

	if len(s.verifs) == 0 && s.signer == nil {
		results = append(results, &authres.DKIMResult{
			Value: authres.ResultNone,
		})
	}

	for _, verif := range s.verifs {
		if verbose {
			if verif.Err != nil {
				log.Printf("DKIM verification failed for %q: %q", verif.Domain, verif.Err)
			} else {
				log.Printf("DKIM verification succeded for %q", verif.Domain)
			}
		}

		var val authres.ResultValue
		if verif.Err == nil {
			val = authres.ResultPass
		} else if dkim.IsPermFail(verif.Err) {
			val = authres.ResultPermError
		} else if dkim.IsTempFail(verif.Err) {
			val = authres.ResultTempError
		} else {
			val = authres.ResultFail
		}

		results = append(results, &authres.DKIMResult{
			Value:      val,
			Domain:     verif.Domain,
			Identifier: verif.Identifier,
		})
	}

	if len(s.verifs) > 0 || s.signer == nil {
		v := authres.Format(identity, results)
		if err := m.InsertHeader(0, "Authentication-Results", v); err != nil {
			return nil, err
		}
	}

	return milter.RespAccept, nil
}

func loadPrivateKey(path string) (crypto.Signer, error) {
	b, err := ioutil.ReadFile(path)
	if err != nil {
		return nil, err
	}

	block, _ := pem.Decode(b)
	if block == nil {
		return nil, fmt.Errorf("no PEM data found")
	}

	switch strings.ToUpper(block.Type) {
	case "PRIVATE KEY":
		k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		signer, ok := k.(crypto.Signer)
		if !ok {
			return nil, fmt.Errorf("private key can't be used to sign: %T", k)
		}
		return signer, nil
	case "RSA PRIVATE KEY":
		return x509.ParsePKCS1PrivateKey(block.Bytes)
	case "EDDSA PRIVATE KEY":
		if len(block.Bytes) != ed25519.PrivateKeySize {
			return nil, fmt.Errorf("invalid Ed25519 private key size")
		}
		return ed25519.PrivateKey(block.Bytes), nil
	default:
		return nil, fmt.Errorf("unknown private key type: '%v'", block.Type)
	}
}

// checkSigning checks the selector and private key, so that mistakes don't only
// show up when messages are signed.
func checkSigning(selector string, privateKey crypto.Signer) error {
	signer, err := dkim.NewSigner(&dkim.SignOptions{
		Domain:   "localhost",
		Selector: selector,
		Signer:   privateKey,
	})
	if err != nil {
		return err
	}
	signer.Close() // fails since there is no message
	return nil
}

func main() {
	flag.Parse()

	if identity == "" {
		var err error
		identity, err = os.Hostname()
		if err != nil {
			log.Fatal("Failed to read hostname: ", err)
		}
	}

	if (len(signDomains) > 0 || privateKeyPath != "" || selector != "") && !(len(signDomains) > 0 && privateKeyPath != "" && selector != "") {
		log.Fatal("Domain(s) (-d), private key (-k) and selector (-s) must all be specified")
	}

	for i, pattern := range signDomains {
		if _, err := path.Match(pattern, ""); err != nil {
			log.Fatalf("Malformed domain pattern %q: %v", pattern, err)
		}
		signDomains[i] = strings.ToLower(pattern)
	}

	if privateKeyPath != "" {
		var err error
		privateKey, err = loadPrivateKey(privateKeyPath)
		if err != nil {
			log.Fatalf("Failed to load private key from '%v': %v", privateKeyPath, err)
		}
		if err := checkSigning(selector, privateKey); err != nil {
			log.Fatalf("Invalid selector or private key: %v", err)
		}
	}

	parts := strings.SplitN(listenURI, "://", 2)
	if len(parts) != 2 {
		log.Fatal("Invalid listen URI")
	}
	listenNetwork, listenAddr := parts[0], parts[1]

	s := milter.Server{
		NewMilter: func() milter.Milter {
			return &session{}
		},
		Actions:  milter.OptAddHeader | milter.OptChangeHeader,
		Protocol: milter.OptNoConnect | milter.OptNoHelo | milter.OptNoRcptTo,
	}

	ln, err := net.Listen(listenNetwork, listenAddr)
	if err != nil {
		log.Fatal("Failed to setup listener: ", err)
	}

	// Closing the listener will unlink the unix socket, if any
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigs
		if err := s.Close(); err != nil {
			log.Fatal("Failed to close server: ", err)
		}
	}()

	log.Println("Milter listening at", listenURI)
	if err := s.Serve(ln); err != nil && err != milter.ErrServerClosed {
		log.Fatal("Failed to serve: ", err)
	}
}
