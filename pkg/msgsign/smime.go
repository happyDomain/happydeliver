// This file is part of the happyDeliver (R) project.
// Copyright (c) 2025-2026 happyDomain
// Authors: Pierre-Olivier Mercier, et al.
//
// This program is offered under a commercial and under the AGPL license.
// For commercial licensing, contact us at <contact@happydomain.org>.
//
// For AGPL licensing:
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

package msgsign

import (
	"bytes"
	"crypto"
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/digitorus/pkcs7"
)

// oidEmailAddress is the emailAddress attribute of a subject, where older
// certificates put the address.
var oidEmailAddress = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 1}

var digestAlgorithms = map[string]crypto.Hash{
	"1.2.840.113549.2.5":     crypto.MD5,
	"1.3.14.3.2.26":          crypto.SHA1,
	"2.16.840.1.101.3.4.2.1": crypto.SHA256,
	"2.16.840.1.101.3.4.2.2": crypto.SHA384,
	"2.16.840.1.101.3.4.2.3": crypto.SHA512,
}

func (v *Verifier) checkSMIME(s *Signature) {
	p7, err := pkcs7.Parse(s.data)
	if err != nil {
		// Among others, a signer named by its key identifier.
		s.unsupported(err.Error())
		return
	}
	if len(p7.Signers) == 0 {
		s.Status = StatusUnverifiable
		s.problem(CodeMalformed, "the signature names no signer")
		return
	}

	// What an opaque signature covers is taken as it is wrapped.
	p7.Content = s.signed
	if s.Structure == StructureMultipart {
		p7.Content = canonical(s.signed)
	}

	signer := p7.Signers[0]
	if hash, ok := digestAlgorithms[signer.DigestAlgorithm.Algorithm.String()]; ok {
		s.setHash(hash)
	}

	var cert *x509.Certificate
	for _, c := range p7.Certificates {
		if c.SerialNumber.Cmp(signer.IssuerAndSerialNumber.SerialNumber) == 0 &&
			bytes.Equal(c.RawIssuer, signer.IssuerAndSerialNumber.IssuerName.FullBytes) {
			cert = c
			break
		}
	}
	if cert == nil {
		s.Status = StatusUnverifiable
		s.problem(CodeNoKey, "")
		return
	}
	s.Signer = certificateSigner(cert)
	if err := p7.UnmarshalSignedAttribute(pkcs7.OIDAttributeSigningTime, &s.SignedAt); err != nil {
		s.SignedAt = time.Time{}
	}

	if err := verifyCMS(p7); err != nil {
		var digest *pkcs7.MessageDigestMismatchError
		if errors.As(err, &digest) || errors.Is(err, rsa.ErrVerification) || strings.Contains(err.Error(), "verification failure") {
			s.Status = StatusInvalid
		} else {
			s.unsupported(err.Error())
		}
		return
	}

	s.Status = StatusValid
	v.checkCertificate(s, cert, p7.Certificates)
}

// verifyCMS checks the signatures alone. The library stops at a signing time
// outside the validity of the certificate before it has looked at the
// signature: the dates are set aside for it, and judged by checkCertificate.
func verifyCMS(p7 *pkcs7.PKCS7) error {
	type dates struct{ notBefore, notAfter time.Time }
	kept := make([]dates, len(p7.Certificates))
	for i, c := range p7.Certificates {
		kept[i] = dates{c.NotBefore, c.NotAfter}
		c.NotBefore, c.NotAfter = time.Time{}, time.Date(9999, 12, 31, 0, 0, 0, 0, time.UTC)
	}
	defer func() {
		for i, c := range p7.Certificates {
			c.NotBefore, c.NotAfter = kept[i].notBefore, kept[i].notAfter
		}
	}()

	return p7.Verify()
}

// checkCertificate says what is wrong with the certificate of a signature
// that verifies.
func (v *Verifier) checkCertificate(s *Signature, cert *x509.Certificate, bundle []*x509.Certificate) {
	now := v.now()

	switch key := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		if key.N.BitLen() < minRSABits {
			s.problem(CodeWeak, s.Signer.Algorithm)
		}
	case *dsa.PublicKey:
		s.problem(CodeWeak, s.Signer.Algorithm)
	}

	switch {
	case now.After(cert.NotAfter):
		s.problem(CodeKeyExpired, "")
	case now.Before(cert.NotBefore):
		s.problem(CodeKeyExpired, "it is not valid yet")
	}

	if len(cert.ExtKeyUsage)+len(cert.UnknownExtKeyUsage) > 0 &&
		!slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageEmailProtection) &&
		!slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageAny) {
		s.problem(CodeUsage, "")
	}

	if v.Roots == nil {
		return
	}

	// The dates and the usage are said above: the chain is looked at apart
	// from them, on the last day the certificate was valid if it no longer is.
	at := now
	if at.After(cert.NotAfter) {
		at = cert.NotAfter
	} else if at.Before(cert.NotBefore) {
		at = cert.NotBefore
	}
	intermediates := x509.NewCertPool()
	for _, c := range bundle {
		intermediates.AddCert(c)
	}
	_, err := cert.Verify(x509.VerifyOptions{
		Roots:         v.Roots,
		Intermediates: intermediates,
		CurrentTime:   at,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	trusted := err == nil
	s.Signer.Trusted = &trusted
	if trusted {
		return
	}

	issuer := cert.Issuer.CommonName
	if issuer == "" {
		issuer = cert.Issuer.String()
	}
	attached := slices.ContainsFunc(bundle, func(c *x509.Certificate) bool {
		return c != cert && bytes.Equal(c.RawSubject, cert.RawIssuer)
	})
	switch {
	case bytes.Equal(cert.RawIssuer, cert.RawSubject):
		s.problem(CodeUntrusted, "it is self-signed")
	case !attached:
		s.problem(CodeUntrusted, fmt.Sprintf("its issuer, %s, is not a recognized authority, and the message does not carry the certificate that would link it to one", issuer))
	default:
		s.problem(CodeUntrusted, fmt.Sprintf("it was issued by %s, which leads to no recognized authority", issuer))
	}
}

func certificateSigner(cert *x509.Certificate) *Signer {
	fingerprint := sha256.Sum256(cert.Raw)
	signer := &Signer{
		Name:        cert.Subject.CommonName,
		Addresses:   slices.Clone(cert.EmailAddresses),
		Fingerprint: strings.ToUpper(hex.EncodeToString(fingerprint[:])),
		Algorithm:   certificateAlgorithm(cert),
		Source:      SourceCertificate,
		Issuer:      cert.Issuer.CommonName,
		NotBefore:   cert.NotBefore,
		NotAfter:    cert.NotAfter,
	}
	for _, name := range cert.Subject.Names {
		if address, ok := name.Value.(string); ok && name.Type.Equal(oidEmailAddress) && !slices.Contains(signer.Addresses, address) {
			signer.Addresses = append(signer.Addresses, address)
		}
	}
	if signer.Issuer == "" {
		signer.Issuer = cert.Issuer.String()
	}

	return signer
}

func certificateAlgorithm(cert *x509.Certificate) string {
	switch key := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d", key.N.BitLen())
	case *dsa.PublicKey:
		return fmt.Sprintf("DSA %d", key.P.BitLen())
	case *ecdsa.PublicKey:
		return "ECDSA " + key.Curve.Params().Name
	case ed25519.PublicKey:
		return "Ed25519"
	}

	return cert.PublicKeyAlgorithm.String()
}
